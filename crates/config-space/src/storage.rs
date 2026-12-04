//! ConfigSpace persistence on EKV, using its upstream Flash trait directly.
//! Power-fail recovery has the known limitation tracked in BootBeWI issue #2.
use crate::{Budget, ConfigBackend, Snapshot};
use alloc::vec::Vec;
use ekv::{Database, flash::Flash};
use embassy_sync::{blocking_mutex::raw::CriticalSectionRawMutex, mutex::Mutex};

pub const PAGE_SIZE: usize = 4096;
pub const MAX_PAYLOAD: usize = 8176;
const HEADER: usize = 16;
const RESERVED_PAGES: usize = 16;
const MAGIC: &[u8; 4] = b"CSP2";

#[derive(Debug, Clone, Copy)]
pub struct SpaceSpec {
    pub name: &'static str,
    pub max_bytes: usize,
}
impl SpaceSpec {
    pub const fn new(name: &'static str, max_bytes: usize) -> Self {
        Self { name, max_bytes }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionError {
    Profile,
    Geometry,
    InvalidClaim,
    DuplicateClaim,
    Capacity,
}
#[derive(Debug)]
pub enum Error<E> {
    Read(ekv::ReadError<E>),
    Write(ekv::WriteError<E>),
    Commit(ekv::CommitError<E>),
    Mount(ekv::MountError<E>),
    Format(ekv::FormatError<E>),
    Cursor(ekv::CursorError<E>),
    Database(ekv::Error<E>),
    Allocation,
    InvalidSpace,
    TooLarge,
    Corrupt,
    GenerationOverflow,
    ReadBack,
}
/// One store per region, with the application's complete manifest admitted at
/// construction. The writer serializes generation read, commit and readback;
/// the Flash implementation retains sole ownership of physical synchronization.
pub struct Store<F: Flash> {
    db: Database<F, CriticalSectionRawMutex>,
    writer: Mutex<CriticalSectionRawMutex, ()>,
    specs: &'static [SpaceSpec],
    capacity: usize,
}
pub struct EkvBackend<'a, F: Flash> {
    store: &'a Store<F>,
}
impl<F: Flash> Copy for EkvBackend<'_, F> {}
impl<F: Flash> Clone for EkvBackend<'_, F> {
    fn clone(&self) -> Self {
        *self
    }
}
fn units(name: &str, budget: usize) -> Option<usize> {
    // Half-page effective payload, fourfold live/replacement allowance and
    // one extra page per space; retain a separate 16-page global reserve.
    HEADER
        .checked_add(name.len())?
        .checked_add(budget)?
        .div_ceil(PAGE_SIZE / 2)
        .checked_add(1)?
        .checked_mul(4)
}
fn profile_ok() -> bool {
    use ekv::config as c;
    c::CRC
        && c::ALIGN == 4
        && c::PAGE_SIZE == PAGE_SIZE
        && c::MAX_PAGE_COUNT == 256
        && c::MAX_KEY_SIZE == 64
        && c::MAX_VALUE_SIZE == 8192
        && c::MAX_CHUNK_SIZE == 256
        && c::ERASE_VALUE == 255
        && c::BRANCHING_FACTOR == 2
        && c::SCRATCH_PAGE_COUNT == 4
}
fn decode(raw: &[u8]) -> Result<(u64, bool, &[u8]), ()> {
    if raw.len() < HEADER
        || &raw[..4] != MAGIC
        || raw[12] > 1
        || raw[13..16] != [0; 3]
        || (raw[12] == 0 && raw.len() != HEADER)
    {
        return Err(());
    }
    let generation = u64::from_le_bytes(raw[4..12].try_into().map_err(|_| ())?);
    if generation == 0 {
        return Err(());
    }
    Ok((generation, raw[12] == 1, &raw[HEADER..]))
}
fn record_buffer<E>(len: usize) -> Result<Vec<u8>, Error<E>> {
    let mut raw = Vec::new();
    raw.try_reserve_exact(len).map_err(|_| Error::Allocation)?;
    raw.resize(len, 0);
    Ok(raw)
}
impl<F: Flash> Store<F> {
    /// Check profile, geometry and the full manifest before any flash I/O.
    pub fn new(
        flash: F,
        random_seed: u32,
        specs: &'static [SpaceSpec],
    ) -> Result<Self, AdmissionError> {
        if !profile_ok() {
            return Err(AdmissionError::Profile);
        }
        let pages = flash.page_count();
        if !(32..=256).contains(&pages) {
            return Err(AdmissionError::Geometry);
        }
        let capacity = pages - RESERVED_PAGES;
        let mut used = 0usize;
        for (i, spec) in specs.iter().enumerate() {
            if spec.name.is_empty()
                || spec.name.len() > 64
                || spec.name.as_bytes().contains(&0)
                || spec.max_bytes == 0
                || spec.max_bytes > MAX_PAYLOAD
            {
                return Err(AdmissionError::InvalidClaim);
            }
            if specs[..i].iter().any(|s| s.name == spec.name) {
                return Err(AdmissionError::DuplicateClaim);
            }
            used = used
                .checked_add(units(spec.name, spec.max_bytes).ok_or(AdmissionError::Capacity)?)
                .ok_or(AdmissionError::Capacity)?;
        }
        if used > capacity {
            return Err(AdmissionError::Capacity);
        }
        let mut config = ekv::Config::default();
        config.random_seed = random_seed;
        Ok(Self {
            db: Database::new(flash, config),
            writer: Mutex::new(()),
            specs,
            capacity,
        })
    }
    pub fn backend(&self) -> EkvBackend<'_, F> {
        EkvBackend { store: self }
    }
    /// Destructive initialization, explicitly selected by the composition root.
    /// Never use as automatic recovery from a failed mount.
    pub async fn format(&self) -> Result<(), Error<F::Error>> {
        let _writer = self.writer.lock().await;
        self.db.format().await.map_err(Error::Format)
    }
    pub async fn mount(&self) -> Result<(), Error<F::Error>> {
        let _writer = self.writer.lock().await;
        self.db.mount().await.map_err(Error::Mount)?;
        self.validate().await
    }
    async fn validate(&self) -> Result<(), Error<F::Error>> {
        let tx = self.db.read_transaction().await;
        let mut cursor = tx.read_all().await.map_err(Error::Database)?;
        let mut key = [0u8; 64];
        let mut value = record_buffer(HEADER + MAX_PAYLOAD)?;
        while let Some((k, v)) = cursor
            .next(&mut key, &mut value)
            .await
            .map_err(Error::Cursor)?
        {
            let name = core::str::from_utf8(&key[..k]).map_err(|_| Error::Corrupt)?;
            let spec = self
                .specs
                .iter()
                .find(|s| s.name == name)
                .ok_or(Error::InvalidSpace)?;
            let (_, _, payload) = decode(&value[..v]).map_err(|_| Error::Corrupt)?;
            if payload.len() > spec.max_bytes {
                return Err(Error::TooLarge);
            }
        }
        Ok(())
    }
    async fn read_raw(
        &self,
        name: &str,
        value: &mut [u8],
    ) -> Result<Option<usize>, Error<F::Error>> {
        let tx = self.db.read_transaction().await;
        match tx.read(name.as_bytes(), value).await {
            Ok(n) => Ok(Some(n)),
            Err(ekv::ReadError::KeyNotFound) => Ok(None),
            Err(e) => Err(Error::Read(e)),
        }
    }
    async fn replace(
        &self,
        name: &str,
        present: bool,
        payload: &[u8],
    ) -> Result<u64, Error<F::Error>> {
        let spec = self
            .specs
            .iter()
            .find(|s| s.name == name)
            .ok_or(Error::InvalidSpace)?;
        if payload.len() > spec.max_bytes {
            return Err(Error::TooLarge);
        }
        let _writer = self.writer.lock().await;
        // Reserve once before writing. Readback reuses this buffer after commit.
        let mut raw = record_buffer(HEADER + spec.max_bytes)?;
        let generation = match self.read_raw(name, &mut raw).await? {
            Some(n) => decode(&raw[..n])
                .map_err(|_| Error::Corrupt)?
                .0
                .checked_add(1)
                .ok_or(Error::GenerationOverflow)?,
            None => 1,
        };
        raw[..4].copy_from_slice(MAGIC);
        raw[4..12].copy_from_slice(&generation.to_le_bytes());
        raw[12] = u8::from(present);
        raw[13..HEADER].fill(0);
        let record_len = HEADER + payload.len();
        raw[HEADER..record_len].copy_from_slice(payload);
        let mut tx = self.db.write_transaction().await;
        tx.write(name.as_bytes(), &raw[..record_len])
            .await
            .map_err(Error::Write)?;
        tx.commit().await.map_err(Error::Commit)?;
        let read_back = self
            .read_raw(name, &mut raw)
            .await?
            .map(|n| decode(&raw[..n]).map_err(|_| Error::Corrupt))
            .transpose()?;
        if read_back != Some((generation, present, payload)) {
            return Err(Error::ReadBack);
        }
        Ok(generation)
    }
}
impl<F: Flash> EkvBackend<'_, F> {
    /// Read-only record/CRC/manifest check: no canary programming on boot.
    pub async fn self_check(&self) -> bool {
        self.store.validate().await.is_ok()
    }
}
impl<F: Flash> ConfigBackend for EkvBackend<'_, F> {
    type Error = Error<F::Error>;
    fn capacity_units(&self) -> usize {
        self.store.capacity
    }
    fn reservation_units(&self, space: &str, budget: Budget) -> Option<usize> {
        let spec = self.store.specs.iter().find(|s| s.name == space)?;
        if budget.max_bytes() > spec.max_bytes {
            return None;
        }
        units(space, spec.max_bytes)
    }
    async fn load(&self, space: &str) -> Result<Option<Snapshot>, Self::Error> {
        let spec = self
            .store
            .specs
            .iter()
            .find(|s| s.name == space)
            .ok_or(Error::InvalidSpace)?;
        let mut raw = record_buffer(HEADER + spec.max_bytes)?;
        let Some(n) = self.store.read_raw(space, &mut raw).await? else {
            return Ok(None);
        };
        let (generation, present, payload) = decode(&raw[..n]).map_err(|_| Error::Corrupt)?;
        if !present {
            return Ok(None);
        }
        // Keep small snapshots compact while bounding the temporary second buffer.
        if payload.len() <= raw.len() / 2
            && let Ok(mut data) = record_buffer::<F::Error>(payload.len())
        {
            data.copy_from_slice(payload);
            return Ok(Some(Snapshot { generation, data }));
        }
        raw.copy_within(HEADER..n, 0);
        raw.truncate(n - HEADER);
        Ok(Some(Snapshot {
            generation,
            data: raw,
        }))
    }
    async fn commit(&self, space: &str, data: &[u8]) -> Result<u64, Self::Error> {
        self.store.replace(space, true, data).await
    }
    async fn clear(&self, space: &str) -> Result<u64, Self::Error> {
        self.store.replace(space, false, &[]).await
    }
}
