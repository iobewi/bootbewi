//! Single-image S3 startup for product code using partitions and ConfigManager.

use core::{
    pin::pin,
    task::{Context, Poll, Waker},
};

pub use bootbewi_config_space::storage::SpaceSpec;
use bootbewi_config_space::{
    ConfigManager,
    storage::{EkvBackend, PAGE_SIZE, Store},
};
pub use bootbewi_esp_console::{Console, Primary, Writer};
use bootbewi_esp_flash::{EspFlash, SharedFlash};
use ekv::flash::{Flash, PageID};
use embedded_storage::nor_flash::{ErrorType, NorFlash, ReadNorFlash};

use crate::{PartitionTable, TABLE_LEN, TableError};

mod geometry {
    include!(concat!(env!("OUT_DIR"), "/flash_geometry.rs"));
}

/// Flash region and configuration spaces requested by the product.
pub struct Config {
    pub partition: &'static str,
    pub spaces: &'static [SpaceSpec],
}

/// Services available to a product entry point.
pub struct Services<'a> {
    pub partitions: PartitionTable<'a>,
    pub config: ConfigManager<EkvBackend<'a, ConfigFlash>>,
    pub console: Primary,
}

#[derive(Debug)]
pub enum Error<E> {
    Flash,
    Table(TableError),
    ConfigPartition,
    ConfigAdmission,
    ConfigMount,
    ConfigFormat,
    Pending,
    Application(E),
}

#[inline]
fn trace(phase: &str) {
    #[cfg(feature = "runtime-diagnostics")]
    {
        Primary.write_bytes(b"bootbewi-runtime: ");
        Primary.write_bytes(phase.as_bytes());
        Primary.write_bytes(b"\r\n");
    }
    #[cfg(not(feature = "runtime-diagnostics"))]
    let _ = phase;
}

/// Enter the BootBeWI runtime once from the ROM-loaded firmware's entry point.
///
/// This initial runtime polls a single product future. Its flash and
/// configuration operations complete inline on the first core.
pub fn run<E>(
    config: Config,
    product: impl for<'a> AsyncFnOnce(Services<'a>) -> Result<(), E>,
) -> Result<(), Error<E>> {
    trace("watchdogs");
    // SAFETY: this is the ROM-loaded entry path. No application or second core runs.
    unsafe { bootbewi_esp_boot::hw::clear_flashboot_watchdogs() };
    trace("hal");
    let peripherals = esp_hal::init(esp_hal::Config::default());
    trace("heap");
    esp_alloc::heap_allocator!(size: 16 * 1024);
    core::hint::black_box(&geometry::STAMP);
    core::hint::black_box(&bootbewi_esp_console::STAMP);
    trace("flash-owner");
    let flash = bootbewi_esp_flash::init(peripherals.FLASH);
    trace("rng");
    let random_seed = esp_hal::rng::Rng::new().random();
    let mut context = Context::from_waker(Waker::noop());
    match pin!(start(flash, random_seed, config, product)).poll(&mut context) {
        Poll::Ready(result) => result,
        Poll::Pending => Err(Error::Pending),
    }
}

async fn start<E>(
    flash: &'static SharedFlash,
    random_seed: u32,
    config: Config,
    product: impl for<'a> AsyncFnOnce(Services<'a>) -> Result<(), E>,
) -> Result<(), Error<E>> {
    trace("table-read");
    let mut bytes = [0; TABLE_LEN];
    let capacity;
    {
        let mut owner = flash.lock().await;
        capacity = u32::try_from(owner.capacity()).map_err(|_| Error::Flash)?;
        owner
            .read(geometry::TABLE_OFFSET, &mut bytes)
            .map_err(|_| Error::Flash)?;
    }
    trace("table-validate");
    let partitions = PartitionTable::parse(&bytes, capacity, geometry::TABLE_OFFSET)
        .map_err(|error| Error::Table(error.into()))?;
    let entry = partitions
        .entries()
        .find(|entry| entry.name == config.partition)
        .filter(|entry| entry.kind == 1 && entry.subtype == 0x40 && entry.flags == 0)
        .ok_or(Error::ConfigPartition)?;
    let mut region = ConfigFlash {
        flash,
        base: entry.offset,
        size: entry.size,
    };
    trace("config-admission");
    let store =
        Store::new(region, random_seed, config.spaces).map_err(|_| Error::ConfigAdmission)?;
    trace("config-mount");
    if let Err(error) = store.mount().await {
        trace("config-check-blank");
        // Initial provisioning is allowed only on wholly erased flash.
        if !matches!(
            error,
            bootbewi_config_space::storage::Error::Mount(ekv::MountError::Corrupted)
        ) || !region.is_blank().await.map_err(|_| Error::Flash)?
        {
            return Err(Error::ConfigMount);
        }
        trace("config-format");
        store.format().await.map_err(|_| Error::ConfigFormat)?;
        trace("config-remount");
        store.mount().await.map_err(|_| Error::ConfigMount)?;
    }
    trace("product");
    product(Services {
        partitions,
        config: ConfigManager::new(store.backend()),
        console: Primary,
    })
    .await
    .map_err(Error::Application)
}

/// The bounded storage adapter used by the runtime. The flash owner and region
/// are assigned by the runtime from the validated table.
#[derive(Clone, Copy)]
pub struct ConfigFlash {
    flash: &'static SharedFlash,
    base: u32,
    size: u32,
}

#[derive(Debug)]
pub enum FlashError {
    Bounds,
    Driver(<EspFlash as ErrorType>::Error),
}

impl ConfigFlash {
    fn address(&self, page: PageID, offset: usize, len: usize) -> Result<u32, FlashError> {
        if page.index() >= self.page_count()
            || offset.checked_add(len).is_none_or(|end| end > PAGE_SIZE)
        {
            return Err(FlashError::Bounds);
        }
        Ok(self.base + (page.index() * PAGE_SIZE + offset) as u32)
    }

    async fn is_blank(&mut self) -> Result<bool, FlashError> {
        let mut bytes = [0; 256];
        for relative in (0..self.size).step_by(bytes.len()) {
            self.flash
                .lock()
                .await
                .read(self.base + relative, &mut bytes)
                .map_err(FlashError::Driver)?;
            if bytes.iter().any(|&byte| byte != 0xff) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl Flash for ConfigFlash {
    type Error = FlashError;

    fn page_count(&self) -> usize {
        self.size as usize / PAGE_SIZE
    }

    async fn read(
        &mut self,
        page: PageID,
        offset: usize,
        data: &mut [u8],
    ) -> Result<(), FlashError> {
        let address = self.address(page, offset, data.len())?;
        self.flash
            .lock()
            .await
            .read(address, data)
            .map_err(FlashError::Driver)
    }

    async fn write(&mut self, page: PageID, offset: usize, data: &[u8]) -> Result<(), FlashError> {
        let address = self.address(page, offset, data.len())?;
        self.flash
            .lock()
            .await
            .write(address, data)
            .map_err(FlashError::Driver)
    }

    async fn erase(&mut self, page: PageID) -> Result<(), FlashError> {
        let address = self.address(page, 0, PAGE_SIZE)?;
        self.flash
            .lock()
            .await
            .erase(address, address + PAGE_SIZE as u32)
            .map_err(FlashError::Driver)
    }
}
