//! ConfigSpace contract shared by the bootloader and consumers of its table snapshot.

use crate::{TABLE_LEN, Table};
use core::cell::Cell;
use ekv::flash::{Flash, PageID};
use iobewi_config_space::{
    ConfigBackend,
    storage::{Error as StoreError, SpaceSpec, Store},
};

/// A dedicated ConfigSpace store, separate from application settings.
pub const PARTITION_NAME: &str = "boot-config";
pub const TABLE_KEY: &str = "bootbewi.partitions";
pub const SPACES: &[SpaceSpec] = &[SpaceSpec::new(TABLE_KEY, TABLE_LEN)];

#[derive(Debug, PartialEq, Eq)]
pub enum PublishError {
    Partition,
    Admission,
    Mount,
    Format,
    Record,
}

/// EKV's metadata scan skips pages whose header read failed. Remember the
/// failure independently so a transport error cannot trigger a store erase.
struct ReadChecked<'a, F> {
    flash: F,
    failed: &'a Cell<bool>,
}

impl<F: Flash> Flash for ReadChecked<'_, F> {
    type Error = ();

    fn page_count(&self) -> usize {
        self.flash.page_count()
    }

    async fn read(&mut self, page: PageID, offset: usize, data: &mut [u8]) -> Result<(), ()> {
        self.flash.read(page, offset, data).await.map_err(|_| {
            self.failed.set(true);
        })
    }

    async fn write(&mut self, page: PageID, offset: usize, data: &[u8]) -> Result<(), ()> {
        if self.failed.get() {
            return Err(());
        }
        self.flash.write(page, offset, data).await.map_err(|_| ())
    }

    async fn erase(&mut self, page: PageID) -> Result<(), ()> {
        if self.failed.get() {
            return Err(());
        }
        self.flash.erase(page).await.map_err(|_| ())
    }
}

/// Publish the validated table in the dedicated snapshot store.
/// Only the bootloader owns writes to this store.
pub async fn publish<F: Flash>(flash: F, table: &Table<'_>) -> Result<(), PublishError> {
    let failed = Cell::new(false);
    let flash = ReadChecked {
        flash,
        failed: &failed,
    };
    let store = Store::new(flash, 0, SPACES).map_err(|_| PublishError::Admission)?;
    let mounted = store.mount().await;
    if failed.get() {
        return Err(PublishError::Mount);
    }
    match mounted {
        Ok(()) => (),
        Err(
            StoreError::Mount(ekv::MountError::Corrupted)
            | StoreError::Database(ekv::Error::Corrupted)
            | StoreError::Cursor(ekv::CursorError::Corrupted)
            | StoreError::Corrupt
            | StoreError::TooLarge,
        ) => {
            // This dedicated store contains only a regenerable snapshot.
            store.format().await.map_err(|_| PublishError::Format)?;
            store.mount().await.map_err(|_| PublishError::Mount)?;
        }
        Err(_) => return Err(PublishError::Mount),
    }
    let backend = store.backend();
    let snapshot = backend
        .load(TABLE_KEY)
        .await
        .map_err(|_| PublishError::Record)?;
    if failed.get() {
        return Err(PublishError::Record);
    }
    if snapshot.as_ref().map(|value| value.data.as_slice()) != Some(table.bytes().as_slice()) {
        // Release the old payload before constructing the replacement transaction.
        drop(snapshot);
        backend
            .commit(TABLE_KEY, table.bytes())
            .await
            .map_err(|_| PublishError::Record)?;
    }
    Ok(())
}
