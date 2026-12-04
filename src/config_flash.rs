use bootbewi::{Entry, Table, partition_store};
use ekv::flash::{Flash, PageID};
use iobewi_config_space::storage::PAGE_SIZE;
use iobewi_esp_boot::hw;

#[derive(Clone, Copy)]
struct ConfigFlash {
    base: u32,
    pages: usize,
}

#[derive(Clone, Copy, Debug)]
enum Error {
    Address,
    Flash,
}

impl ConfigFlash {
    fn address(&self, page: usize, offset: usize, len: usize) -> Result<u32, Error> {
        if page >= self.pages || offset.checked_add(len).is_none_or(|end| end > PAGE_SIZE) {
            return Err(Error::Address);
        }
        Ok(self.base + (page * PAGE_SIZE + offset) as u32)
    }
}

impl Flash for ConfigFlash {
    type Error = Error;

    fn page_count(&self) -> usize {
        self.pages
    }

    async fn read(&mut self, page: PageID, offset: usize, data: &mut [u8]) -> Result<(), Error> {
        let at = self.address(page.index(), offset, data.len())?;
        // SAFETY: sole flash owner during boot. The request fits the validated partition.
        unsafe { hw::flash_read(at, data) }.map_err(|_| Error::Flash)
    }

    async fn write(&mut self, page: PageID, offset: usize, data: &[u8]) -> Result<(), Error> {
        let at = self.address(page.index(), offset, data.len())?;
        // SAFETY: sole flash owner during boot. The request fits the validated partition.
        unsafe {
            hw::flash_unlock().map_err(|_| Error::Flash)?;
            hw::flash_program(at, data).map_err(|_| Error::Flash)?;
        }
        Ok(())
    }

    async fn erase(&mut self, page: PageID) -> Result<(), Error> {
        let at = self.address(page.index(), 0, PAGE_SIZE)?;
        // SAFETY: sole flash owner during boot. The sector fits the validated partition.
        unsafe {
            hw::flash_unlock().map_err(|_| Error::Flash)?;
            hw::flash_erase_sector(at / PAGE_SIZE as u32).map_err(|_| Error::Flash)?;
        }
        Ok(())
    }
}

pub async fn publish(table: &Table<'_>) -> Result<(), partition_store::PublishError> {
    let Entry { offset, size, .. } = table
        .entries()
        .find(|entry| entry.name == partition_store::PARTITION_NAME)
        .filter(|entry| entry.kind == 1 && entry.subtype == 0x40 && entry.flags == 0)
        .ok_or(partition_store::PublishError::Partition)?;
    let flash = ConfigFlash {
        base: offset,
        pages: size as usize / PAGE_SIZE,
    };
    partition_store::publish(flash, table).await
}
