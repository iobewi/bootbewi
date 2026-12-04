use bootbewi::{Entry, Table, partition_store};
use ekv::flash::{Flash, PageID};
use iobewi_config_space::storage::PAGE_SIZE;
use iobewi_esp_flash::boot::BootFlash;

struct ConfigFlash<'a> {
    flash: &'a mut BootFlash,
    base: u32,
    pages: usize,
}

#[derive(Clone, Copy, Debug)]
enum Error {
    Address,
    Flash,
}

impl ConfigFlash<'_> {
    fn address(&self, page: usize, offset: usize, len: usize) -> Result<u32, Error> {
        if page >= self.pages || offset.checked_add(len).is_none_or(|end| end > PAGE_SIZE) {
            return Err(Error::Address);
        }
        Ok(self.base + (page * PAGE_SIZE + offset) as u32)
    }
}

impl Flash for ConfigFlash<'_> {
    type Error = Error;

    fn page_count(&self) -> usize {
        self.pages
    }

    async fn read(&mut self, page: PageID, offset: usize, data: &mut [u8]) -> Result<(), Error> {
        let at = self.address(page.index(), offset, data.len())?;
        self.flash.read(at, data).map_err(|_| Error::Flash)
    }

    async fn write(&mut self, page: PageID, offset: usize, data: &[u8]) -> Result<(), Error> {
        let at = self.address(page.index(), offset, data.len())?;
        self.flash.write(at, data).map_err(|_| Error::Flash)
    }

    async fn erase(&mut self, page: PageID) -> Result<(), Error> {
        let at = self.address(page.index(), 0, PAGE_SIZE)?;
        self.flash.erase_sector(at).map_err(|_| Error::Flash)
    }
}

pub async fn publish(
    owner: &mut BootFlash,
    table: &Table<'_>,
) -> Result<(), partition_store::PublishError> {
    let Entry { offset, size, .. } = table
        .entries()
        .find(|entry| entry.name == partition_store::PARTITION_NAME)
        .filter(|entry| entry.kind == 1 && entry.subtype == 0x40 && entry.flags == 0)
        .ok_or(partition_store::PublishError::Partition)?;
    let flash = ConfigFlash {
        flash: owner,
        base: offset,
        pages: size as usize / PAGE_SIZE,
    };
    partition_store::publish(flash, table).await
}
