//! The second-stage bootloader's sole flash owner.

const SECTOR_SIZE: u32 = 4096;

unsafe extern "C" {
    fn esp_rom_spiflash_read(src_addr: u32, data: *mut u32, len: u32) -> i32;
    fn esp_rom_spiflash_write(dest_addr: u32, data: *const u32, len: u32) -> i32;
    fn esp_rom_spiflash_erase_sector(sector_number: u32) -> i32;
    fn esp_rom_spiflash_unlock() -> i32;
    fn esp_rom_spiflash_attach(config: u32, legacy: bool);
    fn esp_rom_spiflash_config_param(
        device_id: u32,
        chip_size: u32,
        block_size: u32,
        sector_size: u32,
        page_size: u32,
        status_mask: u32,
    ) -> u32;
    fn ets_efuse_get_spiconfig() -> u32;

    static rom_spiflash_legacy_data: *mut [u32; 6];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlashError {
    Read(u32),
    Program(u32),
    Erase(u32),
    Unlock,
}

/// Exclusive access to the ROM flash driver until the application starts.
pub struct BootFlash {
    capacity: u32,
}

impl BootFlash {
    /// Configure and take ownership of the ROM flash driver.
    ///
    /// # Safety
    /// Call once during the exclusive single-core boot phase. The code must
    /// execute from IRAM and no application or concurrent flash user may run.
    pub unsafe fn take() -> Result<Self, FlashError> {
        let mut header = [0; 4];
        // SAFETY: the boot phase owns the ROM flash driver.
        unsafe { read_rom(0, &mut header)? };
        let capacity = match header[3] >> 4 {
            0 => 1 << 20,
            1 => 2 << 20,
            2 => 4 << 20,
            3 => 8 << 20,
            4 => 16 << 20,
            _ => 4 << 20,
        };
        // SAFETY: ROM initialized its legacy descriptor before second stage.
        unsafe { (*rom_spiflash_legacy_data)[1] = capacity };
        Ok(Self { capacity })
    }

    pub const fn capacity(&self) -> u32 {
        self.capacity
    }

    fn contains(&self, offset: u32, len: usize) -> bool {
        u32::try_from(len)
            .ok()
            .and_then(|len| offset.checked_add(len))
            .is_some_and(|end| end <= self.capacity)
    }

    /// The ROM adapter also accepts unaligned reads.
    pub fn read(&mut self, offset: u32, out: &mut [u8]) -> Result<(), FlashError> {
        if !self.contains(offset, out.len()) {
            return Err(FlashError::Read(offset));
        }
        // SAFETY: this capability owns the ROM flash driver and checked the range.
        unsafe { read_rom(offset, out) }
    }

    /// Program word-aligned bytes in place, without erasing any sector.
    pub fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        if offset & 3 != 0 || data.len() & 3 != 0 || !self.contains(offset, data.len()) {
            return Err(FlashError::Program(offset));
        }
        if data.is_empty() {
            return Ok(());
        }
        // SAFETY: this capability owns the ROM flash driver and checked the range.
        unsafe {
            unlock_rom()?;
            program_rom(offset, data)
        }
    }

    /// Erase the sector at a sector-aligned byte address.
    pub fn erase_sector(&mut self, offset: u32) -> Result<(), FlashError> {
        if !offset.is_multiple_of(SECTOR_SIZE) || !self.contains(offset, SECTOR_SIZE as usize) {
            return Err(FlashError::Erase(offset));
        }
        // SAFETY: this capability owns the ROM flash driver and checked the sector.
        unsafe {
            unlock_rom()?;
            if esp_rom_spiflash_erase_sector(offset / SECTOR_SIZE) != 0 {
                return Err(FlashError::Erase(offset));
            }
        }
        Ok(())
    }

    /// Restore the ROM transport configuration after a failed flash read.
    pub fn reattach(&mut self) {
        // SAFETY: exclusive flash owner, using the capacity read at startup.
        unsafe {
            esp_rom_spiflash_attach(ets_efuse_get_spiconfig(), false);
            esp_rom_spiflash_config_param(0, self.capacity, 0x1_0000, SECTOR_SIZE, 0x100, 0xFFFF);
        }
    }
}

unsafe fn read_rom(offset: u32, out: &mut [u8]) -> Result<(), FlashError> {
    let mut done = 0usize;
    while done < out.len() {
        let pos = offset + done as u32;
        let start = pos & !3;
        let skip = (pos - start) as usize;
        let want = (out.len() - done).min(252);
        let words = (skip + want).div_ceil(4);
        let mut window = [0u32; 64];
        // SAFETY: window is word aligned and large enough for words*4.
        let rc = unsafe { esp_rom_spiflash_read(start, window.as_mut_ptr(), (words * 4) as u32) };
        if rc != 0 {
            return Err(FlashError::Read(start));
        }
        // SAFETY: initialized local u32 window; byte view stays within it.
        let bytes = unsafe { core::slice::from_raw_parts(window.as_ptr().cast::<u8>(), words * 4) };
        out[done..done + want].copy_from_slice(&bytes[skip..skip + want]);
        done += want;
    }
    Ok(())
}

unsafe fn program_rom(at: u32, data: &[u8]) -> Result<(), FlashError> {
    let mut done = 0usize;
    while done < data.len() {
        let n = (data.len() - done).min(256);
        let mut words = [0u32; 64];
        for (word, chunk) in words
            .iter_mut()
            .zip(data[done..done + n].as_chunks::<4>().0)
        {
            *word = u32::from_le_bytes(*chunk);
        }
        let dest = at + done as u32;
        // SAFETY: aligned words contains all n initialized bytes passed to ROM.
        if unsafe { esp_rom_spiflash_write(dest, words.as_ptr(), n as u32) } != 0 {
            return Err(FlashError::Program(dest));
        }
        done += n;
    }
    Ok(())
}

unsafe fn unlock_rom() -> Result<(), FlashError> {
    // SAFETY: selected ROM symbol, boot phase has exclusive flash access.
    if unsafe { esp_rom_spiflash_unlock() } == 0 {
        Ok(())
    } else {
        Err(FlashError::Unlock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_ranges_inside_physical_flash() {
        let flash = BootFlash { capacity: 4 << 20 };
        assert!(flash.contains(flash.capacity() - SECTOR_SIZE, SECTOR_SIZE as usize));
        assert!(flash.contains(flash.capacity(), 0));
        assert!(!flash.contains(flash.capacity(), 1));
        assert!(!flash.contains(flash.capacity() - 1, SECTOR_SIZE as usize));
        assert!(!flash.contains(u32::MAX, 1));
    }
}
