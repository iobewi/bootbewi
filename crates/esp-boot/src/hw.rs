//! ROM primitives: boot phase only, before application flash ownership.
//! Cache operations require execution in bootloader IRAM, not mapped flash.
#[cfg(feature = "esp32c3")]
const RTC_CONFIG: usize = 0x90;
#[cfg(feature = "esp32c3")]
const RTC_PROTECT: usize = 0xa8;
#[cfg(feature = "esp32s3")]
const RTC_CONFIG: usize = 0x98;
#[cfg(feature = "esp32s3")]
const RTC_PROTECT: usize = 0xb0;
const WDT_WKEY: u32 = 0x50D8_3AA1;

unsafe extern "C" {
    fn esp_rom_delay_us(us: u32);

    fn Cache_MMU_Init();
    fn Cache_Enable_ICache(autoload: u32);
    fn Cache_Suspend_ICache() -> u32;
    fn Cache_Resume_ICache(autoload: u32);
    fn Cache_Invalidate_ICache_All();
    fn Cache_Ibus_MMU_Set(
        ext_ram: u32,
        vaddr: u32,
        paddr: u32,
        psize: u32,
        num: u32,
        fixed: u32,
    ) -> i32;
    fn Cache_Dbus_MMU_Set(
        ext_ram: u32,
        vaddr: u32,
        paddr: u32,
        psize: u32,
        num: u32,
        fixed: u32,
    ) -> i32;
}

/// Clear the ROM flash-boot watchdog mode and return previous registers.
/// # Safety
/// Call only in the single-core second-stage boot phase, executing from
/// bootloader IRAM, with interrupts/concurrent flash owners absent. Mapping
/// addresses must come from validated image segments and preserve boot memory.
pub unsafe fn clear_flashboot_watchdogs() -> (u32, u32) {
    use core::ptr::{read_volatile, write_volatile};

    unsafe fn clear_bit(base: usize, config: usize, protect: usize, bit: u32) -> u32 {
        let cfg = (base + config) as *mut u32;
        let wprotect = (base + protect) as *mut u32;
        // SAFETY: caller supplies selected chip MMIO register offsets.
        let before = unsafe { read_volatile(cfg) };
        // SAFETY: same registers, watchdog key unlocks the protected write.
        unsafe {
            write_volatile(wprotect, WDT_WKEY);
            write_volatile(cfg, before & !(1 << bit));
            write_volatile(wprotect, 0);
        }
        before
    }

    // SAFETY: aligned TIMG0/RTC registers; RTC offsets selected per chip.
    unsafe {
        (
            clear_bit(0x6001_F000, 0x48, 0x64, 14),
            clear_bit(0x6000_8000, RTC_CONFIG, RTC_PROTECT, 12),
        )
    }
}

/// Initialize cache/MMU and suspend I-cache while mappings are changed.
/// # Safety
/// Call only in the single-core second-stage boot phase, executing from
/// bootloader IRAM, with interrupts/concurrent flash owners absent. Mapping
/// addresses must come from validated image segments and preserve boot memory.
pub unsafe fn cache_begin_mapping() -> u32 {
    // SAFETY: caller guarantees boot IRAM execution and exclusive mappings.
    unsafe {
        Cache_MMU_Init();
        Cache_Enable_ICache(0);
        Cache_Suspend_ICache()
    }
}

/// # Safety
/// Call only in the single-core second-stage boot phase, executing from
/// bootloader IRAM, with interrupts/concurrent flash owners absent. Mapping
/// addresses must come from validated image segments and preserve boot memory.
pub unsafe fn map_irom(vaddr: u32, paddr: u32, pages: u32) -> i32 {
    // SAFETY: caller validated image virtual/physical page ranges.
    unsafe { Cache_Ibus_MMU_Set(0, vaddr, paddr, 64, pages, 0) }
}

/// # Safety
/// Call only in the single-core second-stage boot phase, executing from
/// bootloader IRAM, with interrupts/concurrent flash owners absent. Mapping
/// addresses must come from validated image segments and preserve boot memory.
pub unsafe fn map_drom(vaddr: u32, paddr: u32, pages: u32) -> i32 {
    // SAFETY: caller validated image virtual/physical page ranges.
    unsafe { Cache_Dbus_MMU_Set(0, vaddr, paddr, 64, pages, 0) }
}

/// # Safety
/// Call only in the single-core second-stage boot phase, executing from
/// bootloader IRAM, with interrupts/concurrent flash owners absent. Mapping
/// addresses must come from validated image segments and preserve boot memory.
pub unsafe fn cache_finish_mapping(autoload: u32) {
    // SAFETY: caller guarantees boot IRAM execution and exclusive mappings.
    unsafe {
        Cache_Invalidate_ICache_All();
        Cache_Resume_ICache(autoload);
    }
}

pub fn delay_us(us: u32) {
    // SAFETY: delay ROM routine accepts any duration.
    unsafe { esp_rom_delay_us(us) };
}
