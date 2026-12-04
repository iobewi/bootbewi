//! Second-stage ESP bootloader using the partition table present in flash.
#![no_std]
#![no_main]

#[cfg(not(any(feature = "esp32c3", feature = "esp32s3")))]
compile_error!("select a supported ESP boot target feature");
#[cfg(all(feature = "esp32c3", feature = "esp32s3"))]
compile_error!("select exactly one ESP boot target feature");

mod config_flash;

use bootbewi::{BOOTDATA_LEN, SelectionError, TABLE_LEN, Table, TableError};
use core::{
    pin::pin,
    task::{Context, Poll, Waker},
};
use iobewi_esp_boot::hw;
use iobewi_esp_console::{Console as _, Primary};
use iobewi_firmware_image::Partition;
use iobewi_firmware_image::esp::{self as image, MemoryMap, Verify};
/// What `log!` can print. Text and hex only, on purpose: `core::fmt` (Debug,
/// padding, Unicode tables) costs ~10 KiB, and the whole bootloader has to
/// fit in the 32 KiB in front of the partition table.
trait Loggable {
    fn put(&self);
}

impl Loggable for &str {
    fn put(&self) {
        Primary.write_bytes(self.as_bytes());
    }
}

/// Printed as `0x` + 8 hex digits.
impl Loggable for u32 {
    fn put(&self) {
        let mut out = *b"0x00000000";
        for i in 0..8 {
            let nibble = ((*self >> ((7 - i) * 4)) & 0xF) as u8;
            out[2 + i] = if nibble < 10 {
                b'0' + nibble
            } else {
                b'a' + nibble - 10
            };
        }
        Primary.write_bytes(&out);
    }
}

macro_rules! log {
    ($($part:expr),+ $(,)?) => {{
        $( Loggable::put(&$part); )+
        Primary.write_bytes(b"\r\n");
    }};
}

// --- Flash layout from the resolved BootBeWI table -------------------------

mod geometry {
    include!(concat!(env!("OUT_DIR"), "/flash_geometry.rs"));
}
use geometry::TABLE_OFFSET as PARTITION_TABLE_OFFSET;

fn memory_map() -> MemoryMap {
    iobewi_esp_boot::MEMORY_MAP
}

// ROM/MMU/watchdog access is provided by iobewi-esp-boot, per chip.

enum BootError {
    FlashRead(u32),
    /// Missing, ambiguous or physically invalid layout.
    #[cfg(feature = "verified-boot")]
    InvalidLayout,
    PartitionTable(TableError),
    ConfigSpace(bootbewi::partition_store::PublishError),
    Selection(SelectionError),
    Image(u32),
    Mmu(i32),
    /// Verified boot: flash reads kept failing while checking the selected image.
    #[cfg(feature = "verified-boot")]
    Io,
}

/// Reads `out.len()` bytes at flash offset `offset`. The ROM reader wants
/// word-aligned offsets, buffers and lengths, so this reads aligned windows
/// and copies the requested bytes out of them.
fn flash_read(offset: u32, out: &mut [u8]) -> Result<(), BootError> {
    // SAFETY: sole ROM boot phase; flash ranges/images are validated before load.
    unsafe { hw::flash_read(offset, out) }.map_err(|e| match e {
        hw::FlashError::Read(at) => BootError::FlashRead(at),
        _ => BootError::FlashRead(offset),
    })
}

/// The image validator reads through this.
struct RomFlash;

impl image::Read for RomFlash {
    fn read(&mut self, offset: u32, buf: &mut [u8]) -> Result<(), ()> {
        flash_read(offset, buf).map_err(|_| ())
    }
}

/// Tell the ROM flash driver how large the physical flash is.
fn set_flash_size() -> Result<u32, BootError> {
    // SAFETY: sole ROM boot phase; flash ranges/images are validated before load.
    let size = unsafe { hw::set_flash_size_from_header() }.map_err(|e| match e {
        hw::FlashError::Read(at) => BootError::FlashRead(at),
        _ => BootError::FlashRead(0),
    })?;
    log!("boot: flash size ", size);
    Ok(size)
}

/// Re-attach/configure flash after an early ROM read failure.
fn flash_reinit() {
    // SAFETY: sole ROM boot phase; flash ranges/images are validated before load.
    let chip_size = unsafe { hw::flash_reinit() };
    log!("boot: re-attaching flash, chip_size=", chip_size);
}

#[cfg(feature = "verified-boot")]
mod verified {
    include!(concat!(env!("OUT_DIR"), "/verified_config.rs"));
}

/// The bootloader's flash reader as the boot-proof verifier sees it.
#[cfg(feature = "verified-boot")]
struct ProofReader;

#[cfg(feature = "verified-boot")]
impl iobewi_firmware_bootauth::SlotRead for ProofReader {
    fn read(
        &mut self,
        offset: u32,
        out: &mut [u8],
    ) -> Result<(), iobewi_firmware_bootauth::IoError> {
        flash_read(offset, out).map_err(|_| iobewi_firmware_bootauth::IoError)
    }
}

#[cfg(feature = "verified-boot")]
fn verify(part: Partition, map: &MemoryMap) -> Result<(), BootError> {
    use iobewi_esp_boot::rom_verify::{RomRsaPss3072, Sha256Backend};
    use iobewi_firmware_auth::{ImageFormat, Mcu, Product, Target};
    use iobewi_firmware_bootauth::{BootPolicy, Refusal, Verdict, VerifiedBoot};

    #[cfg(feature = "esp32c3")]
    const MCU: Mcu = Mcu::Esp32C3;
    #[cfg(feature = "esp32s3")]
    const MCU: Mcu = Mcu::Esp32S3;
    let target = Target {
        product: Product::new(verified::PRODUCT).ok_or(BootError::InvalidLayout)?,
        mcu: MCU,
        image_format: ImageFormat::EspApp,
        hw_variants: &verified::VARIANTS,
        min_security_version: verified::MIN_SECURITY_VERSION,
    };
    let policy =
        VerifiedBoot::<RomRsaPss3072, Sha256Backend>::new(target, &verified::PINS, RomRsaPss3072)
            .map_err(|_| BootError::InvalidLayout)?;
    log!(VerifiedBoot::<RomRsaPss3072, Sha256Backend>::LABEL);
    for _ in 0..3 {
        match image::validate(
            &mut RomFlash,
            part.offset,
            part.usable_size(),
            map,
            Verify::Structure,
        ) {
            Ok(image) => {
                let size =
                    image
                        .canonical_size(part.offset)
                        .ok_or(BootError::Image(image_error_code(
                            &image::ImageError::Truncated,
                        )))?;
                match policy.admit(&mut ProofReader, part) {
                    Verdict::Authentic(proof) if proof.signed_size() == Some(size) => return Ok(()),
                    Verdict::Authentic(_) => {
                        return Err(BootError::Image(100 + Refusal::BadSize.code()));
                    }
                    Verdict::Refused(refusal) => {
                        return Err(BootError::Image(100 + refusal.code()));
                    }
                    Verdict::Io => (),
                }
            }
            Err(image::ImageError::Read) => (),
            Err(error) => return Err(BootError::Image(image_error_code(&error))),
        }
        flash_reinit();
    }
    Err(BootError::Io)
}

fn boot() -> Result<core::convert::Infallible, BootError> {
    let flash_size = set_flash_size()?;
    let mut bytes = [0; TABLE_LEN];
    if flash_read(PARTITION_TABLE_OFFSET, &mut bytes).is_err() {
        flash_reinit();
        flash_read(PARTITION_TABLE_OFFSET, &mut bytes)?;
    }
    let table = Table::parse(&bytes, flash_size, PARTITION_TABLE_OFFSET)
        .map_err(BootError::PartitionTable)?;
    let mut record = [0; BOOTDATA_LEN];
    flash_read(table.bootdata_offset(), &mut record)?;
    let app = table.select(&record).map_err(BootError::Selection)?;
    log!("boot: APP ", app.name, " at ", app.partition.offset);
    #[cfg(not(feature = "verified-boot"))]
    log!("boot authentication: UNSIGNED");
    let map = memory_map();
    #[cfg(feature = "verified-boot")]
    verify(app.partition, &map)?;
    // ROM I/O completes inline and this stage owns every ConfigSpace lock.
    let mut context = Context::from_waker(Waker::noop());
    match pin!(config_flash::publish(&table)).poll(&mut context) {
        Poll::Ready(result) => result.map_err(BootError::ConfigSpace)?,
        Poll::Pending => {
            return Err(BootError::ConfigSpace(
                bootbewi::partition_store::PublishError::Record,
            ));
        }
    }
    load(app.partition, &map)
}

/// Loads the selected image and jumps to its entry point.
fn load(part: Partition, map: &MemoryMap) -> Result<core::convert::Infallible, BootError> {
    let image = image::validate(
        &mut RomFlash,
        part.offset,
        part.usable_size(),
        map,
        Verify::Structure,
    )
    .map_err(|error| BootError::Image(image_error_code(&error)))?;
    log!(
        "boot: image ok, segments=",
        image.count as u32,
        " entry=",
        image.entry
    );

    // Copy the RAM segments (validated: inside the map, clear of this bootloader).
    for seg in image.segments().iter().filter(|s| s.len > 0) {
        let Some(target) = seg.ram_target(map) else {
            continue;
        };
        let dst = target as *mut u8;
        let mut chunk = [0u8; 256];
        let mut copied = 0u32;
        while copied < seg.len {
            let n = (seg.len - copied).min(chunk.len() as u32) as usize;
            flash_read(seg.data_offset + copied, &mut chunk[..n])?;
            // SAFETY: validated RAM targets exclude the bootloader, stack and chunk;
            // each copy stays inside the validated segment.
            unsafe { core::ptr::copy_nonoverlapping(chunk.as_ptr(), dst.add(copied as usize), n) };
            copied += n as u32;
        }
    }

    // Flash MMU + cache for the DROM/IROM segments.
    // SAFETY: sole ROM boot phase; flash ranges/images are validated before load.
    let autoload = unsafe { hw::cache_begin_mapping() };
    for seg in image.segments().iter().filter(|s| s.len > 0) {
        let is_drom = map.drom.contains(&seg.load);
        if !(is_drom || map.irom.contains(&seg.load)) {
            continue;
        }
        let vaddr = seg.load & !(map.mmu_page - 1);
        let paddr = seg.data_offset & !(map.mmu_page - 1);
        let pages = (seg.len + (seg.load - vaddr)).div_ceil(map.mmu_page);
        let rc = if is_drom {
            // SAFETY: sole ROM boot phase; flash ranges/images are validated before load.
            unsafe { hw::map_drom(vaddr, paddr, pages) }
        } else {
            // SAFETY: sole ROM boot phase; flash ranges/images are validated before load.
            unsafe { hw::map_irom(vaddr, paddr, pages) }
        };
        log!(
            "boot: map ",
            vaddr,
            " <- flash ",
            paddr,
            " pages=",
            pages,
            " rc=",
            rc as u32
        );
        if rc != 0 {
            return Err(BootError::Mmu(rc));
        }
    }
    // SAFETY: sole ROM boot phase; flash ranges/images are validated before load.
    unsafe { hw::cache_finish_mapping(autoload) };

    log!("boot: jump ", image.entry);
    // Let the USB-Serial-JTAG FIFO drain before the application reconfigures it.
    hw::delay_us(50_000);
    // SAFETY: entry validated in an executable range; segments have been
    // loaded/mapped and no borrowed application memory survives the jump.
    let entry: extern "C" fn() -> ! = unsafe { core::mem::transmute(image.entry as usize) };
    entry()
}

/// A stable number per refusal reason (no `Debug`: it costs code size).
fn image_error_code(e: &image::ImageError) -> u32 {
    use image::ImageError::*;
    match e {
        Read => 1,
        BadMagic(_) => 2,
        BadChip(_) => 3,
        BadSegmentCount(_) => 4,
        SegmentOutsidePartition(_) => 5,
        BadLoadRange(_) => 6,
        Misaligned(_) => 7,
        OverlapsBootloader(_) => 8,
        BadEntry => 9,
        Truncated => 10,
        BadChecksum => 11,
        HashMissing => 12,
        BadHash => 13,
    }
}

/// One line per failure, with the offending value where there is one.
fn report(e: &BootError) {
    match e {
        BootError::FlashRead(at) => log!("boot: FAILED flash read at ", *at),
        #[cfg(feature = "verified-boot")]
        BootError::InvalidLayout => log!("boot: FAILED invalid trust settings"),
        BootError::PartitionTable(error) => log!("boot: FAILED partition table: ", error.message()),
        BootError::ConfigSpace(error) => {
            use bootbewi::partition_store::PublishError::*;
            match error {
                Partition => log!("boot: FAILED missing or invalid boot-config partition"),
                Admission => log!("boot: FAILED boot-config geometry"),
                Mount => log!("boot: FAILED boot-config mount"),
                Format => log!("boot: FAILED boot-config initialization"),
                Record => log!("boot: FAILED ConfigSpace table publication"),
            }
        }
        BootError::Selection(error) => log!("boot: FAILED bootdata: ", error.message()),
        BootError::Image(why) => log!("boot: FAILED image admission, reason ", *why),
        BootError::Mmu(rc) => log!("boot: FAILED MMU rc ", *rc as u32),
        #[cfg(feature = "verified-boot")]
        BootError::Io => log!("boot: HALT, flash read errors while verifying, nothing written"),
    }
}

/// Clear the ROM flash-boot watchdog mode before handing control to the application.
fn clear_flashboot_watchdogs() -> (u32, u32) {
    // SAFETY: sole ROM boot phase; flash ranges/images are validated before load.
    unsafe { hw::clear_flashboot_watchdogs() }
}

#[esp_hal::main]
fn main() -> ! {
    // First thing: the ROM's watchdogs are already ticking.
    let (tg0_wdt, rtc_wdt) = clear_flashboot_watchdogs();
    // Keep the geometry stamp in the image: the packaging tools compare it with the table.
    core::hint::black_box(&geometry::STAMP);
    // Keep the console stamp in the image: the packaging tools compare it with the application's.
    core::hint::black_box(&iobewi_esp_console::STAMP);
    esp_hal::init(esp_hal::Config::default());
    esp_alloc::heap_allocator!(size: 16 * 1024);
    log!("\r\niobewi-esp-bootloader ", env!("CARGO_PKG_VERSION"));
    log!(
        "boot: wdt tg0=",
        tg0_wdt,
        " rtc=",
        rtc_wdt,
        " (flashboot bits cleared)"
    );
    // `boot` only ever returns on failure (success ends in a jump).
    let Err(e) = boot();
    report(&e);
    // Nothing safe left to do; stay put so the message can be read.
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
#[cfg_attr(not(feature = "diag-panic"), allow(unused_variables))]
fn panic(info: &core::panic::PanicInfo) -> ! {
    // The console is stateless: this needs no logger and no state of ours. (Bench: its output is
    // observed after `esp_hal::init`; before it, it is not measured.) The
    // location is not printed: keeping every panic site's file name costs ~2.5 KiB of a 32 KiB image.
    log!("boot: PANIC");
    // Diagnostic build only (`diag-panic`): where it happened. Not the message: that would pull in
    // `core::fmt`. A CPU exception or an unhandled interrupt panics too, from the runtime's own
    // handler: the location then names that handler (see `diag`) and not the faulting code.
    #[cfg(feature = "diag-panic")]
    if let Some(at) = info.location() {
        log!(
            "boot: at ",
            at.file(),
            " line ",
            at.line(),
            " col ",
            at.column()
        );
    }
    loop {
        core::hint::spin_loop();
    }
}

/// What the default exception handlers of the Xtensa runtime hide. They panic with the cause and
/// the register frame in the *message*, which this image does not print; these replace them and
/// print the numbers that matter, with no formatting code: the cause, where it happened (`pc`,
/// to be looked up in the ELF of this exact image), the stack pointer (a stack overflow shows
/// as `sp` below the end of `.bss`) and the faulting address. Then they stop, like the panic handler.
#[cfg(all(feature = "diag-panic", target_arch = "xtensa"))]
mod diag {
    use super::Loggable;
    use iobewi_esp_console::{Console as _, Primary};

    // xtensa-lx-rt's `Context` is `repr(C)`, all `u32`: PC, PS, A0..A15, SAR, EXCCAUSE, EXCVADDR.
    const PC: usize = 0;
    const PS: usize = 1;
    const A0: usize = 2;
    const A1: usize = 3;
    const EXCVADDR: usize = 20;

    fn stop(kind: &str, cause: u32, frame: &[u32; 21]) -> ! {
        log!(
            "boot: ",
            kind,
            " cause=",
            cause,
            " pc=",
            frame[PC],
            " ps=",
            frame[PS],
            " a0=",
            frame[A0],
            " sp=",
            frame[A1],
            " vaddr=",
            frame[EXCVADDR]
        );
        loop {
            core::hint::spin_loop();
        }
    }

    #[unsafe(export_name = "__user_exception")]
    extern "C" fn user_exception(cause: u32, frame: &[u32; 21]) -> ! {
        stop("EXCEPTION", cause, frame)
    }

    #[unsafe(export_name = "__double_exception")]
    extern "C" fn double_exception(cause: u32, frame: &[u32; 21]) -> ! {
        stop("DOUBLE EXCEPTION", cause, frame)
    }
}
