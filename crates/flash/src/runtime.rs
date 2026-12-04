//! Process-wide ESP flash owner for the application phase.
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embedded_storage::nor_flash::{ErrorType, MultiwriteNorFlash, NorFlash, ReadNorFlash};
pub use esp_hal::peripherals::FLASH as FlashPeripheral;
use esp_hal::peripherals::FLASH;
use esp_storage::FlashStorage;
use static_cell::StaticCell;

/// The one process-wide flash capability shared by ESP platform backends.
pub type SharedFlash = Mutex<CriticalSectionRawMutex, EspFlash>;

/// Exclusive access to the physical ESP flash.
pub struct EspFlash {
    storage: FlashStorage<'static>,
}

static FLASH: StaticCell<SharedFlash> = StaticCell::new();

/// Construct the process-wide flash owner. Call exactly once per firmware image.
pub fn init(flash: FLASH<'static>) -> &'static SharedFlash {
    // esp-storage sizes the flash with the hardware RDID command, which applies
    // SPI1's USER phases. After a ROM-configured DIO boot, USER holds the read
    // phases the ROM read path relies on; measured on ESP32-S3: RDID then returns
    // a shifted ID (capacity 0), and with USER cleared it returns the real ID.
    // Clear USER only for sizing and restore it for the reads. Not measured on C3.
    #[cfg(feature = "esp32s3")]
    let user = esp_hal::peripherals::SPI1::regs().user().read().bits();
    #[cfg(feature = "esp32s3")]
    // SAFETY: before the sole FlashStorage exists, so SPI1 has no other user.
    esp_hal::peripherals::SPI1::regs()
        .user()
        .write(|w| unsafe { w.bits(0) });
    let storage = FlashStorage::new(flash);
    #[cfg(feature = "esp32s3")]
    // SAFETY: as above; restores the ROM read configuration bit for bit.
    esp_hal::peripherals::SPI1::regs()
        .user()
        .write(|w| unsafe { w.bits(user) });
    // Park a running second core around writes/erases, then resume it. The
    // driver checks the core state, independently of whether it runs a Workload.
    // Current-core interrupt masking is provided separately by esp-storage
    // feature `critical-section`. Keep the single owner and shared mutex.
    #[cfg(feature = "esp32s3")]
    let storage = storage.multicore_auto_park();
    FLASH.init(Mutex::new(EspFlash { storage }))
}

impl ErrorType for EspFlash {
    type Error = <FlashStorage<'static> as ErrorType>::Error;
}

impl ReadNorFlash for EspFlash {
    const READ_SIZE: usize = <FlashStorage<'static> as ReadNorFlash>::READ_SIZE;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.storage.read(offset, bytes)
    }

    fn capacity(&self) -> usize {
        self.storage.capacity()
    }
}

impl NorFlash for EspFlash {
    const WRITE_SIZE: usize = <FlashStorage<'static> as NorFlash>::WRITE_SIZE;
    const ERASE_SIZE: usize = <FlashStorage<'static> as NorFlash>::ERASE_SIZE;

    fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        self.storage.erase(from, to)
    }

    /// Programs words in place, without an implicit erase. `FlashStorage::write`
    /// (the inherent method that a plain `self.storage.write` resolves to) is a
    /// sector read-modify-erase-write: it breaks the `NorFlash` contract that EKV
    /// and the otadata commit-last ordering rely on, and costs one sector erase per call.
    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        self.storage.write_nor(offset, bytes)
    }
}

impl MultiwriteNorFlash for EspFlash {}
