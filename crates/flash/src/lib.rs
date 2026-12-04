#![no_std]
//! Physical flash access. Each firmware image selects its phase's flash owner.

#[cfg(any(
    all(feature = "boot-rom", any(feature = "esp32c3", feature = "esp32s3")),
    all(feature = "esp32c3", feature = "esp32s3"),
))]
compile_error!("select one flash backend");

#[cfg(feature = "boot-rom")]
pub mod boot;

#[cfg(any(feature = "esp32c3", feature = "esp32s3"))]
mod runtime;
#[cfg(any(feature = "esp32c3", feature = "esp32s3"))]
pub use runtime::{EspFlash, FlashPeripheral, SharedFlash, init};
