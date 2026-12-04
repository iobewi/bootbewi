#![no_std]
//! Boot-time authenticity of an application image.
//!
//! The verified profile authenticates the image against its proof in the final
//! partition sector. It uses the public-key pins and target policy provided by
//! the bootloader build. The platform supplies the signature and hash backends.

pub mod boot_proof;
pub mod policy;
#[cfg(feature = "soft-sha256")]
pub mod soft;
pub mod traits;
pub mod verdict;

#[cfg(feature = "host-sign")]
extern crate std;
#[cfg(feature = "host-sign")]
pub mod host;

pub use policy::{BootPolicy, ConfigError, UnsignedBoot, VerifiedBoot};
#[cfg(feature = "soft-sha256")]
pub use soft::SoftSha256;
pub use traits::{Aligned, IoError, Sha256Stream, SlotRead};
pub use verdict::{Authentic, Refusal, Verdict};
