#![no_std]
//! Signed firmware manifests and public-key trust policies.
//!
//! The IAM1 manifest binds the target, version, size and digest to a signature.
//! Platforms supply the verifier and use these primitives for image admission.

pub mod error;
pub mod floor;
pub mod manifest;
pub mod policy;
pub mod profile;
pub mod verify;

pub use error::{AuthError, DecodeError, PolicyError};
pub use manifest::{
    Algorithm, Envelope, ImageFormat, KeyId, MAX_ENVELOPE, MAX_ENVELOPE_TEXT, Manifest, Mcu,
    Product, RSA_PSS_3072_PUBLIC_KEY_LEN, RSA_PSS_3072_SIGNATURE_LEN, RawManifest, decode_b64url,
    encode_b64url,
};
pub use policy::{KeyState, Target, TrustPolicy, TrustedKey};
pub use profile::{
    Admitted, AuthProfile, SignatureRequired, StagedClaim, Unsigned, UnsignedAllowed, UploadClaim,
};
#[cfg(feature = "verify-p256")]
pub use verify::P256Verifier;
pub use verify::{SignatureVerifier, VerifyError};

#[cfg(test)]
extern crate std;
