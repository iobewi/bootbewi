//! Host tool: RSA-PSS 3072 keys, IAM1 envelopes and application boot proof sectors for VerifiedBoot.
//!
//!   boot_proof_pack keygen PRIVATE_KEY.pem            writes the key (mode 0600), prints the pin
//!   boot_proof_pack pin PRIVATE_KEY.pem               prints the pin (SHA-256 of the key encoding)
//!   boot_proof_pack keyhex PRIVATE_KEY.pem            prints the public key encoding (1552 hex digits),
//!                                                the value of IOBEWI_OTA_SIGNING_RSA_KEY
//!   boot_proof_pack sign PRIVATE_KEY.pem IMAGE.bin PRODUCT MCU VARIANT SECURITY_VERSION OUT_PREFIX
//!                                                writes OUT_PREFIX.env (IAM1 envelope, base64url
//!                                                text for `X-Image-Manifest`) and
//!                                                OUT_PREFIX.boot-proof.bin (the 4096-byte proof sector)
//!   boot_proof_pack inspect SECTOR.boot-proof.bin               decodes a proof sector (no key needed)
//!   boot_proof_pack verify IMAGE.bin SECTOR.boot-proof.bin PIN PRODUCT MCU VARIANT MIN_SECURITY_VERSION [SLOT_SIZE]
//!                                                runs the boot stage's own check (`VerifiedBoot::admit`) on
//!                                                a slot rebuilt in memory from these two files
//!
//! MCU is `esp32c3` or `esp32s3`. The private key never leaves the machine that runs `sign`.

use std::{env, fs, process::exit};

use iobewi_firmware_auth::{
    Algorithm, ImageFormat, KeyId, Manifest, Mcu, Product, encode_b64url, manifest::MANIFEST_LEN,
};
use iobewi_firmware_bootauth::{boot_proof, host::HostKey};
use sha2::{Digest as _, Sha256};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn die(message: &str) -> ! {
    eprintln!("{message}");
    exit(2)
}

fn load(path: &str) -> HostKey {
    let pem = fs::read_to_string(path).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    HostKey::from_pem(&pem).unwrap_or_else(|| die("not an RSA-3072 PKCS#8 PEM key"))
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["keygen", path] => {
            let key = HostKey::generate();
            #[cfg(unix)]
            {
                use std::io::Write as _;
                use std::os::unix::fs::OpenOptionsExt;
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .unwrap_or_else(|e| die(&format!("{path}: {e}")));
                file.write_all(key.to_pem().as_bytes()).unwrap();
            }
            #[cfg(not(unix))]
            fs::write(path, key.to_pem()).unwrap();
            println!("key_id={}", hex(&KeyId::of(&key.public_struct).0));
            println!("pin={}", hex(&key.fingerprint()));
        }
        ["pin", path] => {
            let key = load(path);
            println!("key_id={}", hex(&KeyId::of(&key.public_struct).0));
            println!("pin={}", hex(&key.fingerprint()));
        }
        ["keyhex", path] => println!("{}", hex(&load(path).public_struct)),
        ["sign", path, image, product, mcu, variant, security, out] => {
            let key = load(path);
            let image = fs::read(image).unwrap_or_else(|e| die(&format!("{image}: {e}")));
            let manifest = Manifest {
                algorithm: Algorithm::RsaPss3072Sha256,
                image_format: ImageFormat::EspApp,
                mcu: match *mcu {
                    "esp32c3" => Mcu::Esp32C3,
                    "esp32s3" => Mcu::Esp32S3,
                    _ => die("MCU must be esp32c3 or esp32s3"),
                },
                key_id: KeyId::of(&key.public_struct),
                product: Product::new(product).unwrap_or_else(|| die("bad product tag")),
                hw_variant: variant.parse().unwrap_or_else(|_| die("bad variant")),
                security_version: security
                    .parse()
                    .unwrap_or_else(|_| die("bad security version")),
                size: u32::try_from(image.len()).unwrap_or_else(|_| die("image too large")),
                digest: iobewi_firmware_image::Digest(Sha256::digest(&image).into()),
            };
            let envelope = key.envelope(&manifest);
            let mut text = vec![0u8; iobewi_firmware_auth::MAX_ENVELOPE_TEXT];
            let n = encode_b64url(&envelope, &mut text).unwrap();
            fs::write(format!("{out}.env"), &text[..n]).unwrap();
            let mut scratch = [0u8; boot_proof::MAX_PAYLOAD];
            let write = boot_proof::Write::new(
                Algorithm::RsaPss3072Sha256,
                &envelope,
                &key.public_struct,
                &mut scratch,
            )
            .unwrap();
            let mut sector = vec![0xFFu8; boot_proof::SECTOR];
            sector[..boot_proof::OFF_COMMIT].copy_from_slice(&write.head);
            sector[boot_proof::OFF_COMMIT..boot_proof::HEADER_LEN]
                .copy_from_slice(&boot_proof::COMMIT.to_le_bytes());
            sector[boot_proof::HEADER_LEN..boot_proof::HEADER_LEN + write.payload.len()]
                .copy_from_slice(write.payload);
            fs::write(format!("{out}.boot-proof.bin"), &sector).unwrap();
            println!("size={} digest={}", image.len(), hex(&manifest.digest.0));
        }
        [
            "verify",
            image,
            sector,
            pin,
            product,
            mcu,
            variant,
            min_security,
            rest @ ..,
        ] => {
            use iobewi_firmware_auth::Target;
            use iobewi_firmware_bootauth::host::{HostRsaVerifier, HostSha256};
            use iobewi_firmware_bootauth::{BootPolicy, IoError, SlotRead, Verdict, VerifiedBoot};
            use iobewi_firmware_image::Partition;
            struct Memory(Vec<u8>);
            impl SlotRead for Memory {
                fn read(&mut self, offset: u32, out: &mut [u8]) -> Result<(), IoError> {
                    let at = offset as usize;
                    out.copy_from_slice(self.0.get(at..at + out.len()).ok_or(IoError)?);
                    Ok(())
                }
            }
            let size: u32 = rest.first().map_or(0x1b0000, |s| {
                u32::from_str_radix(s.trim_start_matches("0x"), 16)
                    .unwrap_or_else(|_| die("bad slot size"))
            });
            let slot = Partition { offset: 0, size };
            let (image, sector) = (
                fs::read(image).unwrap_or_else(|e| die(&format!("{image}: {e}"))),
                fs::read(sector).unwrap_or_else(|e| die(&format!("{sector}: {e}"))),
            );
            if sector.len() != boot_proof::SECTOR || image.len() > slot.usable_size() as usize {
                die("proof sector must be 4096 bytes and the image must fit the usable slot");
            }
            let mut memory = vec![0xFFu8; size as usize];
            memory[..image.len()].copy_from_slice(&image);
            memory[slot.proof_offset() as usize..].copy_from_slice(&sector);
            let mut pin_bytes = [0u8; 32];
            for (i, byte) in pin_bytes.iter_mut().enumerate() {
                *byte = u8::from_str_radix(pin.get(2 * i..2 * i + 2).unwrap_or("zz"), 16)
                    .unwrap_or_else(|_| die("pin is 64 hex digits"));
            }
            let variants = [variant
                .parse::<u16>()
                .unwrap_or_else(|_| die("bad variant"))];
            let target = Target {
                product: Product::new(product).unwrap_or_else(|| die("bad product tag")),
                mcu: match *mcu {
                    "esp32c3" => Mcu::Esp32C3,
                    "esp32s3" => Mcu::Esp32S3,
                    _ => die("MCU must be esp32c3 or esp32s3"),
                },
                image_format: ImageFormat::EspApp,
                hw_variants: &variants,
                min_security_version: min_security
                    .parse()
                    .unwrap_or_else(|_| die("bad security version")),
            };
            let pins = [pin_bytes];
            let policy =
                VerifiedBoot::<HostRsaVerifier, HostSha256>::new(target, &pins, HostRsaVerifier)
                    .unwrap_or_else(|e| die(&format!("policy: {e:?}")));
            match policy.admit(&mut Memory(memory), slot) {
                Verdict::Authentic(a) => println!(
                    "authentic: signed size {:?}, key {:?}",
                    a.signed_size(),
                    a.key_id()
                ),
                other => {
                    println!("REFUSED: {other:?}");
                    exit(1)
                }
            }
        }
        ["inspect", path] => {
            let sector = fs::read(path).unwrap_or_else(|e| die(&format!("{path}: {e}")));
            if sector.len() != boot_proof::SECTOR {
                die("a proof sector is exactly 4096 bytes");
            }
            let head: [u8; boot_proof::HEADER_LEN] =
                sector[..boot_proof::HEADER_LEN].try_into().unwrap();
            println!("header: {:?}", boot_proof::classify(&head));
            if let boot_proof::Header::Committed { algorithm, .. } = boot_proof::classify(&head) {
                let n = boot_proof::envelope_len(algorithm);
                let base = boot_proof::HEADER_LEN;
                println!(
                    "{:?}",
                    iobewi_firmware_auth::Manifest::decode(&sector[base..base + MANIFEST_LEN])
                );
                println!(
                    "key pin: {}",
                    hex(&Sha256::digest(
                        &sector[base + n..base + boot_proof::payload_len(algorithm)]
                    ))
                );
            }
        }
        _ => die(
            "usage: boot_proof_pack keygen KEY | pin KEY | keyhex KEY | verify IMAGE SECTOR PIN PRODUCT MCU VARIANT MINSEC | sign KEY IMAGE PRODUCT MCU VARIANT SECVER OUT | inspect SECTOR",
        ),
    }
}
