use std::{env, fs, path::PathBuf};

fn main() {
    let c3 = env::var_os("CARGO_FEATURE_ESP32C3").is_some();
    let s3 = env::var_os("CARGO_FEATURE_ESP32S3").is_some();
    let runtime = env::var_os("CARGO_FEATURE_RUNTIME_S3").is_some();
    if c3 != s3 || runtime {
        flash_geometry(if runtime { 0x20000 } else { 0x8000 });
    }
    if runtime {
        let dir = env::var("CARGO_MANIFEST_DIR").unwrap();
        println!("cargo:rustc-link-search={dir}/linker");
        for arg in [
            "-Wl,--defsym=BOOTBEWI_RUNTIME=1",
            "-Tiobewi-esp-boot-esp32s3.x",
        ] {
            println!("cargo:rustc-link-arg-examples={arg}");
        }
        println!("cargo:rerun-if-changed=linker/iobewi-esp-boot-esp32s3.x");
    }
    if c3 != s3 {
        let linker = if c3 {
            "iobewi-esp-boot-esp32c3.x"
        } else {
            "iobewi-esp-boot-esp32s3.x"
        };
        let dir = env::var("CARGO_MANIFEST_DIR").unwrap();
        println!("cargo:rustc-link-search={dir}/linker");
        println!("cargo:rustc-link-arg-bin=bootbewi=-T{linker}");
        println!("cargo:rerun-if-changed=linker/{linker}");
    }
    verified_boot_config();
}

fn flash_geometry(default_offset: u32) {
    const VARIABLE: &str = "BOOTBEWI_PARTITION_TABLE_OFFSET";
    println!("cargo:rerun-if-env-changed={VARIABLE}");
    let offset = match env::var(VARIABLE) {
        Ok(value) => {
            let value = value.trim();
            match value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"))
            {
                Some(hex) => u32::from_str_radix(hex, 16),
                None => value.parse(),
            }
            .expect("partition table offset must be an integer")
        }
        Err(env::VarError::NotPresent) => default_offset,
        Err(error) => panic!("{VARIABLE}: {error}"),
    };
    assert!(
        offset != 0 && offset.is_multiple_of(4096) && offset.checked_add(4096).is_some(),
        "partition table must occupy a complete aligned flash sector",
    );
    let stamp = format!("IOBEWI-GEOMETRY table={offset:#010x}\0");
    let source = format!(
        "pub const TABLE_OFFSET: u32 = {offset:#x};\n\
         pub static STAMP: [u8; {}] = *b{stamp:?};\n",
        stamp.len(),
    );
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("flash_geometry.rs");
    fs::write(out, source).unwrap();
}

/// What a verified bootloader trusts is fixed when it is built: the SHA-256 of each pinned key
/// encoding (1 to 3), the product tag, the allowed hardware variants and a minimum security
/// version. Nothing has a default: a verified bootloader that trusts nothing, or that was
/// configured by accident, must not build.
fn verified_boot_config() {
    for name in [
        "IOBEWI_BOOT_PINNED_KEYS",
        "IOBEWI_BOOT_PRODUCT",
        "IOBEWI_BOOT_VARIANTS",
        "IOBEWI_BOOT_MIN_SECURITY_VERSION",
    ] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    if env::var_os("CARGO_FEATURE_VERIFIED_BOOT").is_none() {
        return;
    }
    let need = |name: &str| {
        env::var(name).unwrap_or_else(|_| panic!("`verified-boot` needs {name} at build time"))
    };
    let pins: Vec<[u8; 32]> = need("IOBEWI_BOOT_PINNED_KEYS")
        .split(',')
        .map(|hex| {
            let hex = hex.trim();
            assert!(
                hex.len() == 64,
                "a pin is 64 hex digits (SHA-256 of the key encoding)"
            );
            let mut pin = [0u8; 32];
            for (i, byte) in pin.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("pin is hexadecimal");
            }
            assert!(
                pin != [0u8; 32],
                "an all-zero pin is a placeholder, not a key"
            );
            pin
        })
        .collect();
    assert!((1..=3).contains(&pins.len()), "pin 1 to 3 keys");
    let product = need("IOBEWI_BOOT_PRODUCT");
    assert!(
        (1..=16).contains(&product.len()) && product.bytes().all(|b| (0x21..=0x7e).contains(&b)),
        "product tag: 1 to 16 printable ASCII characters"
    );
    let variants: Vec<u16> = need("IOBEWI_BOOT_VARIANTS")
        .split(',')
        .map(|v| v.trim().parse().expect("variants are decimal u16 values"))
        .collect();
    assert!(
        (1..=4).contains(&variants.len()),
        "allow 1 to 4 hardware variants"
    );
    let min_security: u32 = env::var("IOBEWI_BOOT_MIN_SECURITY_VERSION")
        .map(|v| {
            v.trim()
                .parse()
                .expect("minimum security version is a decimal u32")
        })
        .unwrap_or(0);

    let pins_src: String = pins
        .iter()
        .map(|p| format!("{:?},", p))
        .collect::<Vec<_>>()
        .join("");
    let variants_src: String = variants.iter().map(|v| format!("{v},")).collect();
    let source = format!(
        "pub static PINS: [[u8; 32]; {}] = [{}];\n\
         pub const PRODUCT: &str = {:?};\n\
         pub static VARIANTS: [u16; {}] = [{}];\n\
         pub const MIN_SECURITY_VERSION: u32 = {};\n",
        pins.len(),
        pins_src,
        product,
        variants.len(),
        variants_src,
        min_security
    );
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("verified_config.rs");
    fs::write(out, source).unwrap();
}
