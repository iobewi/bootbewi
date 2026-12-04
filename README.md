# BootBeWI

ESP32 second-stage bootloader in Rust. It selects and loads an application using the partition table installed in flash.

## Precompiled binaries

The [Bootloader workflow](https://github.com/iobewi/bootbewi/actions/workflows/build-bootloader.yml)
publishes a package for ESP32-C3 and ESP32-S3. Each package includes
`bootbewi.bin`, its ELF, and a manifest recording the commit, SHA-256, bootloader
offset, partition table offset and declared flash capacity. The standard
packages are DIO images for 4 MiB flash with the table at `0x8000`. Use the
manifest's offsets when generating the ESP-IDF table and planning installation.

The same binary accepts different CSV layouts within that geometry. At boot
it reads the table from flash, verifies its ESP-IDF MD5 record, checks bounds,
alignment, overlaps and unique names, and considers all APP entries regardless
of subtype. The generic build validates the selected ESP image's structure.

## Boot selection

The table requires a DATA partition named `bootdata`, at least 4 KiB. Its
first 24 bytes are an ESP-independent selector:

| Offset | Size | Meaning |
| --- | ---: | --- |
| 0 | 4 | ASCII `IBD1` |
| 4 | 16 | Exact APP name, zero-padded if shorter |
| 20 | 4 | Little-endian CRC-32 (zlib, initial value zero) of bytes 0–19 |

A record filled with `0xff` selects the sole APP. With multiple APP entries,
initialize the selector explicitly. Unknown names, invalid records, invalid tables
and refused images stop the boot with a UART0 diagnostic. Each APP keeps its final
4 KiB sector available for an optional boot proof.

## Local build

Install the ESP Rust toolchain for S3, or nightly Rust with `rust-src` for C3,
and `esptool==5.5.0`. Build from the repository root:

```sh
bash scripts/build-bootloader.sh esp32s3 target/bootbewi-s3
```

`FLASH_SIZE` selects the value encoded in the image header. The inherited
ROM adapter uses that value as its flash capacity bound. Choose it to match
the hardware. The linker enforces the chip's memory windows. The build tool
rejects an image that would overlap its partition table.

### Optional verified build

Use [the local build example](examples/build-verified.sh) with
`IOBEWI_BOOT_PINNED_KEYS`, `IOBEWI_BOOT_PRODUCT` and `IOBEWI_BOOT_VARIANTS`
set for the product. `IOBEWI_BOOT_MIN_SECURITY_VERSION` is optional.

```sh
bash examples/build-verified.sh esp32s3 target/bootbewi-s3-verified
```

This example uses the [application boot proof](crates/bootauth/src/boot_proof.rs)
stored in the last sector of the selected APP partition.
The verified S3 example places the table at `0x10000` by default to give the
verifier more room. Use the resulting manifest's offset. It verifies the
selected application image using the configured trust settings.
The table's MD5 and selector's CRC detect corruption. Product provisioning
controls which table and selector are installed.

Use the host tool to generate or inspect a boot proof. The `sign` command
writes a 4 KiB sector to `OUT_PREFIX.boot-proof.bin`.

```sh
cargo run -p iobewi-firmware-bootauth --features host-sign --example boot_proof_pack -- \
  sign KEY.pem APP.bin PRODUCT esp32s3 VARIANT SECURITY_VERSION OUT_PREFIX
```

The boot proof sector starts with `BPRF` (Boot Proof), followed by the
format version.

## Workspace and tests

| Crate | Responsibility |
| --- | --- |
| [`iobewi-esp-boot`](crates/esp-boot) | ESP32 ROM adapters, load memory maps, and hardware verification backends |
| [`iobewi-firmware-image`](crates/image) | ESP application image validation and shared region and checksum primitives |
| [`iobewi-firmware-auth`](crates/auth) | Signed manifest format and trust checks |
| [`iobewi-firmware-bootauth`](crates/bootauth) | Reading and verifying the proof at the end of the selected APP partition |

The workspace owns these crates. `rust-mcu-libs` provides the shared ESP-IDF
partition reader, physical region checks and console. ConfigSpace uses the same
partition reader.

The host CI covers single-APP and multi-APP selection, ESP image validation,
signed proofs, and the ROM SHA adapter model. The hardware qualification goal
is to boot the same S3 binary with one and five APP entries.

The second-stage loader and linker scripts were adapted from the
[reviewed rust-ota prototype](https://github.com/iobewi/rust-ota/tree/643074294078c7b29c8bebbf6e3ad5df266947bd).
The four crates above retain the MIT provenance of
[rust-ota at 20d8a660](https://github.com/iobewi/rust-ota/tree/20d8a6601664b746c914fc887c67d712efe50b2a).
