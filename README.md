# BootBeWI

BootBeWI provides the flash, partition table, and persistent configuration
infrastructure for ESP32 firmware written in Rust.

## Storage model

- The flash owner serializes physical access. Application storage adapters
  borrow that owner and work within their assigned regions.
- `partitions.bin` in flash is the runtime source of partition geometry.
  `bootbewi-partitions` validates the table and exposes its entries.
- ConfigSpace stores named component data on EKV. The caller supplies the
  configuration partition and the manifest of named spaces. A component
  claims its space through ConfigManager and owns its value encoding.

The standalone loader uses the same partition parser to choose an APP with
`bootdata`. The S3 runtime smoke example exercises the storage path in one
image containing both startup and product code. UART0 reports startup and
storage diagnostics.

## Precompiled binaries

The [Bootloader workflow](https://github.com/iobewi/bootbewi/actions/workflows/build-bootloader.yml)
publishes a package for ESP32-C3 and ESP32-S3. Each package includes
`bootbewi.bin`, its ELF, and a manifest recording the commit, SHA-256, bootloader
offset, partition table offset and declared flash capacity. The standard
packages are DIO images for 4 MiB flash with the BootBeWI partition table at
`0x8000`. Use the manifest's offsets when generating `partitions.bin` from
`partitions.csv` and planning installation.

The same binary accepts different CSV layouts within that geometry. At boot
it reads the table from flash, verifies its MD5 record, checks bounds,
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

## Flash access

The workspace's `bootbewi-esp-flash` crate owns physical flash operations. BootBeWI
takes one ROM-backed `BootFlash` to read the table and application image.
The flash owner's programming and erase APIs check alignment and flash bounds
before calling the ROM.

For applications, the same crate exposes a single shared flash owner through
its `esp32c3` or `esp32s3` feature. The application backend uses an exclusive
flash peripheral and serializes access to it. Its NOR programming operation
writes in place and leaves sector erasure explicit. The bootloader selects
`boot-rom` and uses only the ROM backend.

## ConfigSpace

ConfigSpace is the workspace's generic persistent store for bootloader and
application data. A component declares a named space and a byte budget, then
uses the same API to load, commit or clear its value. Each component owns the
meaning and encoding of its bytes.

## Reading the partition table from an application

The standalone `bootbewi-partitions` crate provides the read-only table API.
Read `bootbewi_partitions::TABLE_LEN` bytes at the partition table offset in
the bootloader manifest, using the application flash owner. Pass the bytes, actual
flash capacity and table offset to `PartitionTable::parse()`. The resulting
`PartitionTable::entries()` yields every name, type, subtype, offset, size and flag.
Applications read the same authoritative `partitions.bin` as the bootloader.

## Console

The workspace owns the portable `bootbewi-console` contract and the
`bootbewi-esp-console` adapter. Both the second stage and the S3 runtime use
the configured primary transport, UART0 in the reference builds. Product
code in the single-image runtime receives this console in `Services::console`
and can use the `Console` byte-output contract or its `Writer` adapter
for formatted text.

## Single-image runtime for S3

The [runtime smoke firmware](examples/runtime-smoke/README.md) puts BootBeWI
startup and product code in one ROM-loadable image. The product declares its
ConfigSpace region and the spaces it needs, then passes its entry function to
`runtime::run()`. BootBeWI initializes the flash owner, validates the table
through `PartitionTable::parse()`, mounts ConfigSpace and gives the product
the table, a ConfigManager and the platform console. The smoke layout contains only a DATA entry
for configuration. The runtime initializes that store on wholly erased flash;
it reports other mount failures.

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
`BOOTBEWI_PARTITION_TABLE_OFFSET` overrides the packaged table address.

### Optional verified build

Use [the local build example](examples/build-verified.sh) with
`IOBEWI_BOOT_PINNED_KEYS`, `IOBEWI_BOOT_PRODUCT` and `IOBEWI_BOOT_VARIANTS`
set for the product. `IOBEWI_BOOT_MIN_SECURITY_VERSION` is optional.

```sh
bash examples/build-verified.sh esp32s3 target/bootbewi-s3-verified
```

This example uses the [application boot proof](crates/bootauth/src/boot_proof.rs)
stored in the last sector of the selected APP partition.
The verified S3 example places the table at `0x10000` by default.
It verifies the selected application image using the configured trust settings.
The table's MD5 and selector's CRC detect corruption. Product provisioning
controls which table and selector are installed.

Use the host tool to generate or inspect a boot proof. The `sign` command
writes a 4 KiB sector to `OUT_PREFIX.boot-proof.bin`.

```sh
cargo run -p bootbewi-boot-auth --features host-sign --example boot_proof_pack -- \
  sign KEY.pem APP.bin PRODUCT esp32s3 VARIANT SECURITY_VERSION OUT_PREFIX
```

The boot proof sector starts with `BPRF` (Boot Proof), followed by the
format version.

## Workspace and tests

| Crate | Responsibility |
| --- | --- |
| [`bootbewi-esp-boot`](crates/esp-boot) | ESP32 ROM adapters, load memory maps, and hardware verification backends |
| [`bootbewi-image`](crates/image) | ESP application image validation and shared region and checksum primitives |
| [`bootbewi-auth`](crates/auth) | Signed manifest format and trust checks |
| [`bootbewi-boot-auth`](crates/bootauth) | Reading and verifying the proof at the end of the selected APP partition |
| [`bootbewi-esp-flash`](crates/flash) | Exclusive physical flash access in the bootloader and applications |
| [`bootbewi-console`](crates/console) | Platform-independent console contract and buffers |
| [`bootbewi-esp-console`](crates/esp-console) | ESP32 console transports and diagnostics |
| [`bootbewi-partitions`](crates/partitions) | Decoding and validation of installed partition tables |
| [`bootbewi-config-space`](crates/config-space) | Generic persistent storage for named component data on EKV |

The workspace owns ConfigSpace core, imported from
[`rust-mcu-libs` at `79ce788`](https://github.com/iobewi/rust-mcu-libs/tree/79ce788a6bda7b1e31211aedce8e05b97ebd37cc/common/config/space).
The application flash owner, both console crates and the local partition
entry decoder also come from this revision of `rust-mcu-libs`.
`bootbewi-partitions` owns decoding, physical region checks, and the public
`PartitionTable` API.

The host CI covers single-APP and multi-APP selection, ESP image validation,
signed proofs, the ROM SHA adapter model, and ConfigSpace persistence on
simulated NOR flash. The [IDLab results](https://github.com/iobewi/bootbewi/pull/1)
cover S3 ConfigSpace initialization and reuse after resets and a firmware
change, with the tested revisions listed in the PR. The standalone loader
still needs its hardware test with one and five APP entries. EKV recovery
after an interrupted write is tracked in [issue #2](https://github.com/iobewi/bootbewi/issues/2).

The second-stage loader and linker scripts were adapted from the
[reviewed rust-ota prototype](https://github.com/iobewi/rust-ota/tree/643074294078c7b29c8bebbf6e3ad5df266947bd).
The four boot and image crates retain the MIT provenance of
[rust-ota at 20d8a660](https://github.com/iobewi/rust-ota/tree/20d8a6601664b746c914fc887c67d712efe50b2a).
