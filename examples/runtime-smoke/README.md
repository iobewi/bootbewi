# BootBeWI runtime smoke test on ESP32-S3

The ROM loads one firmware containing the BootBeWI runtime and a product
function. The product declares a single ConfigSpace value. The runtime owns the
flash peripheral, reads the table, finds the `config` region, and provides a
ConfigManager and the primary console. The product reports its result through
that console. This profile polls one task and its inline flash operations.

## Build and package

Install the ESP Rust toolchain and esptool 5.5.0, then run from the repository root.

```sh
bash examples/runtime-smoke/build.sh target/runtime-smoke
```

The package contains the firmware at offset `0x0` and `partitions.bin` at
`0x20000`. The manifest lists both offsets and file hashes. The CSV declares
a 128 KiB ConfigSpace region starting at `0x21000`.

## Bench check

Use an authorized test board with the designated configuration region erased
for the initial test. Install the two files at the offsets in the manifest.
Observe UART0 at 115200 baud.

1. The first boot prints `runtime-smoke: written; reset without flashing again`.
2. Reset the board. It prints `runtime-smoke: persisted` after reading the value.
3. Reset once more to repeat the read path.

The packaged example enables `runtime-diagnostics`. Keep the full UART
capture, which includes the last `bootbewi-runtime:` phase reached.
`runtime-smoke: FAILED` identifies a returned error and
`runtime-smoke: PANIC` prints the source location and panic message.
A mount failure on a nonblank region stops startup.
