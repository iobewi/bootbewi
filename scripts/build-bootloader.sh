#!/usr/bin/env bash
# Build the second stage only. The output is independent of the product CSV.
set -euo pipefail

if [[ $# != 2 ]]; then
    echo "Usage: bash scripts/build-bootloader.sh esp32c3|esp32s3 OUTPUT_DIR" >&2
    exit 2
fi
chip=$1
case "$chip" in
    esp32c3) toolchain=nightly; target=riscv32imc-unknown-none-elf ;;
    esp32s3) toolchain=esp; target=xtensa-esp32s3-none-elf ;;
    *) echo "Unsupported chip: $chip" >&2; exit 2 ;;
esac
flash_size=${FLASH_SIZE:-4MB}
case "$flash_size" in
    1MB|2MB|4MB|8MB|16MB) ;;
    *) echo "Unsupported flash size: $flash_size" >&2; exit 2 ;;
esac

features=$chip
if [[ ${VERIFIED_BOOT:-0} == 1 ]]; then
    features+=,verified-boot
fi

mkdir -p "$2"
output=$(cd "$2" && pwd)
cd "$(dirname "$0")/.."
cargo "+$toolchain" build --locked -Z build-std=core,alloc --target "$target" \
    --profile bootloader --bin bootbewi --features "$features"
target_dir=$(cargo "+$toolchain" metadata --locked --format-version 1 --no-deps |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')
cp "$target_dir/$target/bootloader/bootbewi" "$output/bootbewi.elf"
python3 -m esptool --chip "$chip" elf2image --flash-mode dio --flash-size "$flash_size" \
    --output "$output/bootbewi.bin" "$output/bootbewi.elf"
python3 -m esptool --chip "$chip" image-info "$output/bootbewi.bin"
python3 - "$output" "$chip" "$flash_size" "${VERIFIED_BOOT:-0}" <<'PY2'
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

out = Path(sys.argv[1])
binary = (out / "bootbewi.bin").read_bytes()
offsets = set(re.findall(rb"IOBEWI-GEOMETRY table=0x([0-9a-f]{8})\x00", binary))
if len(offsets) != 1:
    raise SystemExit("Bootloader is missing its unique partition table address")
offset = int(offsets.pop(), 16)
if len(binary) > offset:
    raise SystemExit("Bootloader image overlaps its partition table")
budgets = {
    ("esp32c3", 0x8000, False): 23744,
    ("esp32c3", 0x8000, True): 32256,
    ("esp32s3", 0x8000, False): 30720,
    ("esp32s3", 0x10000, True): 40960,
}
budget = budgets.get((sys.argv[2], offset, sys.argv[4] == "1"))
if budget is not None and len(binary) > budget:
    raise SystemExit(f"Bootloader image exceeds its {budget}-byte budget")
manifest = {
    "chip": sys.argv[2],
    "flash_size": sys.argv[3],
    "verified_boot": sys.argv[4] == "1",
    "bootloader_offset": 0,
    "partition_table_offset": offset,
    "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
    "files": {
        name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        for name in ("bootbewi.bin", "bootbewi.elf")
        for data in [(out / name).read_bytes()]
    },
}
(out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
PY2
