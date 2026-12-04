#!/usr/bin/env bash
# Package the ROM-loaded S3 test image and its flash table. No board is accessed.
set -euo pipefail

if [[ $# != 1 ]]; then
    echo "Usage: bash examples/runtime-smoke/build.sh OUTPUT_DIR" >&2
    exit 2
fi
mkdir -p "$1"
output=$(cd "$1" && pwd)
cd "$(dirname "$0")/../.."

# The reference CSV starts after the table sector at 0x20000.
export BOOTBEWI_PARTITION_TABLE_OFFSET=0x20000
cargo +esp build --locked -Z build-std=core,alloc --target xtensa-esp32s3-none-elf \
    --profile bootloader --example runtime-smoke --features runtime-diagnostics
target_dir=$(cargo +esp metadata --locked --format-version 1 --no-deps |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')
cp "$target_dir/xtensa-esp32s3-none-elf/bootloader/examples/runtime-smoke" "$output/runtime-smoke.elf"
python3 -m esptool --chip esp32s3 elf2image --flash-mode dio --flash-size 4MB \
    --output "$output/runtime-smoke.bin" "$output/runtime-smoke.elf"
python3 -m esptool --chip esp32s3 image-info "$output/runtime-smoke.bin"

python3 - "$output" "$target_dir" <<'PY'
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from urllib.request import urlopen

output, target = map(Path, sys.argv[1:])
csv = Path("examples/runtime-smoke/partitions.csv")
tool = target / "tools/gen_esp32part-v6.0.py"
sha = "02f6c1c5f012393d47987ee64bc50ba319a2eda48cbcec754d8cfaf780cce529"
if not tool.exists():
    url = "https://raw.githubusercontent.com/espressif/esp-idf/v6.0/components/partition_table/gen_esp32part.py"
    with urlopen(url, timeout=30) as reply:
        source = reply.read()
    if hashlib.sha256(source).hexdigest() != sha:
        raise SystemExit("Unexpected partition generator checksum")
    tool.parent.mkdir(parents=True, exist_ok=True)
    tool.write_bytes(source)
if hashlib.sha256(tool.read_bytes()).hexdigest() != sha:
    raise SystemExit("Unexpected cached partition generator checksum")

image = output / "runtime-smoke.bin"
binary = image.read_bytes()
offset = 0x20000
if b"IOBEWI-GEOMETRY table=0x00020000\x00" not in binary or len(binary) > offset:
    raise SystemExit("Firmware and partition table geometry do not agree")
table = output / "partitions.bin"
subprocess.run(
    [sys.executable, str(tool), "--offset", hex(offset), "--flash-size", "4MB", str(csv), str(table)],
    check=True,
)
if len(table.read_bytes()) != 0xC00:
    raise SystemExit("Unexpected partition table size")

manifest = {
    "chip": "esp32s3",
    "flash_size": "4MB",
    "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
    "flash": [
        {"file": image.name, "offset": 0},
        {"file": table.name, "offset": offset},
    ],
    "files": {
        path.name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        for path in (image, table, output / "runtime-smoke.elf")
        for data in [path.read_bytes()]
    },
}
(output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
PY
