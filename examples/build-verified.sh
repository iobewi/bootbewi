#!/usr/bin/env bash
# Set these in your environment to match the signed product firmware.
# Pins are the fingerprints of approved public keys, not private keys.
set -euo pipefail
: "${IOBEWI_BOOT_PINNED_KEYS:?Provide the approved public-key SHA-256 fingerprints}"
: "${IOBEWI_BOOT_PRODUCT:?Provide the product ID from the signed manifest}"
: "${IOBEWI_BOOT_VARIANTS:?Provide the comma-separated hardware variant IDs}"
export IOBEWI_BOOT_PINNED_KEYS IOBEWI_BOOT_PRODUCT IOBEWI_BOOT_VARIANTS
if [[ ${1:-} == esp32s3 ]]; then
    export ESP_BOOTLOADER_ESP_IDF_CONFIG_PARTITION_TABLE_OFFSET=${ESP_BOOTLOADER_ESP_IDF_CONFIG_PARTITION_TABLE_OFFSET:-0x10000}
fi
export VERIFIED_BOOT=1
exec bash "$(dirname "$0")/../scripts/build-bootloader.sh" "$@"
