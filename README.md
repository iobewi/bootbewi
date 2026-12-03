# BootBeWI

Rust bootloader, partitioning and OTA tooling for ESP32.

BootBeWI starts with a reusable second-stage bootloader for ESP32-C3 and ESP32-S3. This repository defines the initial scope. Firmware binaries will be published after qualification.

## Boot contract

- Build one generic bootloader binary per supported chip. The binary determines where the ESP-IDF partition table is stored in flash.
- Resolve each product's `partitions.csv` into `partitions.bin`. The bootloader reads and validates the table from flash, then selects the application named by the mandatory `bootdata` partition.
- A blank `bootdata` can select the only APP partition. A layout with several APP partitions needs an explicit selection. APP subtypes remain available to product tooling.
- Load the selected ESP image and transfer execution to it. Provide a local build example for configuring a verified bootloader with product-specific trust settings.

## Tooling

Partitioning tools prepare the table, boot selection and a traceable flash plan. OTA tooling provides generic mechanisms to write, verify and select an image. The product owns the deployment policy and the application startup sequence.

## First milestone

Qualify the same ESP32-S3 `bootloader.bin` with a one-APP layout and a five-APP layout. Record the bootloader SHA-256, resolved tables and boot results. Exercise selection, refusal cases and the size and memory limits before publishing a binary.

The historical implementation and qualification evidence are available in [rust-ota](https://github.com/iobewi/rust-ota). The [boot selection prototype](https://github.com/iobewi/rust-ota/pull/31) is a reference for the catalog checks and build tooling.
