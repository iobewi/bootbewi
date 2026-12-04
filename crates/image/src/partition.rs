//! Shared image bounds and proof-sector geometry.

pub const PROOF_SECTOR_SIZE: u32 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Partition {
    pub offset: u32,
    pub size: u32,
}

impl Partition {
    pub const fn usable_size(self) -> u32 {
        self.size.saturating_sub(PROOF_SECTOR_SIZE)
    }

    pub const fn proof_offset(self) -> u32 {
        self.offset + self.usable_size()
    }
}

/// zlib-compatible CRC-32, continued from the previous checksum `init`.
pub fn crc32_le(init: u32, data: &[u8]) -> u32 {
    let mut crc = !init;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_matches_zlib_and_continues_across_chunks() {
        assert_eq!(crc32_le(0, b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32_le(crc32_le(0, b"123"), b"456789"), 0xcbf4_3926);
    }
}
