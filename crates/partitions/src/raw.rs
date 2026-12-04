//! Decode the raw entries of a BootBeWI partition table.

use crate::{ENTRY_LEN, Entry, TABLE_LEN};

#[derive(Debug)]
pub(super) struct InvalidTable;

pub(super) fn entries(
    bytes: &[u8],
) -> Result<impl Iterator<Item = Entry<'_>> + Clone, InvalidTable> {
    if bytes.is_empty()
        || bytes.len() > TABLE_LEN
        || !bytes.len().is_multiple_of(ENTRY_LEN)
        || bytes[..2] != [0xaa, 0x50]
    {
        return Err(InvalidTable);
    }
    let words = bytes
        .as_chunks::<ENTRY_LEN>()
        .0
        .iter()
        .take_while(|b| b[..2] == [0xaa, 0x50]);
    // Validate labels before returning an infallible iterator. Unknown subtypes
    // remain raw bytes.
    for b in words.clone() {
        core::str::from_utf8(label(b)).map_err(|_| InvalidTable)?;
    }
    Ok(words.map(decode))
}

/// The label was checked while parsing the table.
pub(super) fn decode(record: &[u8; ENTRY_LEN]) -> Entry<'_> {
    Entry {
        name: core::str::from_utf8(label(record)).unwrap(),
        kind: record[2],
        subtype: record[3],
        offset: u32::from_le_bytes(record[4..8].try_into().unwrap()),
        size: u32::from_le_bytes(record[8..12].try_into().unwrap()),
        flags: u32::from_le_bytes(record[28..32].try_into().unwrap()),
    }
}

fn label(b: &[u8]) -> &[u8] {
    let b = &b[12..28];
    &b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())]
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn custom_subtype_and_terminators_remain_raw() {
        let mut b = [0xff; 96];
        b[..32].fill(0);
        b[..4].copy_from_slice(&[0xaa, 0x50, 1, 0xfe]);
        b[4..8].copy_from_slice(&0x9000u32.to_le_bytes());
        b[8..12].copy_from_slice(&0x1000u32.to_le_bytes());
        b[12..15].copy_from_slice(b"cfg");
        b[32..34].copy_from_slice(&[0xeb, 0xeb]);
        let e = entries(&b).unwrap().next().unwrap();
        assert_eq!(
            (e.name, e.kind, e.subtype, e.offset, e.size),
            ("cfg", 1, 0xfe, 0x9000, 0x1000)
        );
        assert_eq!(entries(&b).unwrap().count(), 1);
    }
    #[test]
    fn malformed_input_is_rejected_without_panicking() {
        for len in 0..65 {
            assert!(entries(&[0xff; 65][..len]).is_err());
        }
        let mut b = [0; 32];
        b[..2].copy_from_slice(&[0xaa, 0x50]);
        b[12] = 0xff;
        assert!(entries(&b).is_err());
    }
}
