#![no_std]

//! Validate and inspect the partition table installed in BootBeWI flash.

mod raw;

use md5::{Digest, Md5};

pub const TABLE_LEN: usize = 0xc00;
pub const SECTOR_SIZE: u32 = 4096;
const ENTRY_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Format,
    Digest,
    DuplicateName,
    Geometry,
    Primary,
}

/// An entry in the complete partition table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub name: &'a str,
    pub kind: u8,
    pub subtype: u8,
    pub offset: u32,
    pub size: u32,
    pub flags: u32,
}

/// A validated view of the partition table installed in flash.
pub struct PartitionTable<'a> {
    bytes: &'a [u8; TABLE_LEN],
    entry_count: usize,
}

impl<'a> PartitionTable<'a> {
    pub fn parse(
        bytes: &'a [u8; TABLE_LEN],
        flash_size: u32,
        table_offset: u32,
    ) -> Result<Self, Error> {
        let first = table_offset
            .checked_add(SECTOR_SIZE)
            .ok_or(Error::Geometry)?;
        if table_offset == 0 || !table_offset.is_multiple_of(SECTOR_SIZE) || first > flash_size {
            return Err(Error::Geometry);
        }

        let end = bytes
            .as_chunks::<ENTRY_LEN>()
            .0
            .iter()
            .take_while(|entry| entry.starts_with(&[0xaa, 0x50]))
            .count()
            * ENTRY_LEN;
        let (footer, tail) = bytes[end..]
            .split_first_chunk::<ENTRY_LEN>()
            .ok_or(Error::Format)?;
        if !footer.starts_with(&[0xeb, 0xeb])
            || footer[2..16].iter().chain(tail).any(|&byte| byte != 0xff)
        {
            return Err(Error::Format);
        }
        if Md5::digest(&bytes[..end])[..] != footer[16..] {
            return Err(Error::Digest);
        }

        let entries = raw::entries(bytes).map_err(|_| Error::Format)?;
        for (index, entry) in entries.clone().enumerate() {
            if entry.name.is_empty()
                || entries
                    .clone()
                    .take(index)
                    .any(|other| other.name == entry.name)
            {
                return Err(Error::DuplicateName);
            }
            match (entry.kind, entry.subtype) {
                (2, 0) if entry.offset != 0 || entry.size != table_offset => {
                    return Err(Error::Primary);
                }
                (3, 0) if entry.offset != table_offset || entry.size != SECTOR_SIZE => {
                    return Err(Error::Primary);
                }
                (2 | 3, 0) => (),
                _ if entry.offset < first => return Err(Error::Geometry),
                _ => (),
            }
            let end = entry
                .offset
                .checked_add(entry.size)
                .ok_or(Error::Geometry)?;
            if entry.size == 0
                || !entry.offset.is_multiple_of(SECTOR_SIZE)
                || !entry.size.is_multiple_of(SECTOR_SIZE)
                || end > flash_size
                || (entry.kind == 0
                    && (!entry.offset.is_multiple_of(0x10000) || entry.size <= SECTOR_SIZE))
            {
                return Err(Error::Geometry);
            }
            // Earlier entries have already passed the checked-end test.
            if entries
                .clone()
                .take(index)
                .any(|other| entry.offset < other.offset + other.size && other.offset < end)
            {
                return Err(Error::Geometry);
            }
        }

        Ok(Self {
            bytes,
            entry_count: end / ENTRY_LEN,
        })
    }

    /// Return every entry in table order, with raw type, subtype and flags.
    pub fn entries(&self) -> impl Iterator<Item = Entry<'a>> {
        self.bytes.as_chunks::<ENTRY_LEN>().0[..self.entry_count]
            .iter()
            .map(raw::decode)
    }

    pub const fn bytes(&self) -> &'a [u8; TABLE_LEN] {
        self.bytes
    }
}
