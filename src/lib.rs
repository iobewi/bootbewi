#![no_std]

//! Validate the BootBeWI partition table from flash and resolve its boot selection.

#[cfg(feature = "runtime-s3")]
pub mod runtime;

mod partition_entries;

use iobewi_firmware_image::Partition;
use iobewi_firmware_layout::{Region, validate_regions};
use md5::{Digest, Md5};
use partition_entries::{self as raw, RawEntry};

pub const TABLE_LEN: usize = raw::MAX_LEN;
pub const BOOTDATA_LEN: usize = 24;
const SECTOR: u32 = 4096;
const ENTRY_LEN: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub enum TableError {
    Format,
    Digest,
    DuplicateName,
    Geometry,
    Primary,
    Bootdata,
    NoApp,
}

impl TableError {
    pub const fn message(&self) -> &'static str {
        match self {
            Self::Format => "invalid partition table",
            Self::Digest => "invalid table MD5",
            Self::DuplicateName => "empty or duplicate partition name",
            Self::Geometry => "invalid partition region",
            Self::Primary => "invalid primary region",
            Self::Bootdata => "missing or invalid DATA bootdata",
            Self::NoApp => "no APP partition",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SelectionError {
    InvalidRecord,
    UnknownApp,
    SelectionRequired,
}

impl SelectionError {
    pub const fn message(&self) -> &'static str {
        match self {
            Self::InvalidRecord => "invalid record",
            Self::UnknownApp => "name is not an APP",
            Self::SelectionRequired => "multiple APP partitions need a selection",
        }
    }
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

pub struct App<'a> {
    pub name: &'a str,
    pub partition: Partition,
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
    ) -> Result<Self, TableError> {
        let first = table_offset
            .checked_add(SECTOR)
            .ok_or(TableError::Geometry)?;
        if table_offset == 0 || !table_offset.is_multiple_of(SECTOR) || first > flash_size {
            return Err(TableError::Geometry);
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
            .ok_or(TableError::Format)?;
        if !footer.starts_with(&[0xeb, 0xeb])
            || footer[2..16].iter().chain(tail).any(|&byte| byte != 0xff)
        {
            return Err(TableError::Format);
        }
        if Md5::digest(&bytes[..end])[..] != footer[16..] {
            return Err(TableError::Digest);
        }

        let entries = || raw::entries(bytes).map_err(|_| TableError::Format);
        let mut regions = [Region { offset: 0, size: 0 }; TABLE_LEN / ENTRY_LEN];
        let mut count = 0;
        for (index, entry) in entries()?.enumerate() {
            if entry.label.is_empty()
                || entries()?
                    .take(index)
                    .any(|other| other.label == entry.label)
            {
                return Err(TableError::DuplicateName);
            }
            match (entry.kind, entry.subtype) {
                (2, 0) if entry.offset != 0 || entry.size != table_offset => {
                    return Err(TableError::Primary);
                }
                (3, 0) if entry.offset != table_offset || entry.size != SECTOR => {
                    return Err(TableError::Primary);
                }
                (2 | 3, 0) => (),
                _ if entry.offset < first => return Err(TableError::Geometry),
                _ => (),
            }
            regions[index] = Region {
                offset: entry.offset,
                size: entry.size as usize,
            };
            count += 1;

            if entry.kind == 0 && (!entry.offset.is_multiple_of(0x10000) || entry.size <= SECTOR) {
                return Err(TableError::Geometry);
            }
        }

        validate_regions(&regions[..count], flash_size, SECTOR)
            .map_err(|_| TableError::Geometry)?;
        Ok(Self {
            bytes,
            entry_count: count,
        })
    }

    /// Return every entry in table order, with raw type, subtype and flags.
    pub fn entries(&self) -> impl Iterator<Item = Entry<'a>> {
        self.bytes.as_chunks::<ENTRY_LEN>().0[..self.entry_count]
            .iter()
            .map(|record| {
                let name = &record[12..28];
                let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
                Entry {
                    name: core::str::from_utf8(&name[..end]).expect("validated label"),
                    kind: record[2],
                    subtype: record[3],
                    offset: u32::from_le_bytes(record[4..8].try_into().unwrap()),
                    size: u32::from_le_bytes(record[8..12].try_into().unwrap()),
                    flags: u32::from_le_bytes(record[28..32].try_into().unwrap()),
                }
            })
    }

    pub const fn bytes(&self) -> &'a [u8; TABLE_LEN] {
        self.bytes
    }
}

/// A partition layout with the selector and application required by the loader.
pub struct Table<'a> {
    layout: PartitionTable<'a>,
    bootdata: u32,
    sole_app: Option<RawEntry<'a>>,
}

impl<'a> Table<'a> {
    pub fn parse(
        bytes: &'a [u8; TABLE_LEN],
        flash_size: u32,
        table_offset: u32,
    ) -> Result<Self, TableError> {
        let layout = PartitionTable::parse(bytes, flash_size, table_offset)?;
        let mut bootdata = None;
        let mut apps = 0;
        let mut first_app = None;
        for entry in raw::entries(bytes).map_err(|_| TableError::Format)? {
            if entry.label == "bootdata" {
                if entry.kind != 1 || entry.size < SECTOR {
                    return Err(TableError::Bootdata);
                }
                bootdata = Some(entry.offset);
            }
            if entry.kind == 0 {
                first_app = Some(entry);
                apps += 1;
            }
        }
        let bootdata = bootdata.ok_or(TableError::Bootdata)?;
        let app = first_app.ok_or(TableError::NoApp)?;
        Ok(Self {
            layout,
            bootdata,
            sole_app: (apps == 1).then_some(app),
        })
    }

    pub fn entries(&self) -> impl Iterator<Item = Entry<'a>> {
        self.layout.entries()
    }

    pub const fn bytes(&self) -> &'a [u8; TABLE_LEN] {
        self.layout.bytes()
    }

    pub const fn bootdata_offset(&self) -> u32 {
        self.bootdata
    }

    pub fn select(&self, record: &[u8; BOOTDATA_LEN]) -> Result<App<'a>, SelectionError> {
        let entry = if *record == [0xff; BOOTDATA_LEN] {
            self.sole_app.ok_or(SelectionError::SelectionRequired)?
        } else {
            let (body, crc) = record.split_at(20);
            if &body[..4] != b"IBD1"
                || iobewi_firmware_image::crc32_le(0, body).to_le_bytes() != crc
            {
                return Err(SelectionError::InvalidRecord);
            }
            let name = &body[4..];
            let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            if end == 0 || name[end..].iter().any(|&b| b != 0) {
                return Err(SelectionError::InvalidRecord);
            }
            // The snapshot is immutable and was checked by parse().
            raw::entries(self.layout.bytes())
                .map_err(|_| SelectionError::UnknownApp)?
                .find(|e| e.kind == 0 && e.label.as_bytes() == &name[..end])
                .ok_or(SelectionError::UnknownApp)?
        };

        Ok(App {
            name: entry.label,
            partition: Partition {
                offset: entry.offset,
                size: entry.size,
            },
        })
    }
}
