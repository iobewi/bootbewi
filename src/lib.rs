#![no_std]

//! Validate the BootBeWI partition table from flash and resolve its boot selection.

#[cfg(feature = "runtime-s3")]
pub mod runtime;

use bootbewi_image::Partition;
use bootbewi_partitions::SECTOR_SIZE;
pub use bootbewi_partitions::{Entry, PartitionTable, TABLE_LEN};

pub const BOOTDATA_LEN: usize = 24;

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

impl From<bootbewi_partitions::Error> for TableError {
    fn from(error: bootbewi_partitions::Error) -> Self {
        use bootbewi_partitions::Error;
        match error {
            Error::Format => Self::Format,
            Error::Digest => Self::Digest,
            Error::DuplicateName => Self::DuplicateName,
            Error::Geometry => Self::Geometry,
            Error::Primary => Self::Primary,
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

pub struct App<'a> {
    pub name: &'a str,
    pub partition: Partition,
}

/// A partition layout with the selector and application required by the loader.
pub struct Table<'a> {
    layout: PartitionTable<'a>,
    bootdata: u32,
    sole_app: Option<Entry<'a>>,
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
        for entry in layout.entries() {
            if entry.name == "bootdata" {
                if entry.kind != 1 || entry.size < SECTOR_SIZE {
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
            if &body[..4] != b"IBD1" || bootbewi_image::crc32_le(0, body).to_le_bytes() != crc {
                return Err(SelectionError::InvalidRecord);
            }
            let name = &body[4..];
            let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            if end == 0 || name[end..].iter().any(|&b| b != 0) {
                return Err(SelectionError::InvalidRecord);
            }
            self.layout
                .entries()
                .find(|e| e.kind == 0 && e.name.as_bytes() == &name[..end])
                .ok_or(SelectionError::UnknownApp)?
        };

        Ok(App {
            name: entry.name,
            partition: Partition {
                offset: entry.offset,
                size: entry.size,
            },
        })
    }
}
