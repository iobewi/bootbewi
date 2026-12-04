use bootbewi::{BOOTDATA_LEN, SelectionError, TABLE_LEN, Table, TableError};
use md5::{Digest, Md5};

const OFFSET: u32 = 0x8000;
const FLASH: u32 = 4 << 20;

fn entry(name: &str, kind: u8, subtype: u8, offset: u32, size: u32) -> [u8; 32] {
    let mut entry = [0; 32];
    entry[..4].copy_from_slice(&[0xaa, 0x50, kind, subtype]);
    entry[4..8].copy_from_slice(&offset.to_le_bytes());
    entry[8..12].copy_from_slice(&size.to_le_bytes());
    entry[12..12 + name.len()].copy_from_slice(name.as_bytes());
    entry
}

fn table(entries: &[[u8; 32]]) -> [u8; TABLE_LEN] {
    let mut bytes = [0xff; TABLE_LEN];
    let entries = entries.as_flattened();
    let end = entries.len();
    bytes[..end].copy_from_slice(entries);
    bytes[end..end + 2].copy_from_slice(&[0xeb, 0xeb]);
    bytes[end + 16..end + 32].copy_from_slice(&Md5::digest(entries));
    bytes
}

fn selector(name: &str) -> [u8; BOOTDATA_LEN] {
    let mut record = [0; BOOTDATA_LEN];
    record[..4].copy_from_slice(b"IBD1");
    record[4..4 + name.len()].copy_from_slice(name.as_bytes());
    let crc = iobewi_firmware_image::crc32_le(0, &record[..20]);
    record[20..].copy_from_slice(&crc.to_le_bytes());
    record
}

#[test]
fn the_same_code_selects_from_one_or_five_apps_at_different_offsets() {
    let one = table(&[
        entry("bootdata", 1, 0x42, 0x9000, 0x1000),
        entry("main", 0, 0, 0x10000, 0x40000),
    ]);
    let five = table(&[
        entry("bootloader", 2, 0, 0, OFFSET),
        entry("partition_table", 3, 0, OFFSET, 0x1000),
        entry("bootdata", 1, 0x42, 0xb000, 0x1000),
        entry("alpha", 0, 0, 0x20000, 0x10000),
        entry("beta", 0, 0x12, 0x30000, 0x10000),
        entry("gamma", 0, 0x40, 0x40000, 0x10000),
        entry("delta", 0, 0x11, 0x50000, 0x10000),
        entry("main", 0, 0x10, 0x60000, 0x10000),
    ]);
    let one = Table::parse(&one, FLASH, OFFSET).unwrap();
    let five = Table::parse(&five, FLASH, OFFSET).unwrap();
    assert_eq!(one.bootdata_offset(), 0x9000);
    assert_eq!(five.bootdata_offset(), 0xb000);
    assert_eq!(one.select(&[0xff; BOOTDATA_LEN]).unwrap().name, "main");
    assert_eq!(
        five.select(&[0xff; BOOTDATA_LEN]).err(),
        Some(SelectionError::SelectionRequired),
    );
    let main = selector("main");
    assert_eq!(one.select(&main).unwrap().partition.offset, 0x10000);
    assert_eq!(five.select(&main).unwrap().partition.offset, 0x60000);
    assert_eq!(
        five.select(&selector("gamma")).unwrap().partition.offset,
        0x40000
    );
    assert_eq!(
        five.select(&selector("bootdata")).err(),
        Some(SelectionError::UnknownApp),
    );
    let mut damaged = main;
    damaged[5] ^= 1;
    assert_eq!(
        five.select(&damaged).err(),
        Some(SelectionError::InvalidRecord)
    );
}

#[test]
fn valid_md5_does_not_make_an_invalid_geometry_bootable() {
    let data = entry("bootdata", 1, 0x42, 0x9000, 0x1000);
    let app = entry("main", 0, 0, 0x10000, 0x40000);
    for (extra, expected) in [
        (entry("image", 0, 0, 0x20000, 0x10000), TableError::Geometry),
        (entry("high", 0, 0, FLASH, 0x10000), TableError::Geometry),
        (entry("config", 1, 0, OFFSET, 0x1000), TableError::Geometry),
        (entry("fake", 3, 0, 0xa000, 0x1000), TableError::Primary),
        (
            entry("main", 0, 0, 0x60000, 0x10000),
            TableError::DuplicateName,
        ),
    ] {
        assert_eq!(
            Table::parse(&table(&[data, app, extra]), FLASH, OFFSET).err(),
            Some(expected)
        );
    }
    assert_eq!(
        Table::parse(&table(&[app]), FLASH, OFFSET).err(),
        Some(TableError::Bootdata)
    );
    assert_eq!(
        Table::parse(&table(&[data]), FLASH, OFFSET).err(),
        Some(TableError::NoApp)
    );
    let mut bytes = table(&[data, app]);
    bytes[12] ^= 1;
    assert_eq!(
        Table::parse(&bytes, FLASH, OFFSET).err(),
        Some(TableError::Digest)
    );
    bytes[12] ^= 1;
    bytes[TABLE_LEN - 1] = 0;
    assert_eq!(
        Table::parse(&bytes, FLASH, OFFSET).err(),
        Some(TableError::Format)
    );
}

#[test]
#[cfg(feature = "partition-store")]
fn publishes_the_complete_table_and_only_replaces_invalid_or_changed_values() {
    use bootbewi::partition_store::{self, SPACES, TABLE_KEY};
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use ekv::flash::{Flash, PageID};
    use iobewi_config_space::{
        ConfigBackend,
        storage::{PAGE_SIZE, Store},
    };
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
    };

    #[derive(Clone)]
    struct Nor(Rc<RefCell<Vec<u8>>>, Rc<Cell<bool>>);
    impl Flash for Nor {
        type Error = ();
        fn page_count(&self) -> usize {
            self.0.borrow().len() / PAGE_SIZE
        }
        async fn read(&mut self, page: PageID, offset: usize, data: &mut [u8]) -> Result<(), ()> {
            if self.1.get() {
                return Err(());
            }
            let from = page.index() * PAGE_SIZE + offset;
            data.copy_from_slice(&self.0.borrow()[from..from + data.len()]);
            Ok(())
        }
        async fn write(&mut self, page: PageID, offset: usize, data: &[u8]) -> Result<(), ()> {
            let from = page.index() * PAGE_SIZE + offset;
            for (dst, src) in self.0.borrow_mut()[from..from + data.len()]
                .iter_mut()
                .zip(data)
            {
                assert_eq!(*dst & src, *src);
                *dst = *src;
            }
            Ok(())
        }
        async fn erase(&mut self, page: PageID) -> Result<(), ()> {
            let from = page.index() * PAGE_SIZE;
            self.0.borrow_mut()[from..from + PAGE_SIZE].fill(0xff);
            Ok(())
        }
    }

    let flash = Nor(
        Rc::new(RefCell::new(vec![0xff; 32 * PAGE_SIZE])),
        Rc::new(Cell::new(false)),
    );
    let bootdata = entry("bootdata", 1, 0x42, 0x9000, 0x1000);
    let config = entry(partition_store::PARTITION_NAME, 1, 0x40, 0x20000, 0x20000);
    let app = entry("main", 0, 0x71, 0x40000, 0x40000);
    let mut extra = entry("other", 0x83, 0xfa, 0x80000, 0x1000);
    extra[28..32].copy_from_slice(&0x0102_0304u32.to_le_bytes());
    let original = table(&[bootdata, config, app]);
    let updated = table(&[bootdata, config, app, extra]);

    let scenario = async {
        let first = Table::parse(&original, FLASH, OFFSET).unwrap();
        let next = Table::parse(&updated, FLASH, OFFSET).unwrap();

        // Virgin storage mounts and receives its first snapshot during boot.
        partition_store::publish(flash.clone(), &first)
            .await
            .unwrap();
        {
            let store = Store::new(flash.clone(), 0, SPACES).unwrap();
            store.mount().await.unwrap();
            let backend = store.backend();
            assert_eq!(
                backend.load(TABLE_KEY).await.unwrap().unwrap().generation,
                1
            );
            let programmed = flash.0.borrow().clone();
            partition_store::publish(flash.clone(), &first)
                .await
                .unwrap();
            assert_eq!(*flash.0.borrow(), programmed);

            flash.1.set(true);
            assert_eq!(
                partition_store::publish(flash.clone(), &next).await,
                Err(partition_store::PublishError::Mount),
            );
            flash.1.set(false);
            assert_eq!(*flash.0.borrow(), programmed);

            backend.commit(TABLE_KEY, b"wrong bytes").await.unwrap();
        }
        partition_store::publish(flash.clone(), &first)
            .await
            .unwrap();
        {
            let store = Store::new(flash.clone(), 0, SPACES).unwrap();
            store.mount().await.unwrap();
            let repaired = store.backend().load(TABLE_KEY).await.unwrap().unwrap();
            assert_eq!(repaired.data, original);
        }

        // A corrupt store can be rebuilt from the validated source table.
        flash.0.borrow_mut().fill(0);
        partition_store::publish(flash.clone(), &next)
            .await
            .unwrap();
        let second_boot = Store::new(flash, 0, SPACES).unwrap();
        second_boot.mount().await.unwrap();
        let published: [u8; TABLE_LEN] = second_boot
            .backend()
            .load(TABLE_KEY)
            .await
            .unwrap()
            .unwrap()
            .data
            .as_slice()
            .try_into()
            .unwrap();
        assert_eq!(published, updated);
        let parsed = Table::parse(&published, FLASH, OFFSET).unwrap();
        let entry = parsed.entries().last().unwrap();
        assert_eq!(
            (entry.name, entry.kind, entry.subtype, entry.flags),
            ("other", 0x83, 0xfa, 0x0102_0304)
        );
    };
    assert!(matches!(
        pin!(scenario).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(())
    ));
}
