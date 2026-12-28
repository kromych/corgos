//! Sparse in-memory BlockDevice shared by the recovery tests and the
//! formal persistence model. Clones share an event log and copy on write.
use super::{BlockDevice, BLOCK_SIZE};
use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

type Page = Rc<[u8; BLOCK_SIZE]>;
type Event = Option<(u32, Page)>;

#[derive(Clone)]
pub(crate) struct Disk {
    count: u64,
    pub(super) blocks: BTreeMap<u32, Page>,
    pub(super) events: Rc<RefCell<Vec<Event>>>,
}

impl BlockDevice for Disk {
    fn block_count(&self) -> u64 {
        self.count
    }
    fn read_block(&self, b: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        self.check_span(b, 1)?;
        *dst = self.blocks.get(&b).map_or([0; BLOCK_SIZE], |p| **p);
        Ok(())
    }
    fn write_block(&mut self, b: u32, src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        self.check_span(b, 1)?;
        let page = Rc::new(*src);
        self.blocks.insert(b, page.clone());
        self.events.borrow_mut().push(Some((b, page)));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), i32> {
        self.events.borrow_mut().push(None);
        Ok(())
    }
}

impl Disk {
    pub(crate) fn new(count: u64) -> Self {
        Self {
            count,
            blocks: BTreeMap::new(),
            events: Rc::default(),
        }
    }
}

pub(crate) fn build_test_fat32<D: BlockDevice>(make: impl FnOnce(usize) -> D) -> D {
    let spc: u32 = 1; // 512 B clusters -> smallest valid FAT32 (>= 65525 clusters)
    let reserved: u32 = 32;
    let num_fats: u32 = 2;
    let fat_sz: u32 = 520; // 520 * 128 = 66560 FAT entries
    let data_start = reserved + num_fats * fat_sz; // 1072
    let clusters: u32 = 65600;
    let total_sectors = data_start + clusters * spc;
    let total_blocks = (total_sectors as usize).div_ceil(8);
    let mut dev = make(total_blocks);

    // Sector 0: BPB
    let mut b0 = [0u8; BLOCK_SIZE];
    b0[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    b0[3..11].copy_from_slice(b"CORGOS  ");
    b0[11..13].copy_from_slice(&512u16.to_le_bytes());
    b0[13] = spc as u8;
    b0[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
    b0[16] = num_fats as u8;
    b0[21] = 0xF8;
    b0[32..36].copy_from_slice(&total_sectors.to_le_bytes());
    b0[36..40].copy_from_slice(&fat_sz.to_le_bytes());
    b0[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster = 2
    b0[48..50].copy_from_slice(&1u16.to_le_bytes()); // FSInfo sector = 1
    b0[82..90].copy_from_slice(b"FAT32   ");
    b0[510] = 0x55;
    b0[511] = 0xAA;

    // Sector 1: FSInfo
    b0[512..516].copy_from_slice(b"RRaA");
    b0[512 + 484..512 + 488].copy_from_slice(b"rrAa");
    b0[512 + 488..512 + 492].copy_from_slice(&(clusters - 1).to_le_bytes());
    b0[512 + 492..512 + 496].copy_from_slice(&3u32.to_le_bytes());
    b0[512 + 508..512 + 512].copy_from_slice(&[0, 0, 0x55, 0xaa]);
    dev.write_block(0, &b0).unwrap();

    // FAT #0 & #1: media entries 0, 1 + EOC for root cluster 2
    for f in 0..num_fats {
        let f_sec = reserved + f * fat_sz;
        let mut fb = [0u8; BLOCK_SIZE];
        let off = ((f_sec % 8) as usize) * 512;
        fb[off..off + 4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
        fb[off + 4..off + 8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        fb[off + 8..off + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        dev.write_block(f_sec / 8, &fb).unwrap();
    }
    dev
}
