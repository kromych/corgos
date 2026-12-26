//! Host integration & real-image verification tests for read-only HFS+, APFS, and HPFS drivers.

use corgos_abi::posix::{EISDIR, ENOENT, ENOTDIR, S_IFMT, S_IFREG};
#[cfg(target_os = "macos")]
use corgos_abi::posix::{S_IFDIR, S_IFLNK};
use corgos_fs::apfs::fletcher64;
use corgos_fs::{ApfsFs, BlockDevice, HfsPlusFs, HpfsFs, BLOCK_SIZE};

struct MemDisk(Vec<[u8; BLOCK_SIZE]>);

impl MemDisk {
    fn new(blocks: usize) -> Self {
        Self(vec![[0u8; BLOCK_SIZE]; blocks])
    }

    #[cfg(target_os = "macos")]
    fn from_bytes(raw: &[u8]) -> Self {
        let blocks = raw.len().div_ceil(BLOCK_SIZE);
        let mut d = Self::new(blocks);
        for (i, chunk) in raw.chunks(BLOCK_SIZE).enumerate() {
            d.0[i][..chunk.len()].copy_from_slice(chunk);
        }
        d
    }

    fn write_at(&mut self, byte_off: usize, data: &[u8]) {
        for (i, &b) in data.iter().enumerate() {
            let p = byte_off + i;
            self.0[p / BLOCK_SIZE][p % BLOCK_SIZE] = b;
        }
    }
}

impl BlockDevice for MemDisk {
    fn block_count(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_block(&self, blk_num: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), i32> {
        let blk = self.0.get(blk_num as usize).ok_or(-corgos_abi::posix::EIO)?;
        *dst = *blk;
        Ok(())
    }

    fn write_block(&mut self, _blk_num: u32, _src: &[u8; BLOCK_SIZE]) -> Result<(), i32> {
        Err(-corgos_abi::posix::EROFS)
    }
}

#[test]
fn test_hpfs_synthetic_volume_dirs_files_and_anode() {
    // Build a 64-block (512-sector) OS/2 HPFS image with:
    // - Superblock @ sector 16 (`root_fnode = 20`)
    // - Root Fnode @ sector 20 -> Root DNODE @ sectors 24..28
    // - Root entries: `hello.txt` (file Fnode @ 30, 1 sector @ 31), `docs` (dir Fnode @ 32 -> DNODE @ 36..40)
    // - `/docs/big.bin` (file Fnode @ 44 using internal B+tree -> ANODE @ 45 -> sectors 48..54, 2500 bytes)
    let mut disk = MemDisk::new(64);
    let write_sec = |d: &mut MemDisk, sec: u32, buf: &[u8; 512]| {
        d.write_at((sec as usize) * 512, buf);
    };

    // Superblock @ sector 16
    let mut sb = [0u8; 512];
    sb[0..4].copy_from_slice(&0xF995_E849u32.to_le_bytes());
    sb[4..8].copy_from_slice(&0xFA53_E9C5u32.to_le_bytes());
    sb[12..16].copy_from_slice(&20u32.to_le_bytes());
    sb[16..20].copy_from_slice(&512u32.to_le_bytes());
    write_sec(&mut disk, 16, &sb);

    let make_dir_fnode = |dnode_sec: u32| -> [u8; 512] {
        let mut f = [0u8; 512];
        f[0..4].copy_from_slice(&0xF7E4_0AAEu32.to_le_bytes());
        f[0x36] = 1; // dirflag
        f[0x48..0x4C].copy_from_slice(&dnode_sec.to_le_bytes());
        f
    };

    let make_dirent = |name: &str, fnode: u32, size: u32, is_dir: bool| -> Vec<u8> {
        let nb = name.as_bytes();
        let len = ((31 + nb.len() + 3) & !3).max(32);
        let mut e = vec![0u8; len];
        e[0..2].copy_from_slice(&(len as u16).to_le_bytes());
        e[2] = 0;
        e[3] = if is_dir { 0x10 } else { 0 };
        e[4..8].copy_from_slice(&fnode.to_le_bytes());
        e[12..16].copy_from_slice(&size.to_le_bytes());
        e[30] = nb.len() as u8;
        e[31..31 + nb.len()].copy_from_slice(nb);
        e
    };

    let make_dnode = |entries: &[Vec<u8>]| -> [u8; 2048] {
        let mut dn = [0u8; 2048];
        dn[0..4].copy_from_slice(&0x77E4_0AAEu32.to_le_bytes());
        let mut pos = 0x14usize;
        for e in entries {
            dn[pos..pos + e.len()].copy_from_slice(e);
            pos += e.len();
        }
        // End marker dirent
        dn[pos..pos + 2].copy_from_slice(&32u16.to_le_bytes());
        dn[pos + 2] = 0x08; // DIRENT_LAST
        pos += 32;
        dn[4..8].copy_from_slice(&(pos as u32).to_le_bytes());
        dn
    };

    write_sec(&mut disk, 20, &make_dir_fnode(24));
    let root_dn = make_dnode(&[
        make_dirent("hello.txt", 30, 15, false),
        make_dirent("docs", 32, 0, true),
    ]);
    disk.write_at(24 * 512, &root_dn);

    // `/hello.txt` Fnode @ 30 -> external leaf extent (file_sec=0, len=1, disk_sec=31)
    let mut f30 = [0u8; 512];
    f30[0..4].copy_from_slice(&0xF7E4_0AAEu32.to_le_bytes());
    f30[0x38] = 0x00; // leaf
    f30[0x3D] = 1; // n_used = 1
    f30[0x40..0x44].copy_from_slice(&0u32.to_le_bytes());
    f30[0x44..0x48].copy_from_slice(&1u32.to_le_bytes());
    f30[0x48..0x4C].copy_from_slice(&31u32.to_le_bytes());
    write_sec(&mut disk, 30, &f30);
    disk.write_at(31 * 512, b"CorgOS HPFS OK!");

    // `/docs` Fnode @ 32 -> DNODE @ 36..40 containing `big.bin` (2500 B)
    write_sec(&mut disk, 32, &make_dir_fnode(36));
    let docs_dn = make_dnode(&[make_dirent("big.bin", 44, 2500, false)]);
    disk.write_at(36 * 512, &docs_dn);

    // `/docs/big.bin` Fnode @ 44 (internal B+tree -> ANODE @ 45 covering sectors 0..5)
    let mut f44 = [0u8; 512];
    f44[0..4].copy_from_slice(&0xF7E4_0AAEu32.to_le_bytes());
    f44[0x38] = 0x80; // internal
    f44[0x3D] = 1;
    f44[0x40..0x44].copy_from_slice(&5u32.to_le_bytes()); // end_fsec
    f44[0x44..0x48].copy_from_slice(&45u32.to_le_bytes()); // anode_sec
    write_sec(&mut disk, 44, &f44);

    // ANODE @ 45 with two leaf runs: [0..3 -> 48..51], [3..5 -> 52..54]
    let mut an = [0u8; 512];
    an[0..4].copy_from_slice(&0x37E4_0AAEu32.to_le_bytes());
    an[0x0C] = 0x00; // leaf
    an[0x11] = 2; // n_used = 2
    an[0x14..0x18].copy_from_slice(&0u32.to_le_bytes());
    an[0x18..0x1C].copy_from_slice(&3u32.to_le_bytes());
    an[0x1C..0x20].copy_from_slice(&48u32.to_le_bytes());
    an[0x20..0x24].copy_from_slice(&3u32.to_le_bytes());
    an[0x24..0x28].copy_from_slice(&2u32.to_le_bytes());
    an[0x28..0x2C].copy_from_slice(&52u32.to_le_bytes());
    write_sec(&mut disk, 45, &an);

    let pattern: Vec<u8> = (0..2500).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
    disk.write_at(48 * 512, &pattern[..1536]);
    disk.write_at(52 * 512, &pattern[1536..]);

    let fs = HpfsFs::mount(disk).expect("mount HPFS");
    let root = fs.list_dir("/").expect("list /");
    assert_eq!(root.len(), 2);
    assert_eq!(root[0].2, "hello.txt");
    assert_eq!(root[1].2, "docs");

    let mut small = [0u8; 32];
    let n = fs.read_file("/HELLO.TXT", 0, &mut small).expect("case-insensitive read");
    assert_eq!(&small[..n], b"CorgOS HPFS OK!");

    let st = fs.stat_path("/docs/big.bin").expect("stat big.bin");
    assert_eq!(st.st_mode & S_IFMT, S_IFREG);
    assert_eq!(st.st_size, 2500);
    let mut big = vec![0u8; 2500];
    assert_eq!(fs.read_file("/docs/big.bin", 0, &mut big).unwrap(), 2500);
    assert_eq!(big, pattern);
    assert_eq!(fs.read_file("/docs", 0, &mut small), Err(-EISDIR));
    assert_eq!(fs.stat_path("/nope").err(), Some(-ENOENT));
    assert_eq!(fs.list_dir("/hello.txt"), Err(-ENOTDIR));
}

#[test]
fn test_hfsplus_synthetic_volume_catalog_and_symlink() {
    // Build a 32-block (128 KiB, 4 KiB blocks) HFS+ volume with Catalog B-Tree at blocks 4..6:
    // - Node 0 (block 4): Header node (`rootNode = 1, firstLeafNode = 1, nodeSize = 4096`)
    // - Node 1 (block 5): Leaf node with `/readme.txt` (block 8), `/link` (symlink -> `readme.txt` @ block 9), `/sub` (folder cnid=18), `/sub/data.bin` (blocks 10..12, 5000 B)
    let mut disk = MemDisk::new(32);

    // Volume Header at byte offset 1024
    let mut vh = [0u8; 512];
    vh[0..2].copy_from_slice(&0x482Bu16.to_be_bytes()); // "H+"
    vh[2..4].copy_from_slice(&4u16.to_be_bytes());
    vh[40..44].copy_from_slice(&4096u32.to_be_bytes());
    vh[44..48].copy_from_slice(&32u32.to_be_bytes());
    // catalogFile fork @ 272: 8192 bytes (2 nodes) at blocks 4..6
    vh[272..280].copy_from_slice(&8192u64.to_be_bytes());
    vh[284..288].copy_from_slice(&2u32.to_be_bytes());
    vh[288..292].copy_from_slice(&4u32.to_be_bytes());
    vh[292..296].copy_from_slice(&2u32.to_be_bytes());
    disk.write_at(1024, &vh);

    // Catalog Node 0 (Header) @ block 4
    let mut n0 = [0u8; 4096];
    n0[8] = 1; // kBTHeaderNode
    n0[10..12].copy_from_slice(&1u16.to_be_bytes());
    n0[16..20].copy_from_slice(&1u32.to_be_bytes()); // rootNode
    n0[24..28].copy_from_slice(&1u32.to_be_bytes()); // firstLeafNode
    n0[32..34].copy_from_slice(&4096u16.to_be_bytes()); // nodeSize
    n0[36..40].copy_from_slice(&2u32.to_be_bytes()); // totalNodes
    n0[48] = 0xBC;
    disk.write_at(4 * 4096, &n0);

    let encode_key = |parent_id: u32, name: &str| -> Vec<u8> {
        let u16s: Vec<u16> = name.encode_utf16().collect();
        let klen = (6 + u16s.len() * 2) as u16;
        let mut out = Vec::new();
        out.extend_from_slice(&klen.to_be_bytes());
        out.extend_from_slice(&parent_id.to_be_bytes());
        out.extend_from_slice(&(u16s.len() as u16).to_be_bytes());
        for c in u16s {
            out.extend_from_slice(&c.to_be_bytes());
        }
        out
    };
    let make_file_rec = |parent: u32, name: &str, cnid: u32, mode: u16, size: u64, blk: u32, cnt: u32| -> Vec<u8> {
        let mut r = encode_key(parent, name);
        let mut body = vec![0u8; 248];
        body[0..2].copy_from_slice(&2u16.to_be_bytes());
        body[8..12].copy_from_slice(&cnid.to_be_bytes());
        body[42..44].copy_from_slice(&mode.to_be_bytes());
        body[88..96].copy_from_slice(&size.to_be_bytes());
        body[100..104].copy_from_slice(&cnt.to_be_bytes());
        body[104..108].copy_from_slice(&blk.to_be_bytes());
        body[108..112].copy_from_slice(&cnt.to_be_bytes());
        r.extend_from_slice(&body);
        r
    };
    let make_dir_rec = |parent: u32, name: &str, cnid: u32| -> Vec<u8> {
        let mut r = encode_key(parent, name);
        let mut body = vec![0u8; 88];
        body[0..2].copy_from_slice(&1u16.to_be_bytes());
        body[8..12].copy_from_slice(&cnid.to_be_bytes());
        body[42..44].copy_from_slice(&(0o040755u16).to_be_bytes());
        r.extend_from_slice(&body);
        r
    };

    let recs = [
        make_file_rec(2, "link", 16, 0o120777, 10, 9, 1),
        make_file_rec(2, "readme.txt", 17, 0o100644, 15, 8, 1),
        make_dir_rec(2, "sub", 18),
        make_file_rec(18, "data.bin", 19, 0o100644, 5000, 10, 2),
    ];
    let mut n1 = [0u8; 4096];
    n1[8] = 0xFF; // leaf
    n1[10..12].copy_from_slice(&(recs.len() as u16).to_be_bytes());
    let mut pos = 14usize;
    for (i, rec) in recs.iter().enumerate() {
        let off_slot = 4096 - 2 * (i + 1);
        n1[off_slot..off_slot + 2].copy_from_slice(&(pos as u16).to_be_bytes());
        n1[pos..pos + rec.len()].copy_from_slice(rec);
        pos += rec.len();
    }
    let free_slot = 4096 - 2 * (recs.len() + 1);
    n1[free_slot..free_slot + 2].copy_from_slice(&(pos as u16).to_be_bytes());
    disk.write_at(5 * 4096, &n1);

    disk.write_at(8 * 4096, b"CorgOS HFS+ OK!");
    disk.write_at(9 * 4096, b"readme.txt");
    let data_pat: Vec<u8> = (0..5000).map(|i| ((i * 13 + 5) & 0xFF) as u8).collect();
    disk.write_at(10 * 4096, &data_pat);

    let fs = HfsPlusFs::mount(disk).expect("mount HFS+");
    let root = fs.list_dir("/").expect("list /");
    assert_eq!(root.len(), 3);
    assert_eq!(fs.read_symlink("/link").unwrap(), "readme.txt");

    let mut small = [0u8; 32];
    let n = fs.read_file("/README.TXT", 0, &mut small).unwrap();
    assert_eq!(&small[..n], b"CorgOS HFS+ OK!");

    let mut big = vec![0u8; 5000];
    assert_eq!(fs.read_file("/sub/data.bin", 0, &mut big).unwrap(), 5000);
    assert_eq!(big, data_pat);
}

#[test]
fn test_apfs_synthetic_volume_checksum_omap_and_extents() {
    // Build a 32-block (128 KiB, 4 KiB blocks) APFS container:
    // - Block 0: NXSB container superblock (`omap_oid = 1`, `fs_oid[0] = 100`, `xid = 1`)
    // - Block 1: Container OMAP (`om_tree_oid = 2`)
    // - Block 2: Container OMAP B-Tree leaf (`oid 100 -> paddr 3`)
    // - Block 3: APSB volume superblock (`apfs_omap_oid = 4`, `apfs_root_tree_oid = 200`, name `"CorgVol"`)
    // - Block 4: Volume OMAP (`om_tree_oid = 5`)
    // - Block 5: Volume OMAP B-Tree leaf (`oid 200 -> paddr 6`)
    // - Block 6: FS Root B-Tree leaf containing root inode 2, dir_rec `hello.txt` -> 16, inode 16 (dstream 15B), file_extent (private_id=16 -> paddr 10)
    // - Block 10: file payload `"CorgOS APFS OK!"`
    let mut disk = MemDisk::new(32);

    let stamp_apfs = |blk: &mut [u8; 4096], oid: u64, xid: u64, otype: u32| {
        blk[8..16].copy_from_slice(&oid.to_le_bytes());
        blk[16..24].copy_from_slice(&xid.to_le_bytes());
        blk[24..28].copy_from_slice(&otype.to_le_bytes());
        let c = fletcher64(blk);
        blk[0..8].copy_from_slice(&c.to_le_bytes());
    };

    // Block 0: NXSB
    let mut nx = [0u8; 4096];
    nx[32..36].copy_from_slice(b"NXSB");
    nx[36..40].copy_from_slice(&4096u32.to_le_bytes());
    nx[40..48].copy_from_slice(&32u64.to_le_bytes());
    nx[104..108].copy_from_slice(&0u32.to_le_bytes());
    nx[160..168].copy_from_slice(&1u64.to_le_bytes());
    nx[184..192].copy_from_slice(&100u64.to_le_bytes());
    stamp_apfs(&mut nx, 1, 1, 0x8000_0001);
    disk.0[0] = nx;

    let build_omap = |tree_paddr: u64| -> [u8; 4096] {
        let mut b = [0u8; 4096];
        b[48..56].copy_from_slice(&tree_paddr.to_le_bytes());
        stamp_apfs(&mut b, 2, 1, 0x4000_000B);
        b
    };
    let build_omap_leaf = |oid: u64, paddr: u64| -> [u8; 4096] {
        let mut b = [0u8; 4096];
        b[32..34].copy_from_slice(&(0x0007u16).to_le_bytes()); // ROOT | LEAF | FIXED_KV
        b[34..36].copy_from_slice(&0u16.to_le_bytes());
        b[36..40].copy_from_slice(&1u32.to_le_bytes());
        b[40..42].copy_from_slice(&0u16.to_le_bytes()); // toc off
        b[42..44].copy_from_slice(&4u16.to_le_bytes()); // toc len
        // TOC entry 0: k_off=0, v_off=16 (relative to val_end = 4096 - 40 = 4056)
        b[56..58].copy_from_slice(&0u16.to_le_bytes());
        b[58..60].copy_from_slice(&16u16.to_le_bytes());
        // Key @ 60: (oid, xid=1)
        b[60..68].copy_from_slice(&oid.to_le_bytes());
        b[68..76].copy_from_slice(&1u64.to_le_bytes());
        // Val @ 4056 - 16 = 4040: (flags=0, size=4096, paddr)
        b[4044..4048].copy_from_slice(&4096u32.to_le_bytes());
        b[4048..4056].copy_from_slice(&paddr.to_le_bytes());
        stamp_apfs(&mut b, 3, 1, 0x4000_0002);
        b
    };

    disk.0[1] = build_omap(2);
    disk.0[2] = build_omap_leaf(100, 3);

    // Block 3: APSB
    let mut ap = [0u8; 4096];
    ap[32..36].copy_from_slice(b"APSB");
    ap[128..136].copy_from_slice(&4u64.to_le_bytes());
    ap[136..144].copy_from_slice(&200u64.to_le_bytes());
    ap[704..711].copy_from_slice(b"CorgVol");
    stamp_apfs(&mut ap, 100, 1, 0x0000_000D);
    disk.0[3] = ap;

    disk.0[4] = build_omap(5);
    disk.0[5] = build_omap_leaf(200, 6);

    // Block 6: FS Root B-Tree leaf (variable KV, sorted by `(obj_id, obj_type)`):
    // 1. (2, 3 INODE)
    // 2. (2, 9 DIR_REC "hello.txt" -> 16)
    // 3. (16, 3 INODE, private_id=16, dstream size=15)
    // 4. (16, 8 FILE_EXTENT log=0, len=4096, phys=10)
    let mk_jkey = |oid: u64, ty: u8| -> Vec<u8> {
        ((oid & 0x0FFF_FFFF_FFFF_FFFF) | ((ty as u64) << 60))
            .to_le_bytes()
            .to_vec()
    };
    let mut root_ino_val = vec![0u8; 92];
    root_ino_val[80..82].copy_from_slice(&(0o040755u16).to_le_bytes());

    let mut drec_k = mk_jkey(2, 9);
    let dname = b"hello.txt\0";
    drec_k.extend_from_slice(&(dname.len() as u32).to_le_bytes());
    drec_k.extend_from_slice(dname);
    let mut drec_v = vec![0u8; 18];
    drec_v[0..8].copy_from_slice(&16u64.to_le_bytes());
    drec_v[16..18].copy_from_slice(&8u16.to_le_bytes()); // DT_REG

    let mut file_ino_val = vec![0u8; 92 + 4 + 4 + 40];
    file_ino_val[0..8].copy_from_slice(&2u64.to_le_bytes());
    file_ino_val[8..16].copy_from_slice(&16u64.to_le_bytes()); // private_id
    file_ino_val[80..82].copy_from_slice(&(0o100644u16).to_le_bytes());
    file_ino_val[92..94].copy_from_slice(&1u16.to_le_bytes()); // 1 xfield
    file_ino_val[96] = 8; // INO_EXT_TYPE_DSTREAM
    file_ino_val[98..100].copy_from_slice(&40u16.to_le_bytes());
    file_ino_val[100..108].copy_from_slice(&15u64.to_le_bytes()); // size = 15
    file_ino_val[108..116].copy_from_slice(&4096u64.to_le_bytes()); // alloced = 4096

    let mut ext_k = mk_jkey(16, 8);
    ext_k.extend_from_slice(&0u64.to_le_bytes()); // logical_addr = 0
    let mut ext_v = vec![0u8; 24];
    ext_v[0..8].copy_from_slice(&4096u64.to_le_bytes());
    ext_v[8..16].copy_from_slice(&10u64.to_le_bytes()); // phys_block_num = 10

    let kvs = [
        (mk_jkey(2, 3), root_ino_val),
        (drec_k, drec_v),
        (mk_jkey(16, 3), file_ino_val),
        (ext_k, ext_v),
    ];
    let mut leaf = [0u8; 4096];
    leaf[32..34].copy_from_slice(&(0x0003u16).to_le_bytes()); // ROOT | LEAF (variable KV)
    leaf[36..40].copy_from_slice(&(kvs.len() as u32).to_le_bytes());
    let toc_len = (kvs.len() * 8) as u16;
    leaf[42..44].copy_from_slice(&toc_len.to_le_bytes());
    let key_base = 56 + toc_len as usize;
    let val_end = 4096 - 40;
    let mut k_cur = 0usize;
    let mut v_cur = 0usize;
    for (i, (k, v)) in kvs.iter().enumerate() {
        let to = 56 + i * 8;
        v_cur += v.len();
        leaf[to..to + 2].copy_from_slice(&(k_cur as u16).to_le_bytes());
        leaf[to + 2..to + 4].copy_from_slice(&(k.len() as u16).to_le_bytes());
        leaf[to + 4..to + 6].copy_from_slice(&(v_cur as u16).to_le_bytes());
        leaf[to + 6..to + 8].copy_from_slice(&(v.len() as u16).to_le_bytes());
        leaf[key_base + k_cur..key_base + k_cur + k.len()].copy_from_slice(k);
        leaf[val_end - v_cur..val_end - v_cur + v.len()].copy_from_slice(v);
        k_cur += k.len();
    }
    stamp_apfs(&mut leaf, 200, 1, 0x0000_0002);
    disk.0[6] = leaf;

    disk.write_at(10 * 4096, b"CorgOS APFS OK!");

    let fs = ApfsFs::mount(disk).expect("mount APFS");
    assert_eq!(fs.volume_name(), "CorgVol");
    let ents = fs.list_dir("/").expect("list /");
    assert_eq!(ents.len(), 1);
    assert_eq!(ents[0].2, "hello.txt");
    let st = fs.stat_path("/hello.txt").expect("stat /hello.txt");
    assert_eq!(st.st_mode & S_IFMT, S_IFREG);
    assert_eq!(st.st_size, 15);
    let mut buf = [0u8; 32];
    let n = fs.read_file("/hello.txt", 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"CorgOS APFS OK!");
}

/// On macOS hosts, create genuine Apple-formatted HFS+ and APFS volumes via `hdiutil`
/// and verify `HfsPlusFs` and `ApfsFs` read directories, nested multi-block files, and symlinks
/// identically to macOS.
#[cfg(target_os = "macos")]
#[test]
fn test_real_macos_hdiutil_hfsplus_and_apfs_volumes() {
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;

    let tmp_root = std::env::temp_dir().join(format!("corgos_fs_test_{}", std::process::id()));
    let src_dir = tmp_root.join("src");
    let sub_dir = src_dir.join("nested");
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&sub_dir).expect("mkdir src/nested");

    let hello_bytes = b"Hello from real macOS volume!\n";
    let multi_blk: Vec<u8> = (0..18_000).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect();
    fs::write(src_dir.join("hello.txt"), hello_bytes).unwrap();
    fs::write(sub_dir.join("payload.bin"), &multi_blk).unwrap();
    std::os::unix::fs::symlink("hello.txt", src_dir.join("sym.txt")).unwrap();

    let extract_gpt_part = |raw: &[u8], type_guid: &[u8; 16]| -> Vec<u8> {
        assert_eq!(&raw[512..520], b"EFI PART", "expected GPT header");
        let part_lba = u64::from_le_bytes(raw[512 + 72..512 + 80].try_into().unwrap()) as usize;
        let num_parts = u32::from_le_bytes(raw[512 + 80..512 + 84].try_into().unwrap()) as usize;
        let ent_sz = u32::from_le_bytes(raw[512 + 84..512 + 88].try_into().unwrap()) as usize;
        for i in 0..num_parts {
            let off = part_lba * 512 + i * ent_sz;
            if off + 128 > raw.len() {
                break;
            }
            if &raw[off..off + 16] == type_guid {
                let first = u64::from_le_bytes(raw[off + 32..off + 40].try_into().unwrap()) as usize;
                let last = u64::from_le_bytes(raw[off + 40..off + 48].try_into().unwrap()) as usize;
                return raw[first * 512..(last + 1) * 512].to_vec();
            }
        }
        panic!("GPT partition with expected GUID not found");
    };

    // 1. Real Apple HFS+ image via `hdiutil create -fs HFS+`
    let hfs_dmg: PathBuf = tmp_root.join("real_hfs.dmg");
    let st = Command::new("/usr/bin/hdiutil")
        .args([
            "create",
            "-quiet",
            "-srcfolder",
            src_dir.to_str().unwrap(),
            "-fs",
            "HFS+",
            "-format",
            "UDTO",
            "-ov",
            hfs_dmg.to_str().unwrap(),
        ])
        .status()
        .expect("run hdiutil HFS+");
    assert!(st.success(), "hdiutil create HFS+ failed");
    let hfs_cdr = tmp_root.join("real_hfs.dmg.cdr");
    let hfs_raw = fs::read(&hfs_cdr).expect("read HFS+ cdr");
    // HFS+ GPT Type GUID: 48465300-0000-11AA-AA11-00306543ECAC (mixed-endian)
    const HFS_GUID: [u8; 16] = [
        0x00, 0x53, 0x46, 0x48, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC,
        0xAC,
    ];
    let hfs_part = if &hfs_raw[1024..1026] == b"H+" || &hfs_raw[1024..1026] == b"HX" {
        hfs_raw
    } else {
        extract_gpt_part(&hfs_raw, &HFS_GUID)
    };
    let hfs = HfsPlusFs::mount(MemDisk::from_bytes(&hfs_part)).expect("mount real macOS HFS+");
    let hfs_root = hfs.list_dir("/").expect("HFS+ list /");
    assert!(hfs_root.iter().any(|e| e.2 == "hello.txt"));
    assert!(hfs_root.iter().any(|e| e.2 == "nested" && e.1 == 2));
    let mut hbuf = vec![0u8; 64];
    let hn = hfs.read_file("/hello.txt", 0, &mut hbuf).unwrap();
    assert_eq!(&hbuf[..hn], hello_bytes);
    let mut hbig = vec![0u8; multi_blk.len()];
    assert_eq!(hfs.read_file("/nested/payload.bin", 0, &mut hbig).unwrap(), multi_blk.len());
    assert_eq!(hbig, multi_blk);
    assert_eq!(hfs.stat_path("/sym.txt").unwrap().st_mode & S_IFMT, S_IFLNK);
    assert_eq!(hfs.read_symlink("/sym.txt").unwrap(), "hello.txt");

    // 2. Real Apple APFS image via `hdiutil create -fs APFS`
    let apfs_dmg: PathBuf = tmp_root.join("real_apfs.dmg");
    let st2 = Command::new("/usr/bin/hdiutil")
        .args([
            "create",
            "-quiet",
            "-srcfolder",
            src_dir.to_str().unwrap(),
            "-fs",
            "APFS",
            "-format",
            "UDTO",
            "-ov",
            apfs_dmg.to_str().unwrap(),
        ])
        .status()
        .expect("run hdiutil APFS");
    assert!(st2.success(), "hdiutil create APFS failed");
    let apfs_cdr = tmp_root.join("real_apfs.dmg.cdr");
    let apfs_raw = fs::read(&apfs_cdr).expect("read APFS cdr");
    // APFS GPT Type GUID: 7C3457EF-0000-11AA-AA11-00306543ECAC (mixed-endian)
    const APFS_GUID: [u8; 16] = [
        0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC,
        0xAC,
    ];
    let apfs_part = if &apfs_raw[32..36] == b"NXSB" {
        apfs_raw
    } else {
        extract_gpt_part(&apfs_raw, &APFS_GUID)
    };
    let apfs = ApfsFs::mount(MemDisk::from_bytes(&apfs_part)).expect("mount real macOS APFS");
    let apfs_root = apfs.list_dir("/").expect("APFS list /");
    assert!(apfs_root.iter().any(|e| e.2 == "hello.txt"));
    assert!(apfs_root.iter().any(|e| e.2 == "nested" && e.1 == 2));
    let mut abuf = vec![0u8; 64];
    let an = apfs.read_file("/hello.txt", 0, &mut abuf).unwrap();
    assert_eq!(&abuf[..an], hello_bytes);
    let mut abig = vec![0u8; multi_blk.len()];
    assert_eq!(apfs.read_file("/nested/payload.bin", 0, &mut abig).unwrap(), multi_blk.len());
    assert_eq!(abig, multi_blk);
    assert_eq!(apfs.stat_path("/nested").unwrap().st_mode & S_IFMT, S_IFDIR);
    assert_eq!(apfs.stat_path("/sym.txt").unwrap().st_mode & S_IFMT, S_IFLNK);
    assert_eq!(apfs.read_symlink("/sym.txt").unwrap(), "hello.txt");

    let _ = fs::remove_dir_all(&tmp_root);
}
