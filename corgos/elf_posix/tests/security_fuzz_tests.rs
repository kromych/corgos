//! Round 1 adversarial ELF64 loader, stack builder, and jail path confinement fuzz tests.

use corgos_abi::elf64::EM_X86_64;
use corgos_elf_posix::elf_loader::{
    build_initial_stack_pages, extract_interp_path, plan_elf64_load,
};
use corgos_elf_posix::jail::{
    is_confined_to_jail, resolve_in_jail, resolve_in_jail_with_symlinks_opt, ELOOP,
};

struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = (self.next_u64() & 0xFF) as u8;
        }
    }
}

#[test]
fn test_elf64_rejects_multi_segment_oom_bomb_wx_and_kernel_va() {
    // Craft an ELF64 with 10 PT_LOAD segments of 64 MiB each (640 MiB cumulative > 256 MiB cap).
    let phnum = 10u16;
    let mut elf = vec![0u8; 64 + (phnum as usize) * 56];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // 64-bit
    elf[5] = 1; // LE
    elf[6] = 1; // version
    elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&phnum.to_le_bytes());
    for i in 0..phnum as usize {
        let off = 64 + i * 56;
        let va = 0x0040_0000u64 + (i as u64) * 0x0500_0000;
        let flags: u32 = if i == 0 { 5 } else { 6 }; // RX then RW
        elf[off..off + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        elf[off + 4..off + 8].copy_from_slice(&flags.to_le_bytes());
        elf[off + 16..off + 24].copy_from_slice(&va.to_le_bytes());
        elf[off + 40..off + 48].copy_from_slice(&(64u64 * 1024 * 1024).to_le_bytes()); // p_memsz = 64 MiB
    }
    assert!(
        plan_elf64_load(&elf, None, EM_X86_64).is_err(),
        "cumulative 640 MiB multi-segment ELF bomb must be rejected"
    );

    // W|X segment (`flags = 7`) must be rejected.
    let mut wx_elf = vec![0u8; 64 + 56];
    wx_elf[..64].copy_from_slice(&elf[..64]);
    wx_elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    wx_elf[64..68].copy_from_slice(&1u32.to_le_bytes());
    wx_elf[68..72].copy_from_slice(&7u32.to_le_bytes()); // PF_R | PF_W | PF_X
    wx_elf[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    wx_elf[104..112].copy_from_slice(&4096u64.to_le_bytes());
    assert!(plan_elf64_load(&wx_elf, None, EM_X86_64).is_err(), "W|X ELF must be rejected");

    // Kernel-half p_vaddr must be rejected.
    wx_elf[68..72].copy_from_slice(&5u32.to_le_bytes());
    wx_elf[24..32].copy_from_slice(&0xFFFF_FFFF_8000_0000u64.to_le_bytes());
    wx_elf[80..88].copy_from_slice(&0xFFFF_FFFF_8000_0000u64.to_le_bytes());
    assert!(plan_elf64_load(&wx_elf, None, EM_X86_64).is_err(), "kernel VA ELF must be rejected");
}

#[test]
fn test_elf64_fuzz_500_hostile_images_and_stack_builder_bounds() {
    let mut rng = XorShift64(0xE1F6_4000_BEEF_0005);
    for _ in 0..500 {
        let len = rng.next_u64() as usize % 512;
        let mut raw = vec![0u8; len];
        rng.fill(&mut raw);
        if raw.len() >= 4 {
            raw[0..4].copy_from_slice(b"\x7fELF");
        }
        let _ = extract_interp_path(&raw, EM_X86_64);
        let _ = plan_elf64_load(&raw, None, EM_X86_64);
    }

    // Minimal valid ELF to exercise `build_initial_stack_pages` with adversarial 4096 empty args on 1 page.
    let mut ok_elf = vec![0u8; 64 + 56];
    ok_elf[0..4].copy_from_slice(b"\x7fELF");
    ok_elf[4] = 2;
    ok_elf[5] = 1;
    ok_elf[6] = 1;
    ok_elf[16..18].copy_from_slice(&3u16.to_le_bytes());
    ok_elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    ok_elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    ok_elf[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    ok_elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    ok_elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    ok_elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    ok_elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    ok_elf[64..68].copy_from_slice(&1u32.to_le_bytes());
    ok_elf[68..72].copy_from_slice(&5u32.to_le_bytes());
    ok_elf[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    ok_elf[96..104].copy_from_slice(&(64u64 + 56).to_le_bytes()); // file-backed entry
    ok_elf[104..112].copy_from_slice(&4096u64.to_le_bytes());
    let plan = plan_elf64_load(&ok_elf, None, EM_X86_64).unwrap();

    let many_empty_args = vec![String::new(); 4096];
    let many_empty_envs = vec![String::new(); 512];
    let (buf, sp) = build_initial_stack_pages(
        0x0000_7FFF_F000_0000,
        1,
        &many_empty_args,
        &many_empty_envs,
        &plan,
        [0x55; 16],
    );
    assert_eq!(buf.len(), 4096);
    assert_eq!(sp % 16, 0);
}

#[test]
fn test_jail_confinement_blocks_traversal_prefix_and_symlink_escape() {
    let root = "/jails/untrusted";
    for raw in [
        "../../../../etc/shadow",
        "/../../etc/passwd",
        "../untrusted2/secret",
        "/a/b/../../../../../../etc/ssh/password",
        "foo\0/../../etc/shadow",
        "////..///..///",
    ] {
        let (host, _) = resolve_in_jail(root, "/home/user", raw);
        assert!(is_confined_to_jail(root, &host), "escaped jail via '{raw}' -> '{host}'");
    }
    assert!(!is_confined_to_jail(root, "/jails/untrusted2/file"));

    // Symlink pointing to `../../../../etc/shadow` must remain inside `root`.
    let res = resolve_in_jail_with_symlinks_opt(root, "/", "/escape", true, |p| {
        if p == "/jails/untrusted/escape" {
            Some(String::from("../../../../etc/shadow"))
        } else {
            None
        }
    })
    .unwrap();
    assert_eq!(res.0, "/jails/untrusted/etc/shadow");
    assert!(is_confined_to_jail(root, &res.0));

    // Symlink cycle must terminate with `-ELOOP`.
    let cyc = resolve_in_jail_with_symlinks_opt(root, "/", "/a", true, |p| match p {
        "/jails/untrusted/a" => Some(String::from("/b")),
        "/jails/untrusted/b" => Some(String::from("/a")),
        _ => None,
    });
    assert_eq!(cyc, Err(-ELOOP));
}

#[test]
fn test_round2_auth_passwd_shadow_fuzz_500_hostile_inputs() {
    use corgos_elf_posix::auth::{
        format_group, format_passwd, format_shadow, hash_password, parse_group, parse_passwd,
        parse_shadow, verify_password, GroupEntry, PasswdEntry, ShadowEntry, DEFAULT_PBKDF2_ITERS,
    };

    let mut rng = XorShift64(0xA078_5AFE_2222_0009);
    for _ in 0..500 {
        let len = (rng.next_u64() as usize % 300) + 1;
        let mut raw = vec![0u8; len];
        rng.fill(&mut raw);
        let text = String::from_utf8_lossy(&raw);
        let pw = parse_passwd(&text);
        let gr = parse_group(&text);
        let sh = parse_shadow(&text);
        // Every parsed entry must be clean enough to re-serialize safely without injection.
        assert!(format_passwd(&pw).is_ok());
        assert!(format_group(&gr).is_ok());
        assert!(format_shadow(&sh).is_ok());
        // Random hostile shadow hashes must never authenticate a valid password.
        assert!(!verify_password("corgos", &text));
    }

    // Excessive iteration counts (> 1_000_000) and zero/tiny counts (< 1000) must be rejected fast (no CPU DoS).
    assert!(!verify_password(
        "pw",
        "$pbkdf2-sha256$999999999$00112233445566778899aabbccddeeff$0000000000000000000000000000000000000000000000000000000000000000"
    ));
    assert!(!verify_password(
        "pw",
        "$pbkdf2-sha256$0$00112233445566778899aabbccddeeff$0000000000000000000000000000000000000000000000000000000000000000"
    ));
    // Colon, newline, and NUL injection in passwd/group/shadow serializers must fail closed.
    assert!(format_passwd(&[PasswdEntry {
        name: String::from("evil"),
        uid: 1000,
        gid: 1000,
        gecos: String::from("ok:bad"),
        home: String::from("/home/evil"),
        shell: String::from("/bin/sh"),
    }])
    .is_err());
    assert!(format_group(&[GroupEntry {
        name: String::from("wheel"),
        gid: 10,
        members: vec![String::from("alice\nroot:x:0:evil")],
    }])
    .is_err());
    assert!(format_shadow(&[ShadowEntry {
        name: String::from("alice"),
        hash: String::from("$pbkdf2-sha256$4096$aabb:injected"),
    }])
    .is_err());

    // Valid PBKDF2 hash verifies only the exact password.
    let h = hash_password("hunter2", &[0x7Au8; 16], DEFAULT_PBKDF2_ITERS);
    assert!(verify_password("hunter2", &h));
    assert!(!verify_password("hunter3", &h));
    assert!(!verify_password("hunter2\0", &h));
}
