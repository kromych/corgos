use super::*;
use functions::cmac;

fn hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2);
    core::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}

#[test]
fn rfc4493_section_4_aes_cmac() {
    let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
    let msg = hex::<64>(concat!(
        "6bc1bee22e409f96e93d7e117393172a",
        "ae2d8a571e03ac9c9eb76fac45af8e51",
        "30c81c46a35ce411e5fbc1191a0a52ef",
        "f69f2445df4f9b17ad2b417be66c3710",
    ));
    for (len, mac) in [
        (0, "bb1d6929e95937287fa37d129b756746"),
        (16, "070a16b46b4d4144f79bdd9dd04a287c"),
        (40, "dfa66747de9ae63030ca32611497c827"),
        (64, "51f0bebf7e3b9d92fc49741779363cfe"),
    ] {
        assert_eq!(*cmac(&key, &msg[..len]), hex(mac));
    }
}

const A: Address = Address {
    random: false,
    bytes: [0xce, 0xbf, 0x37, 0x37, 0x12, 0x56],
};
const B: Address = Address {
    random: false,
    bytes: [0xc1, 0xcf, 0x2d, 0x70, 0x13, 0xa7],
};
const NA: Block = 0xd5cb8454_d177733e_ffffb2ec_712baeab_u128.to_be_bytes();
const NB: Block = 0xa6e8e7cc_25a75f6e_216583f7_ff3dc4cf_u128.to_be_bytes();

#[test]
fn bluetooth_core_vol_3_part_h_appendix_d_2_through_d_5() {
    let u = hex("20b003d2f297be2c5e2c83a7e9f9a5b9eff49111acf4fddbcc0301480e359de6");
    let v = hex("55188b3d32f6bb9a900afcfbeed4e72a59cb9ac2f19d7cfb6b4fdd49f47fc5fd");
    assert_eq!(*f4(&u, &v, &NA), hex("f2c916f107a9bd1cf1eda1bea974872d"));
    let w = hex("ec0234a357c8ad05341010a60a397d9b99796b13b4f866f1868d34f373bfa698");
    let a = address(A).unwrap();
    let b = address(B).unwrap();
    assert_eq!(a, hex("0056123737bfce"));
    assert_eq!(b, hex("00a713702dcfc1"));
    let schedule = F5::new(&w, &NA, &NB, &a, &b);
    let mac = schedule.mac_key();
    assert_eq!(*mac, hex("2965f176a1084a02fd3f6a20ce636e20"));
    assert_eq!(*schedule.ltk(), hex("6986791169d7cd23980522b594750a38"));
    let r = hex("12a3343bb453bb5408da42d20c2d0fc8");
    assert_eq!(
        *f6(&mac, &NA, &NB, &r, &[1, 1, 2], &a, &b),
        hex("e3c473989cd0e8c5d26c0b09da958f61")
    );
    assert_eq!(g2(&u, &v, &NA, &NB), 0x2f9ed5ba);
}

// Core v7.0, Vol 2 Part G §7.1.2, second P-256 data set. The first
// data set uses the debug key, which is explicitly forbidden here.
const SKA: &str = "06a516693c9aa31a6084545d0c5db641b48572b97203ddffb7ac73f7d0457663";
const SKB: &str = "529aa0670d72cd6497502ed473502b037e8803b5c60829a5a3caa219505530ba";
const XA: &str = "2c31a47b5779809ef44cb5eaaf5c3e43d5f8faad4a8794cb987e9b03745c78dd";
const YA: &str = "919512183898dfbecd52e2408e43871fd021109117bd3ed4eaf8437743715d4f";
const XB: &str = "f465e43ff23d3f1b9dc7dfc04da8758184dbc966204796eccf0d6cf5e16500cc";
const YB: &str = "0201d048bcbbd899eeefc424164e33c201c2b010ca6b4d43a8a155cad8ecb279";
const DH: &str = "ab85843a2f6d883f62e5684b38e307335fe6e1945ecd19604105c6f23221eb69";

fn entropy(secret: &str, nonce: Block) -> [u8; 48] {
    let mut bytes = [0u8; 48];
    bytes[..32].copy_from_slice(&hex::<32>(secret));
    bytes[32..].copy_from_slice(&nonce);
    bytes
}

fn public_key(x: &str, y: &str) -> Vec<u8> {
    let mut out = vec![PUBLIC_KEY];
    out.extend(hex::<32>(x).into_iter().rev());
    out.extend(hex::<32>(y).into_iter().rev());
    out
}

fn initiator() -> Session {
    Session::new(Role::Initiator, A, B, entropy(SKA, NA), 0).unwrap()
}

fn responder() -> Session {
    Session::new(Role::Responder, B, A, entropy(SKB, NB), 0).unwrap()
}

fn features() -> (Session, Session) {
    let (mut i, mut r) = (initiator(), responder());
    assert!(r.take_tx().is_none());
    let req = i.take_tx().unwrap();
    assert_eq!(req, [1, 1, 0, 13, 16, 0, 0]);
    r.receive(1, &req).unwrap();
    let resp = r.take_tx().unwrap();
    assert_eq!(resp, [2, 1, 0, 13, 16, 0, 0]);
    i.receive(2, &resp).unwrap();
    (i, r)
}

fn nonces() -> (Session, Session) {
    let (mut i, mut r) = features();
    let pa = i.take_tx().unwrap();
    assert_eq!(pa, public_key(XA, YA));
    r.receive(3, &pa).unwrap();
    let pb = r.take_tx().unwrap();
    assert_eq!(pb, public_key(XB, YB));
    i.receive(4, &pb).unwrap();
    let cb = r.take_tx().unwrap();
    assert_eq!(cb[0], CONFIRM);
    assert_eq!(block(&cb[1..]), f4(&hex(XB), &hex(XA), &NB));
    i.receive(5, &cb).unwrap();
    let ra = i.take_tx().unwrap();
    assert_eq!(ra[0], RANDOM);
    assert_eq!(*block(&ra[1..]), NA);
    r.receive(6, &ra).unwrap();
    (i, r)
}

fn prompts() -> (Session, Session) {
    let (mut i, mut r) = nonces();
    let rb = r.take_tx().unwrap();
    assert_eq!(rb[0], RANDOM);
    assert_eq!(*block(&rb[1..]), NB);
    i.receive(7, &rb).unwrap();
    let digits = g2(&hex(XA), &hex(XB), &NA, &NB) % 1_000_000;
    for s in [&mut i, &mut r] {
        assert_eq!(s.prompt(), Some(digits));
        assert!(s.take_tx().is_none());
        assert!(s.take_key().is_none());
    }
    (i, r)
}

#[test]
fn either_approval_order_gives_one_authenticated_hci_ltk() {
    for responder_first in [false, true] {
        let (mut i, mut r) = prompts();
        if responder_first {
            r.approve(8, true).unwrap();
            assert!(r.prompt().is_none());
            assert!(r.take_tx().is_none());
        }
        i.approve(9, true).unwrap();
        let ea = i.take_tx().unwrap();
        assert_eq!(ea[0], DHKEY_CHECK);
        assert!(i.prompt().is_none());
        assert!(i.take_key().is_none());
        r.receive(10, &ea).unwrap();
        if !responder_first {
            assert!(r.take_tx().is_none());
            assert!(r.take_key().is_none());
            assert!(r.prompt().is_some());
            r.approve(11, true).unwrap();
        }
        assert!(r.take_key().is_none());
        let eb = r.take_tx().unwrap();
        assert_eq!(eb[0], DHKEY_CHECK);
        let a = address(A).unwrap();
        let b = address(B).unwrap();
        let schedule = F5::new(&hex(DH), &NA, &NB, &a, &b);
        let mac = schedule.mac_key();
        assert_eq!(
            block(&ea[1..]),
            f6(&mac, &NA, &NB, &ZERO, &[13, 0, 1], &a, &b)
        );
        assert_eq!(
            block(&eb[1..]),
            f6(&mac, &NB, &NA, &ZERO, &[13, 0, 1], &b, &a)
        );
        i.receive(12, &eb).unwrap();
        let mut expected = *schedule.ltk();
        expected.reverse();
        for s in [&mut i, &mut r] {
            assert_eq!(s.take_key().unwrap().as_le_bytes(), &expected);
            assert!(s.take_key().is_none());
            assert!(s.deadline_ms().is_none());
            assert!(s.prompt().is_none());
            assert!(s.take_tx().is_none());
        }
    }
}

fn terminal(s: &mut Session, reason: Option<u8>) {
    assert!(matches!(s.step, Step::Failed));
    assert_eq!(s.take_tx(), reason.map(|code| vec![FAILED, code]));
    assert!(s.take_tx().is_none());
    assert!(s.deadline_ms().is_none());
    assert!(s.prompt().is_none());
    assert!(s.take_key().is_none());
    assert_eq!(s.approve(20, true), Err(Error::Closed));
    assert_eq!(
        s.receive(21, &[REQUEST, 1, 0, 13, 16, 0, 0]),
        Err(Error::Closed)
    );
    assert!(s.take_tx().is_none());
}

#[test]
fn rejection_even_after_peer_approval_never_releases_a_key() {
    let (mut i, mut r) = prompts();
    i.approve(9, true).unwrap();
    r.receive(10, &i.take_tx().unwrap()).unwrap();
    assert_eq!(r.approve(11, false), Err(Error::Rejected));
    let failed = r.take_tx().unwrap();
    assert_eq!(failed, [FAILED, 0x0c]);
    assert_eq!(i.receive(12, &failed), Err(Error::Peer(0x0c)));
    terminal(&mut i, None);
    terminal(&mut r, None);
}

#[test]
fn timeout_at_last_transmission_plus_30_seconds_sends_nothing() {
    let (mut i, mut r) = prompts();
    assert_eq!(i.deadline_ms(), Some(30_005));
    assert_eq!(r.deadline_ms(), Some(30_006));
    i.approve(30_004, true).unwrap();
    assert_eq!(i.deadline_ms(), Some(60_004));
    r.receive(30_005, &i.take_tx().unwrap()).unwrap();
    assert_eq!(r.approve(30_006, true), Err(Error::Timeout));
    assert_eq!(i.tick(60_004), Err(Error::Timeout));
    terminal(&mut i, None);
    terminal(&mut r, None);
    let mut idle = responder();
    assert_eq!(
        idle.receive(30_000, &[REQUEST, 1, 0, 13, 16, 0, 0]),
        Err(Error::Timeout)
    );
    terminal(&mut idle, None);
}

#[test]
fn cancellation_replaces_queued_frames_and_revokes_prompts() {
    let (mut i, mut r) = features();
    r.receive(3, &i.take_tx().unwrap()).unwrap();
    r.cancel().unwrap();
    terminal(&mut r, Some(8));
    let (mut i, _) = prompts();
    i.cancel().unwrap();
    terminal(&mut i, Some(8));
}

#[test]
fn no_approval_without_prompt_or_twice_or_after_clock_regression() {
    let mut r = responder();
    assert_eq!(r.approve(1, true), Err(Error::Unexpected));
    terminal(&mut r, Some(8));
    let (mut i, mut r) = prompts();
    i.approve(10, true).unwrap();
    assert_eq!(i.approve(11, true), Err(Error::Unexpected));
    terminal(&mut i, Some(8));
    assert_eq!(r.approve(2, true), Err(Error::Timeout));
    terminal(&mut r, None);
}

#[test]
fn malformed_lengths_unsupported_commands_and_wrong_order_are_terminal() {
    for (opcode, len) in [(1, 7), (2, 7), (3, 17), (4, 17), (5, 2), (12, 65), (13, 17)] {
        for bad in [len - 1, len + 1] {
            let mut r = responder();
            assert_eq!(r.receive(1, &vec![opcode; bad]), Err(Error::Invalid));
            terminal(&mut r, Some(10));
        }
    }
    for (pdu, error, reason) in [
        (&[][..], Error::Invalid, Some(10)),
        (&[0xff][..], Error::Unsupported, Some(7)),
        (&[RANDOM; 17][..], Error::Unexpected, Some(8)),
        (&[FAILED, 0xff][..], Error::Peer(8), None),
    ] {
        let mut r = responder();
        assert_eq!(r.receive(1, pdu), Err(error));
        terminal(&mut r, reason);
    }
}

#[test]
fn both_roles_require_the_full_authenticated_bonding_profile() {
    for (index, value, error, reason) in [
        (1, 3, Error::Authentication, 3),  // NoInputNoOutput
        (2, 1, Error::Authentication, 3),  // OOB
        (3, 5, Error::Authentication, 3),  // Legacy
        (3, 9, Error::Authentication, 3),  // No MITM
        (3, 12, Error::Authentication, 3), // No bonding
        (4, 15, Error::KeySize, 6),
        (4, 17, Error::Invalid, 10),
        (5, 1, Error::Authentication, 3),
        (6, 2, Error::Authentication, 3),
    ] {
        let (mut i, mut r) = (initiator(), responder());
        let mut pdu = i.take_tx().unwrap();
        pdu[index] = value;
        assert_eq!(r.receive(1, &pdu), Err(error));
        pdu[0] = RESPONSE;
        assert_eq!(i.receive(1, &pdu), Err(error));
        terminal(&mut r, Some(reason));
        terminal(&mut i, Some(reason));
    }
}

#[test]
fn reject_unusable_entropy_addresses_and_public_keys() {
    const DEBUG_SECRET: &str = "3f49f6d4a3c55f3874c9b3e3d2103f504aff607beb40b7995899b8a6cd3c1abd";
    for data in [
        [0; 48],
        [255; 48],
        entropy(DEBUG_SECRET, NA),
        entropy(SKA, ZERO),
    ] {
        assert!(matches!(
            Session::new(Role::Initiator, A, B, data, 0),
            Err(Error::Entropy)
        ));
    }
    for peer in [
        A,
        Address::default(),
        Address { random: true, ..A },
        Address {
            random: true,
            bytes: [0, 0, 0, 0, 0, 0xc0],
        },
    ] {
        assert!(matches!(
            Session::new(Role::Initiator, A, peer, [1; 48], 0),
            Err(Error::Address)
        ));
    }
    let static_addr = Address {
        random: true,
        bytes: [1, 2, 3, 4, 5, 0xc6],
    };
    assert_eq!(address(static_addr), Ok([1, 0xc6, 5, 4, 3, 2, 1]));
    let debug_key = public_key(
        "20b003d2f297be2c5e2c83a7e9f9a5b9eff49111acf4fddbcc0301480e359de6",
        "dc809c49652aeb6d63329abf5a52155c766345c28fed3024741c8ed01589d28b",
    );
    for (pdu, error, reason) in [
        (debug_key, Error::Invalid, 10),
        (vec![PUBLIC_KEY; 65], Error::Invalid, 10),
        (public_key(XB, YB), Error::DhKeyCheck, 11),
    ] {
        let (_, mut r) = features();
        assert_eq!(r.receive(3, &pdu), Err(error));
        terminal(&mut r, Some(reason));
    }
}

#[test]
fn confirm_and_both_dhkey_checks_must_match() {
    let (mut i, mut r) = nonces();
    let mut rb = r.take_tx().unwrap();
    rb[1] ^= 1;
    assert_eq!(i.receive(7, &rb), Err(Error::Confirm));
    terminal(&mut i, Some(4));
    let (mut i, mut r) = prompts();
    i.approve(8, true).unwrap();
    let mut ea = i.take_tx().unwrap();
    ea[1] ^= 1;
    assert_eq!(r.receive(9, &ea), Err(Error::DhKeyCheck));
    terminal(&mut r, Some(11));
    let (mut i, mut r) = prompts();
    i.approve(8, true).unwrap();
    r.approve(8, true).unwrap();
    r.receive(9, &i.take_tx().unwrap()).unwrap();
    let mut eb = r.take_tx().unwrap();
    eb[16] ^= 1;
    assert_eq!(i.receive(10, &eb), Err(Error::DhKeyCheck));
    terminal(&mut i, Some(11));
}

#[test]
fn no_early_or_duplicate_dhkey_checks() {
    let (mut i, mut r) = prompts();
    assert_eq!(i.receive(9, &[DHKEY_CHECK; 17]), Err(Error::Unexpected));
    terminal(&mut i, Some(8));
    let (mut i, _) = prompts();
    i.approve(8, true).unwrap();
    let ea = i.take_tx().unwrap();
    r.receive(9, &ea).unwrap();
    assert_eq!(r.receive(10, &ea), Err(Error::Unexpected));
    terminal(&mut r, Some(8));
}

#[test]
fn static_address_type_is_bound_to_peer_authentication() {
    let local = Address {
        random: true,
        bytes: [1, 2, 3, 4, 5, 0xc6],
    };
    let peer = Address {
        random: false,
        ..local
    };
    let mut i = Session::new(Role::Initiator, local, B, entropy(SKA, NA), 0).unwrap();
    let mut r = Session::new(Role::Responder, B, peer, entropy(SKB, NB), 0).unwrap();
    for t in [1, 3, 5] {
        r.receive(t, &i.take_tx().unwrap()).unwrap();
        while let Some(reply) = r.take_tx() {
            i.receive(t + 1, &reply).unwrap();
        }
    }
    assert!(i.prompt().is_some());
    assert_eq!(i.prompt(), r.prompt());
    i.approve(7, true).unwrap();
    r.approve(8, true).unwrap();
    assert_eq!(r.receive(9, &i.take_tx().unwrap()), Err(Error::DhKeyCheck));
    terminal(&mut r, Some(11));
}

#[test]
fn transport_abort_discards_unclaimed_ltk_and_final_response() {
    let (mut i, mut r) = prompts();
    i.approve(8, true).unwrap();
    r.approve(9, true).unwrap();
    r.receive(10, &i.take_tx().unwrap()).unwrap();
    assert!(matches!(r.step, Step::Complete(Some(_))));
    assert_eq!(r.cancel(), Err(Error::Closed));
    terminal(&mut r, None);
}
