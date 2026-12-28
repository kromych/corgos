//! Exercise the IPC access policy and the daemon's actual stream handlers.
extern crate alloc;
use corgos_abi::perm::Credentials;
use corgos_abi::posix::{same_tmux_owner, valid_tmux_name};
#[path = "../../user/apps/src/bin/tmuxd/session.rs"]
mod session;
#[path = "../../user/apps/src/bin/tmuxd/tiles.rs"]
mod tiles;
use session::{Action, Grid, History, Keys, HISTORY, WINDOWS};

#[test]
fn sessions_require_the_same_real_and_effective_user_and_jail() {
    let root = Credentials::root();
    let alice = Credentials::user(1000, 1000);
    let elevated = Credentials { euid: 0, ..alice };
    for a in [root, alice, elevated] {
        for b in [root, alice, elevated] {
            for ja in 0..=2 {
                for jb in 0..=2 {
                    assert_eq!(
                        same_tmux_owner(a, ja, b, jb),
                        a == b && a != elevated && ja == jb
                    );
                }
            }
        }
    }
    assert!(valid_tmux_name("build_2.0-test"));
    for s in ["", "/", "a b", "session\n", "\x1b[H", "\0", &"x".repeat(33)] {
        assert!(!valid_tmux_name(s), "{s:?}");
    }
}

#[test]
fn bounded_replay_drops_only_the_oldest_bytes() {
    let mut history = History::default();
    let bytes: Vec<_> = (0..HISTORY * 3 + 79).map(|n| (n % 211) as u8).collect();
    for chunk in bytes.chunks(4093) {
        history.record(chunk);
    }
    for _ in 0..2 {
        let (a, b) = history.slices();
        assert_eq!([a, b].concat(), bytes[bytes.len() - HISTORY..]);
        history.record(&bytes);
    }
}

#[test]
fn fragmented_prefixes_and_pasted_input_keep_their_order() {
    let mut state = Keys::default();
    let mut data = &b"hello\x02"[..];
    assert_eq!(state.next(&mut data), Some(Action::Send(b"hello")));
    assert_eq!(state.next(&mut data), None);
    let mut rest = &b"c\x02g\x02G\x02n\x02p\x027\x02\x02\x02&\x02d"[..];
    for expected in [
        Action::Create,
        Action::Toggle(Grid::Four),
        Action::Toggle(Grid::Six),
        Action::Cycle(true),
        Action::Cycle(false),
        Action::Select(WINDOWS - 1),
        Action::Send(b"\x02"),
        Action::Close,
        Action::Detach,
    ] {
        assert_eq!(state.next(&mut rest), Some(expected));
    }
    assert_eq!(state.next(&mut rest), None);
}

#[test]
fn grid_keys_switch_directly_and_toggle_back_to_one_window() {
    for grid in [Grid::Four, Grid::Six] {
        assert_eq!(Grid::Off.toggle(grid), grid);
        assert_eq!(grid.toggle(grid), Grid::Off);
    }
    assert_eq!(Grid::Four.toggle(Grid::Six), Grid::Six);
    assert_eq!(Grid::Six.toggle(Grid::Four), Grid::Four);
}
