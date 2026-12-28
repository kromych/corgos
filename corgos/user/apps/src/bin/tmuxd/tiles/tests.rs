use super::Tiles;
use corgos_abi::fbcon::FbVtSet;
use corgos_abi::fbcon_glyphs::{glyph_to_unicode, unicode_to_glyph, FbCell};

// Decode the actual output in a second terminal. Both banks together are
// larger than a default test thread's stack.
fn with_grid(check: fn(&mut Tiles<'_>, &mut FbVtSet)) {
    std::thread::Builder::new()
        .stack_size(20 << 20)
        .spawn(move || {
            let mut bank = FbVtSet::const_unconfigured();
            let mut tiles = Tiles::new(&mut bank);
            assert!(tiles.configure(true, 164, 50));
            assert_eq!(tiles.size(), Some((81, 24)));
            let mut screen = FbVtSet::const_empty();
            screen.reset(164, 50);
            check(&mut tiles, &mut screen);
        })
        .unwrap()
        .join()
        .unwrap();
}

fn draw(screen: &mut FbVtSet, frame: &str) {
    assert!(!frame.contains(['\r', '\n', '\x07']));
    screen.write_vt(0, frame.as_bytes(), false);
}

fn row(screen: &FbVtSet, x: usize, y: usize) -> String {
    (x..x + 81)
        .map(|col| glyph_to_unicode(screen.cell_at(col, y).glyph()))
        .collect()
}

#[test]
fn fragmented_colors_and_cursor_controls_stay_in_their_pane() {
    with_grid(|tiles, screen| {
        let windows = [true, true, true, true, false, false, false, false];
        for byte in "\x1b[?25l\x1b[1;7;38;5;81;48;5;17m╭─⣿".bytes() {
            tiles.feed(0, &[byte]);
        }
        tiles.feed(1, b"neighbor");
        tiles.feed(3, b"old");
        draw(screen, tiles.render("work", 0, windows));
        assert!(!screen.cursor_visible());
        for (x, ch) in "╭─⣿".chars().enumerate() {
            let glyph = unicode_to_glyph(ch as u32);
            assert_eq!(
                screen.cell_at(x, 1),
                FbCell::new(glyph, Some(81), Some(17), true, false, true, false)
            );
        }
        assert!(tiles.render("work", 0, windows).is_empty());

        // A flood of updates to the same cell should produce a small diff.
        tiles.feed(3, &b"\x1b[HX".repeat(4096));
        tiles.feed(3, b"\x1b]0;title\x07\x1b[2J\x1b[999;999H!\x1b[?25h");
        let frame = tiles.render("work", 0, windows);
        assert!(frame.len() < 256);
        assert!(!frame.contains("\x1b]") && !frame.contains("\x1b[2J"));
        draw(screen, frame);
        assert!(row(screen, 82, 26).trim().is_empty());
        assert_eq!(screen.cell_info(162, 49).0, b'!');
        assert!(row(screen, 0, 0).contains("tmux  [work:0]   active"));
        assert!(row(screen, 82, 1).starts_with("neighbor"));
        assert!(!screen.cursor_visible());
    });
}

#[test]
fn live_windows_page_by_focus_and_survive_reattach() {
    with_grid(|tiles, screen| {
        let windows = [true, false, true, false, true, true, false, true];
        for id in [0, 2, 4, 5, 7] {
            tiles.feed(id, &[b'0' + id as u8]);
        }
        draw(screen, tiles.render("work", 0, windows));
        assert!(!tiles.dirty);
        tiles.feed(7, b"\r7");
        assert!(!tiles.dirty);
        for (x, y, ch) in [(0, 1, b'0'), (82, 1, b'2'), (0, 26, b'4'), (82, 26, b'5')] {
            assert_eq!(screen.cell_info(x, y).0, ch);
        }
        let focused = screen.cell_at(0, 0).resolve_colors();
        draw(screen, tiles.render("work", 2, windows));
        assert_ne!(screen.cell_at(0, 0).resolve_colors(), focused);
        assert_eq!(screen.cell_at(82, 0).resolve_colors(), focused);
        assert_eq!(screen.cursor(), (83, 1));
        tiles.notice(Some("keys"));
        draw(screen, tiles.render("work", 2, windows));
        assert!(row(screen, 82, 0).contains("keys"));
        tiles.notice(None);

        draw(screen, tiles.render("work", 7, windows));
        assert!(row(screen, 0, 0).contains("[work:7]"));
        assert!(row(screen, 82, 1).trim().is_empty());
        screen.reset(164, 50);
        assert!(!tiles.configure(true, 164, 50));
        tiles.invalidate();
        assert!(tiles.dirty);
        draw(screen, tiles.render("work", 7, windows));
        assert_eq!(screen.cell_info(0, 1).0, b'7');

        tiles.feed(7, b"\x1b[31");
        tiles.reset(7);
        tiles.feed(7, b"m");
        draw(screen, tiles.render("work", 7, windows));
        assert_eq!(screen.cell_info(0, 1).0, b'm');
        tiles.configure(true, 20, 4);
        assert_eq!(tiles.size(), None);
        assert!(tiles.configure(true, 120, 40));
        assert_eq!(tiles.size(), Some((59, 19)));
        tiles.configure(false, 164, 50);
        assert_eq!(tiles.size(), None);
    });
}
