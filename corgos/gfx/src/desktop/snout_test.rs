#[path = "../../../user/apps/examples/snoutbench/fixture.rs"]
mod fixture;

use super::*;
use crate::desktop::{StartItemKind, START_MENU_ITEMS};
use alloc::vec;
use corgos_abi::input::{KEY_F1, KEY_F2, KEY_MOD_CTRL, MOUSE_BTN_LEFT};

fn click(shell: &mut DesktopShell, r: Rect) -> Vec<DesktopAction> {
    let x = (r.x + r.w / 2) as i16;
    let y = (r.y + r.h / 2) as i16;
    let actions = shell.handle_input(InputEvent::mouse_move(x, y, MOUSE_BTN_LEFT), 1);
    shell.handle_input(InputEvent::mouse_move(x, y, 0), 1);
    actions
}

fn launch() -> (DesktopShell, Rect) {
    let mut shell = DesktopShell::new(640, 360);
    shell.set_session("/home/corgi".into(), "corgi".into(), false);
    shell.handle_input(InputEvent::key(KEY_F1, 0, 0, true), 0);
    let menu = shell.start_menu_rect();
    assert!(menu.y2() + 5 <= shell.height);
    let idx = START_MENU_ITEMS
        .iter()
        .position(|i| i.kind == StartItemKind::OpenSnout)
        .unwrap();
    let h = shell.start_item_height();
    assert!(click(
        &mut shell,
        Rect::new(menu.x, menu.y + 6 + h * idx as i32, menu.w, h)
    )
    .is_empty());
    assert_eq!(shell.focused_window(), Some(WindowKind::Snout));
    assert!(!shell.snout.active());
    let rect = shell.windows.last().unwrap().rect;
    (shell, rect)
}

fn present(shell: &mut DesktopShell, polarity: usize, now: u64) {
    let mut data = fixture::jpeg(32, 24, polarity);
    let len = data.len();
    data.resize(len + Picture::CAMERA_JPEG_EXTRA, 0);
    shell.snout.frame(&mut data, len, 32, 24, now).unwrap();
    assert_eq!(shell.snout.jpeg(), Some(data.as_slice()));
}

fn render(shell: &DesktopShell) -> Vec<u32> {
    let mut pixels = vec![0; 640 * 360];
    render::render_desktop(shell, &mut Canvas::new(&mut pixels, 640, 360));
    pixels
}

#[test]
fn only_the_last_live_frame_can_be_saved() {
    let (mut shell, r) = launch();
    let (toggle, save) = buttons(r);
    let off = render(&shell);
    assert!(click(&mut shell, save).is_empty());
    assert!(click(&mut shell, toggle).is_empty());
    assert!(shell.snout.active());
    assert!(click(&mut shell, save).is_empty());
    let pending = render(&shell);
    let indicator = (toggle.y + 12) as usize * 640 + (r.x2() - 87) as usize;
    assert_eq!(pending[indicator], shell.theme.palette().red);
    assert_ne!(pending[indicator], off[indicator]);

    present(&mut shell, 0, 100);
    let preview = render(&shell);
    assert_eq!(preview[indicator], pending[indicator]);
    assert_eq!(click(&mut shell, save), [DesktopAction::SaveSnout]);
    present(&mut shell, 1, 200);
    assert_ne!(render(&shell), preview);
    let key = InputEvent::key(b's' as u16, b's', 0, true);
    assert_eq!(shell.handle_input(key, 220), [DesktopAction::SaveSnout]);
    assert!(click(&mut shell, toggle).is_empty());
    assert!(!shell.snout.active());
    assert!(shell.snout.jpeg().is_none());
    assert_eq!(render(&shell), off);
    assert!(shell.handle_input(key, 240).is_empty());
}

#[test]
fn hide_close_or_stop_forgets_the_frame_and_never_auto_resumes() {
    for key in [KEY_F1, KEY_F2, KEY_ESC, 0, 1] {
        let (mut shell, r) = launch();
        shell.handle_input(InputEvent::key(b'p' as u16, b'p', KEY_MOD_CTRL, true), 0);
        assert!(!shell.snout.active());
        shell.handle_input(InputEvent::key(b'p' as u16, b'p', 0, true), 0);
        present(&mut shell, 0, 80);
        match key {
            0 => {
                click(&mut shell, Rect::new(r.x2() - 28, r.y + 4, 22, 20));
                assert_ne!(shell.focused_window(), Some(WindowKind::Snout));
            }
            1 => shell.focus_or_open(WindowKind::FileExplorer),
            _ => {
                shell.handle_input(InputEvent::key(key, 0, 0, true), 100);
            }
        }
        assert!(shell.snout.jpeg().is_none());
        assert!(!shell.snout.active());
        shell.focus_or_open(WindowKind::Snout);
        assert!(!shell.snout.active());
        assert!(shell.snout.frame(&mut [], 0, 8, 8, 150).is_err());
    }
}

#[test]
fn missing_or_stalled_camera_and_key_repeat_cannot_extend_preview() {
    let (mut shell, _) = launch();
    let key = InputEvent::key(b'p' as u16, b'p', 0, true);
    shell.handle_input(key, 10);
    assert_eq!(shell.snout.expired(10 + STALL_MS - 1), None);
    assert!(shell.snout.expired(10 + STALL_MS).is_some());
    assert!(shell.snout.frame(&mut [], 0, 8, 8, 20).is_err());
    assert!(shell.snout.jpeg().is_none());
    for i in 1..60 {
        shell.handle_input(key, 10 + i * 1000);
        present(&mut shell, 0, 10 + i * 1000);
    }
    assert_eq!(shell.snout.expired(10 + LIMIT_MS - 1), None);
    assert!(shell.snout.expired(10 + LIMIT_MS).is_some());
}
