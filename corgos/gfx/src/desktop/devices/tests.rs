use super::*;
use crate::desktop::{render, ALL_THEMES};
use corgos_abi::input::{InputEvent, MOUSE_BTN_LEFT};

const RADIO: &str = "1 12 2357:0604 12M Bluetooth TP-Link UB500 Adapter [port 3.2]";

#[test]
fn only_the_usb_class_column_identifies_bluetooth() {
    assert_eq!(
        controller(RADIO),
        Some(Controller {
            bus: 1,
            number: 12,
            ids: "2357:0604",
            speed: "12M",
            model: "TP-Link UB500 Adapter",
            port: "3.2",
        })
    );
    for other in [
        "1 12 2357:0604 12M Keyboard Bluetooth adapter [port 3.2]",
        "1 12 2357:0604 12M BluetoothAudio Speaker [port 3.2]",
        "1 12 2357:0604 12M bluetooth test",
        "1 12 2357:0604 12M Bluetooth",
        "1 12 2357:060x 12M Bluetooth invalid",
        "1 12 2357:0604  12M Bluetooth misplaced",
        "1 12 2357:0604 12M Hub Bluetooth",
    ] {
        assert!(controller(other).is_none());
    }
    let extra = controller("2 3 33fa:0010 12M Bluetooth Test [port 8] [port 3.4.5]").unwrap();
    assert_eq!((extra.model, extra.port), ("Test [port 8]", "3.4.5"));
    assert_eq!(fit("BT\n🦴 long name", 64), "BT?? ...");
}

fn key(shell: &mut DesktopShell, code: u16) {
    assert!(shell
        .handle_input(InputEvent::key(code, 0, 0, true), 10)
        .is_empty());
}

#[test]
fn tab_follows_focus_when_pawpost_opens_over_bluetooth() {
    let mut shell = DesktopShell::new(960, 540);
    shell.open_bluetooth();
    shell.mail = Some(crate::mail::Mail::new(&shell.explorer.home));
    shell.focus_or_open(WindowKind::Mail);
    let field = shell.mail.as_ref().unwrap().focus;
    key(&mut shell, KEY_TAB);
    assert_ne!(shell.mail.as_ref().unwrap().focus, field);
    assert!(shell.bluetooth_tab_open());

    shell.close_window(WindowKind::Mail);
    assert_eq!(shell.focused_window(), Some(WindowKind::Devices));
    key(&mut shell, KEY_TAB);
    assert!(!shell.bluetooth_tab_open());
    key(&mut shell, KEY_TAB);
    assert!(shell.bluetooth_tab_open());
    key(&mut shell, KEY_ESC);
    assert!(!shell.bluetooth_tab_open());
}

#[test]
fn tabs_scroll_and_hotplug_keep_a_single_passive_window() {
    let mut shell = DesktopShell::new(960, 540);
    let count = shell.windows.len();
    shell.focus_or_open(WindowKind::Devices);
    let r = shell.windows.last().unwrap().rect;
    assert_eq!(shell.bluetooth_offset, None);
    let [overview, bluetooth] = tabs(r);
    for (tab, offset) in [(bluetooth, Some(0)), (overview, None)] {
        for buttons in [MOUSE_BTN_LEFT, 0] {
            let click = InputEvent::mouse_move((tab.x + 20) as i16, (tab.y + 12) as i16, buttons);
            assert!(shell.handle_input(click, 1).is_empty());
        }
        assert_eq!(shell.bluetooth_offset, offset);
    }
    shell.metrics.usb_devices = vec![RADIO.into(); 8];
    key(&mut shell, KEY_TAB);
    assert_eq!(capacity(r), 3);
    assert!(shell
        .handle_input(InputEvent::mouse_scroll(-1, 0), 2)
        .is_empty());
    assert_eq!(shell.bluetooth_offset, Some(1));
    key(&mut shell, KEY_PGDN);
    assert_eq!(shell.bluetooth_offset, Some(4));
    key(&mut shell, KEY_END);
    assert_eq!(shell.bluetooth_offset, Some(5));
    shell.take_dirty();
    shell.metrics.usb_devices.truncate(4);
    shell.mark_telemetry_dirty();
    assert_eq!(shell.bluetooth_offset, Some(1));
    assert!(shell.take_dirty().contains(r.x + 30, r.y + 80));
    shell.metrics.usb_devices.clear();
    shell.mark_telemetry_dirty();
    assert_eq!(shell.bluetooth_offset, Some(0));
    key(&mut shell, KEY_LEFT);
    assert_eq!(shell.bluetooth_offset, None);
    key(&mut shell, KEY_RIGHT);
    assert_eq!(shell.bluetooth_offset, Some(0));
    key(&mut shell, KEY_ESC);
    assert_ne!(shell.focused_window(), Some(WindowKind::Devices));
    shell.open_bluetooth();
    shell.open_bluetooth();
    assert_eq!(shell.windows.len(), count);
    assert_eq!(shell.focused_window(), Some(WindowKind::Devices));
    assert_eq!(shell.bluetooth_offset, Some(0));
}

#[test]
fn compact_view_repaints_inside_its_window_on_every_theme() {
    let mut shell = DesktopShell::new(640, 360);
    shell.open_bluetooth();
    let view = shell.windows.last_mut().unwrap();
    assert!(view.rect.y2() <= 360);
    let (w, h) = WindowKind::Devices.min_size();
    let r = Rect::new(72, 64, w, h);
    view.rect = r;
    assert_eq!(capacity(r), 1);
    let mut cache = render::DesktopWallpaperCache::new();
    for &theme in ALL_THEMES {
        shell.set_theme(theme);
        shell.metrics.usb_devices.clear();
        let mut pixels = vec![0; 640 * 360];
        render::render_desktop(&shell, &mut Canvas::new(&mut pixels, 640, 360));
        let before = pixels.clone();
        shell.metrics.usb_devices.push(format!(
            "1 5 8087:0a2b 480M Bluetooth {} [port 13.2.1]",
            "Long model ".repeat(12)
        ));
        shell.metrics.usb_devices.push(RADIO.into());
        render::render_desktop_dirty(
            &shell,
            &mut Canvas::new(&mut pixels, 640, 360),
            &mut cache,
            r,
        );
        let mut full = vec![0; 640 * 360];
        render::render_desktop(&shell, &mut Canvas::new(&mut full, 640, 360));
        assert!(full == pixels);
        assert!(before != pixels);
        let p = theme.palette();
        let mut expected = vec![p.win_alt; 72 * 16];
        Canvas::new(&mut expected, 72, 16).draw_text(0, 0, "8087:0a2b", p.cyan);
        let x = (r.x + 12 + 80) as usize;
        let y = (r.y + TITLE_BAR_H + TAB_H + GAP + 32) as usize;
        for (i, row) in expected.as_chunks::<72>().0.iter().enumerate() {
            let offset = (y + i) * 640 + x;
            assert_eq!(row, &pixels[offset..offset + 72]);
        }
    }
}
