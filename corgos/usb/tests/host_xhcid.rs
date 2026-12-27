//! Exercise the daemon's event policy and camera reports without a kernel or a real controller.
extern crate alloc;

#[path = "../../user/servers/src/bin/xhcid/cameras.rs"]
mod cameras;
#[path = "../../user/servers/src/bin/xhcid/events.rs"]
mod events;
#[path = "host_xhcid/snout.rs"]
mod snout;

use corgos_usb::xhci_hcd::XhciEvent;
use std::collections::VecDeque;

#[test]
fn unhandled_event_flood_preserves_only_actionable_events() {
    let mut pending = VecDeque::new();
    let mut ignored = 0;
    let noise = XhciEvent::Other {
        trb_type: 48,
        cc: 7,
    };
    let port = XhciEvent::PortChange { port_id: 1, cc: 1 };
    let cmd = XhciEvent::CmdComplete {
        cmd_trb_pa: 128,
        slot_id: 2,
        cc: 1,
    };
    let xfer = XhciEvent::Transfer {
        trb_pa: 96,
        slot_id: 2,
        dci: 1,
        cc: 1,
        residual: 0,
    };
    assert_eq!(events::queue_event(&mut pending, &mut ignored, port), None);
    let mut reports = 0;
    for i in 1..=65_536 {
        if let Some(report) = events::queue_event(&mut pending, &mut ignored, noise) {
            assert_eq!(report, (48, 7, i));
            reports += 1;
        }
        if i == 123 {
            assert_eq!(events::queue_event(&mut pending, &mut ignored, cmd), None);
        }
    }
    assert_eq!(events::queue_event(&mut pending, &mut ignored, xfer), None);
    assert_eq!(pending, [port, cmd, xfer]);
    assert_eq!(ignored, 65_536);
    assert_eq!(reports, 17);
}

#[test]
fn last_scan_consumes_the_next_irq_then_device_goes_quiet() {
    let mut scans = 0;
    // Each of the first four scans consumes a notification while enumerating,
    // leaving the next change queued. No sixth IRQ will wake the daemon.
    let mut pass = || {
        if scans == 5 {
            return false;
        }
        scans += 1;
        true
    };
    let follow_up = events::service_batch(&mut pass);
    assert!(follow_up);
    assert_eq!(events::wait_timeout(None, follow_up), 1_000_000);
    let follow_up = events::service_batch(&mut pass);
    assert!(!follow_up);
    assert_eq!(scans, 5);
    assert_eq!(events::wait_timeout(None, follow_up), 0);
}

#[test]
fn pending_hotplug_cannot_delay_thunderbolt_retry() {
    for follow_up in [true, false] {
        assert_eq!(events::wait_timeout(Some(0), follow_up), 1);
        assert_eq!(events::wait_timeout(Some(90_000), follow_up), 90_000);
    }
    assert_eq!(events::wait_timeout(Some(50_000_000), true), 1_000_000);
    assert_eq!(events::wait_timeout(Some(50_000_000), false), 50_000_000);
}
