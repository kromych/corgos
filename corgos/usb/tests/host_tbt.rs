//! Simulated PCIe config space for xHCI hotplug. The userspace runtime itself
//! provides a freestanding panic handler, so include its ECAM helpers alone.
#[allow(dead_code)]
#[path = "../../user/libcorgo/src/pci.rs"]
mod pci;

const BUS_WORDS: usize = 0x10_0000 / 4;
const BAR: u64 = 0xac00_0000;

fn discover(ecam: &mut [u32]) -> Option<pci::DiscoveredPciDev> {
    assert_eq!(ecam.len(), BUS_WORDS * 4);
    // SAFETY: Four consecutive, word-aligned mock ECAM windows, exclusively borrowed.
    unsafe { pci::bringup_tbt_xhci_under_root_port(ecam.as_mut_ptr() as u64, 3, 4, BAR, 0, 55) }
}

#[test]
fn hotplug_preserves_unrelated_devices() {
    let mut ecam = vec![u32::MAX; BUS_WORDS * 4];
    for (id, header) in [(0x15d3_8086, 0), (0x1234_8086, 1), (0x15d3_1234, 1)] {
        ecam[0] = id;
        ecam[2] = 0x0604_0000;
        ecam[3] = header << 16;
        let before = ecam.clone();
        assert!(discover(&mut ecam).is_none());
        assert_eq!(ecam, before);
    }
}

#[test]
fn hotplug_routes_only_after_xhci_msi_is_available() {
    let mut ecam = vec![u32::MAX; BUS_WORDS * 4];
    for bus in [0, BUS_WORDS] {
        ecam[bus..bus + 1024].fill(0);
        ecam[bus] = 0x15d3_8086;
        ecam[bus + 2] = 0x0604_0000;
        ecam[bus + 3] = 1 << 16;
    }
    let ep = BUS_WORDS * 2;
    ecam[ep..ep + 1024].fill(0);
    ecam[ep] = 0x15d4_8086;
    ecam[ep + 2] = 0x0c03_3000;
    // Allow independent firmware settle passes for upstream and downstream bridges.
    for _ in 0..3 {
        assert!(discover(&mut ecam).is_none());
    }
    assert_eq!(ecam[ep + 4], 0);
    ecam[ep + 1] = 1 << 20;
    ecam[ep + 0x34 / 4] = 0x40;
    ecam[ep + 0x40 / 4] = 5;
    let dev = discover(&mut ecam).expect("MSI-capable xHCI");
    assert_eq!(dev.bar_phys[0], BAR);
    assert_eq!(ecam[ep + 0x48 / 4], 55);
}

#[test]
fn mailbox_wait_and_cancellation_are_nonblocking() {
    let mut ecam = vec![0u32; BUS_WORDS];
    ecam[0] = u32::MAX;
    ecam[3] = 1 << 16;
    let va = ecam.as_mut_ptr() as u64;
    // SAFETY: Only these calls access the simulated ECAM registers during the handshake.
    unsafe {
        assert!(pci::start_tbt_os_up(va));
        assert_eq!(pci::poll_tbt_os_up(va, false), None);
        assert_eq!(pci::poll_tbt_os_up(va, true), Some(false));
        assert_eq!(pci::cfg_read32(va, 0, 0, 0, 0x54c), 0);
    }
}
