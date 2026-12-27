//! Grant the 8265 one ECAM function and BAR0. Only station mode is a NIC.
use super::*;

pub(super) fn register(
    sup: &mut SupervisorRuntime<'_>,
    wd: &DiscoveredPciDev,
    hw: &DiscoveredHardware,
    cpu: u32,
    vfs_ep: CapId,
    mode: Iwl8265Mode,
) -> Option<(CapId, CapId, CapId)> {
    if mode == Iwl8265Mode::Off {
        return None;
    }
    // Give the driver only its own function page to gate DMA after reset.
    let func_off = ((wd.dev as u64) << 15) | ((wd.func as u64) << 12);
    let Some(ecam_phys) = hw.ecam_phys.checked_add(((wd.bus as u64) << 20) | func_off) else {
        uprintln!("[init] 8265 skipped: invalid ECAM");
        return None;
    };
    let Ok(mmio) = sys::cap_create(
        CapKind::MmioRegion,
        CAP_ROOT_CPU_CONTROL as u64,
        wd.bar_phys[0],
        IWL8265_BAR_BYTES,
    ) else {
        uprintln!("[init] 8265 skipped: cannot grant BAR0");
        return None;
    };
    let Ok(vfs) = sys::cap_derive(vfs_ep, CapRights::SEND | CapRights::GRANT, 0) else {
        let _ = sys::cap_delete(mmio);
        uprintln!("[init] 8265 skipped: cannot grant VFS access");
        return None;
    };
    let Ok(ecam) = sys::cap_create(
        CapKind::MmioRegion,
        CAP_ROOT_CPU_CONTROL as u64,
        ecam_phys,
        PAGE_SIZE as u64,
    ) else {
        let _ = sys::cap_delete(vfs);
        let _ = sys::cap_delete(mmio);
        uprintln!("[init] 8265 skipped: cannot grant PCI function page");
        return None;
    };
    let page = hw.bus_va(wd.bus) + func_off;
    let mut caps = vec![
        (mmio, SLOT_HW_REG),
        (ecam, SLOT_HW_REG1),
        (vfs, SLOT_VFS_EP),
    ];
    let station = mode == Iwl8265Mode::Station;
    let result = if station {
        sys::cap_create(
            CapKind::Irq,
            CAP_ROOT_CPU_CONTROL as u64,
            MSI_IRQ_WIFI as u64,
            0,
        )
        .map_err(|_| "cannot grant Wi-Fi IRQ")
        .and_then(|irq| {
            caps.push((irq, SLOT_HW_IRQ));
            // SAFETY: the PCI function page belongs to this endpoint. Route
            // the IRQ to the assigned CPU with bus mastering still disabled.
            unsafe { pci::prepare_msi_pcie(page, wd, hw.hw_lapic(cpu), MSI_IRQ_WIFI as u8) }
        })
    } else {
        // SAFETY: the selected endpoint has no other owner. Its entire ECAM page is mapped.
        unsafe { pci::prepare_polled_pcie(page, wd) }
    };
    if let Err(reason) = result {
        for (cap, _) in caps {
            let _ = sys::cap_delete(cap);
        }
        uprintln!("[init] 8265 skipped: {reason}");
        return None;
    }
    let net = station.then(|| {
        let (shm, rx_sig, rx_wait, tx_sig, tx_wait) = alloc_nic_shm_channel();
        caps.extend([
            (shm, SLOT_NIC0_SHM),
            (rx_sig, SLOT_NIC0_RX_NOTIF),
            (tx_wait, SLOT_NIC0_TX_NOTIF),
        ]);
        (shm, rx_wait, tx_sig)
    });
    sup.register(
        DaemonSpec {
            id: DaemonId::IwlWifi,
            name: "iwlwifid",
            deps_mask: DaemonId::Vfs.bit(),
            // An unexpected process fault could leave DMA active. Never
            // restart a transport against the same live hardware.
            policy: DaemonPolicy::PanicReboot,
            cascade_on_restart: false,
        },
        DaemonRuntime {
            id: DaemonId::IwlWifi,
            binary: "iwlwifid",
            cfg: ServerBootConfig {
                magic: SERVER_CFG_MAGIC,
                hw_present: 1,
                irq_num: if station { MSI_IRQ_WIFI } else { 0 },
                use_msix: u32::from(station),
                target_cpu: cpu,
                bar_phys: wd.bar_phys[0],
                bar_size: IWL8265_BAR_BYTES,
                bar1_phys: ecam_phys,
                bar1_size: PAGE_SIZE as u64,
                pci_vendor_id: wd.vendor_id,
                pci_device_id: wd.device_id,
                ..Default::default()
            },
            caps,
            has_ramdisk: false,
            aspace_cap: 0,
            tid: 0,
        },
    );
    net
}
