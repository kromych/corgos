//! Station-only capabilities. The passive probe never touches the network
//! ring, requests entropy, or reads a Wi-Fi configuration.
use super::{
    command::station::{self, Station},
    fw, live, Bus, Device, Result8265, Session, MS,
};
use corgos_abi::{
    cap::{CapId, CapKind, CAP_SELF_ASPACE},
    ipc::EventWaitItem,
    syscall::SysError,
    vm::VmPerms,
};
use corgos_servers::{
    nic_ring::{NicShmRing, NIC_RING_PAGES, NIC_SLOT_STRIDE},
    wifi_files::read_config,
    ServerBootConfig, SLOT_HW_IRQ, SLOT_NIC0_RX_NOTIF, SLOT_NIC0_SHM, SLOT_NIC0_TX_NOTIF,
};
use corgos_wifi::WifiConfig;
use libcorgo::{heap, sys, uprintln};

const RING_SIZE: u64 = corgos_servers::nic_ring::NIC_RING_BYTES as u64;

fn config() -> Option<WifiConfig> {
    read_config(corgos_wifi::WifiCard::Intel8265).filter(station::valid)
}

fn unmap(va: u64) {
    if sys::vm_unmap(CAP_SELF_ASPACE, va, NIC_RING_PAGES as u64).is_ok() {
        heap::release_va_range(va, RING_SIZE);
    } else {
        uprintln!("[iwlwifid] 8265 ring unmap failed");
    }
}

pub(super) struct Network {
    pub(super) config: WifiConfig,
    pub(super) nonce: [u8; 32],
    va: u64,
    ring: NicShmRing,
    irq: CapId,
}

impl Network {
    pub(super) fn wait(cfg: &ServerBootConfig) -> Result8265<Self> {
        // Daemon readiness was signalled at entry. A Live user can now
        // provision a RAM-only configuration over the wired interface.
        let mut logged = false;
        let config = loop {
            if let Some(config) = config() {
                break config;
            }
            if !logged {
                uprintln!("[iwlwifid] 8265 waiting for a WPA2 station configuration");
                logged = true;
            }
            sys::thread_sleep_ns(3000 * MS);
        };
        let mut nonce = [0; 32];
        sys::random_bytes(&mut nonce);
        let va = heap::reserve_va_range(RING_SIZE);
        sys::vm_map(
            CAP_SELF_ASPACE,
            SLOT_NIC0_SHM,
            va,
            VmPerms::READ | VmPerms::WRITE,
            NIC_RING_PAGES as u64,
        )
        .map_err(|_| {
            heap::release_va_range(va, RING_SIZE);
            "station ring mapping failed"
        })?;
        // SAFETY: the full NIC ring is mapped RW above. The handle is
        // private and all accesses end before the mapping is dropped.
        let ring = unsafe { NicShmRing::from_mapped(va) };
        ring.set_link_up(false);
        let irq = match sys::cap_create(CapKind::Notification, 0, 0, 0) {
            Ok(cap) => cap,
            Err(_) => {
                unmap(va);
                return Err("station IRQ notification unavailable");
            }
        };
        let network = Self {
            config,
            nonce,
            va,
            ring,
            irq,
        };
        sys::irq_bind(SLOT_HW_IRQ, irq, 1, cfg.target_cpu)
            .map_err(|_| "station IRQ binding failed")?;
        Ok(network)
    }

    pub(super) fn refresh(&mut self) -> Result8265<()> {
        // Backoff also gives netd time to consume link-down. Do not reuse
        // a ring if the consumer did not acknowledge the previous epoch.
        if !self.ring.finish_disconnect() {
            return Err("netd disconnect acknowledgement missing");
        }
        self.config = config().ok_or("station configuration unavailable")?;
        sys::random_bytes(&mut self.nonce);
        Ok(())
    }

    fn notify(&self, badge: u64) -> Result8265<()> {
        sys::notify_signal(SLOT_NIC0_RX_NOTIF, badge).map_err(|_| "netd notification failed")
    }

    pub(super) fn serve(
        &self,
        dev: &Device,
        session: &mut Session,
        station: &mut Station,
    ) -> Result8265<()> {
        self.ring.publish_mac(session.active()?.local);
        self.ring.set_link_up(true);
        uprintln!(
            "[iwlwifid] 8265 WPA2 authorized, link up, TX ceiling={} Mbps",
            session.active()?.rate.maximum()
        );
        let result = self
            .notify(1)
            .and_then(|()| self.service(dev, session, station));
        self.ring.begin_disconnect();
        self.notify(1)?;
        result
    }

    fn service(
        &self,
        dev: &Device,
        session: &mut Session,
        station: &mut Station,
    ) -> Result8265<()> {
        let mut items = [
            EventWaitItem {
                cap: self.irq,
                kind: 0,
                user_data: 1,
                triggered_badge: 0,
            },
            EventWaitItem {
                cap: SLOT_NIC0_TX_NOTIF,
                kind: 0,
                user_data: 2,
                triggered_badge: 0,
            },
        ];
        // 256 us once authorized. Leave probe and firmware startup timings alone.
        dev.coalescing(fw::CSR_HOST_INT_TIMEOUT_LOW);
        let mut eth = [0; NIC_SLOT_STRIDE];
        let mut last_tx = 0;
        let mut last_ba = (0, 0);
        let mut next_report = dev.now().saturating_add(2_000 * MS);
        loop {
            // Acknowledge old causes before consuming the producer index.
            // Re-arm MSI before draining to avoid a lost wakeup. A bounded
            // wait also covers devices that close a page after their IRQ.
            dev.write(fw::CSR_INT_MASK, 0);
            let mut batch = live::Batch::begin(dev)?;
            dev.write(fw::CSR_INT, batch.irq);
            dev.write(
                fw::CSR_FH_INT_STATUS,
                fw::CSR_FH_INT_RX_MASK | fw::CSR_FH_INT_TX_MASK,
            );
            batch.pace_rx(|v| dev.periodic_rx(v));
            sys::irq_ack(SLOT_HW_IRQ).map_err(|_| "station IRQ acknowledge failed")?;
            dev.write(fw::CSR_INT_MASK, fw::CSR_INI_SET_MASK);
            let n = batch.drain(session)?;
            let active = session.active()?;
            let now = dev.now();
            if now.saturating_sub(active.last_beacon) > 10_000 * MS {
                return Err("station beacon timeout");
            }
            if now >= next_report {
                let data = active.queue(live::DATA)?;
                let ba = (station.ba.started, station.ba.refused);
                if data.acked.saturating_sub(last_tx) >= 256 || ba != last_ba {
                    last_tx = data.acked;
                    last_ba = ba;
                    uprintln!(
                        "[iwlwifid] 8265 TX={} Mbps acked={} failed={} fallbacks={} rx_drops={} rx_ba={} ba_refused={} ba_frames={} ba_timeouts={}",
                        active.rate.current(),
                        data.acked,
                        data.failed,
                        active.rate.fallbacks,
                        active.dropped,
                        station.ba.started,
                        station.ba.refused,
                        station.ba.frames,
                        station.ba.timeouts
                    );
                }
                next_report = now.saturating_add(10_000 * MS);
            }
            let mut badge = 0;
            if station.drain_rx(dev, session, |packet| self.ring.push_rx(packet))? {
                badge |= 1;
            }
            let had_backlog = self.ring.tx_used() >= 192;
            for _ in 0..live::SLOTS {
                if session.active()?.queue(live::DATA)?.full() {
                    break;
                }
                let Some(len) = self.ring.pop_tx(&mut eth) else {
                    break;
                };
                station.transmit(&mut batch, session, &eth[..len])?;
            }
            batch.flush()?;
            if self.ring.tx_used() < 192 && (self.ring.take_tx_blocked() || had_backlog) {
                badge |= 2;
            }
            if badge != 0 {
                self.notify(badge)?;
            }
            let active = session.active()?;
            if n >= live::RX_BUDGET
                || !active.incoming.is_empty()
                || (self.ring.tx_used() != 0 && !active.queue(live::DATA)?.full())
            {
                continue;
            }
            let wait = batch.wait_ns(session, station.ba.wait_ns(dev.now()))?;
            if wait == 0 {
                continue;
            }
            match sys::event_wait(&mut items, wait) {
                Ok(_) | Err(SysError::TimedOut) => {}
                Err(_) => return Err("station event wait failed"),
            }
        }
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        unmap(self.va);
        for cap in [
            SLOT_HW_IRQ,
            self.irq,
            SLOT_NIC0_SHM,
            SLOT_NIC0_RX_NOTIF,
            SLOT_NIC0_TX_NOTIF,
        ] {
            if sys::cap_delete(cap).is_err() {
                uprintln!("[iwlwifid] 8265 station capability release failed");
            }
        }
    }
}
