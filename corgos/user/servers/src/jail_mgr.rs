//! Userspace jail registry, resource-limit tracker, and packet-filter manager for `posixd`.
//!
//! Pre-registers the default `linux` jail (`/linux`, ID 1) with unlimited defaults and
//! manages up to `MAX_JAILS - 1` jails:
//! - Memory and CPU limits: pushed into kernel jail slots via `SYS_JAIL_CONFIG` (`SLOT_JAIL_CTRL`).
//! - Disk space quotas: tracked via `ResourceBudget` on jailed write, truncate, and unlink ops.
//! - Network bandwidth: shaped with `TokenBucket` by delaying IPC replies in `posixd`.
//! - Process count and network ACLs: checked on spawn/fork and socket bind/connect/send/recv.
//!
//! Limitations: disk usage tracking is initialized from `DirUsage` on create/update and
//! updated incrementally by `posixd`, so out-of-band host modifications under a jail root
//! can drift until limits are re-applied.

#![forbid(unsafe_code)]

use crate::SLOT_JAIL_CTRL;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::jail::{
    JailFilterPolicy, JailInfo, JailKernelConfig, JailRlimits, JailUsage, ResourceBudget,
    TokenBucket, FILTER_DIR_EGRESS, FILTER_DIR_INGRESS, MAX_JAILS,
};
use corgos_abi::posix::{EEXIST, EINVAL, ENOENT, ENOMEM};
use corgos_elf_posix::jail::{canonicalize_jail_root, is_confined_to_jail, DEFAULT_LINUX_JAIL_ROOT};
use libcorgo::sys;

mod inspect;

pub struct JailEntry {
    activity: inspect::Activity,
    pub id: u32,
    pub name: String,
    pub root_path: String,
    pub limits: JailRlimits,
    pub filter: JailFilterPolicy,
    pub disk: ResourceBudget,
    pub net_bucket: TokenBucket,
    pub net_tx_bytes: u64,
    pub net_rx_bytes: u64,
    pub net_throttled_ns: u64,
    pub proc_count: u32,
    peak_procs: u32,
}

impl JailEntry {
    fn new(
        id: u32,
        name: String,
        root_path: String,
        limits: JailRlimits,
        initial_disk: u64,
        now_ns: u64,
    ) -> Self {
        let burst = limits.effective_net_burst();
        Self {
            id,
            name,
            root_path,
            limits,
            filter: JailFilterPolicy::allow_all(),
            activity: inspect::Activity::default(),
            disk: ResourceBudget::new(initial_disk),
            net_bucket: TokenBucket::new(limits.max_net_bps, burst, now_ns),
            net_tx_bytes: 0,
            net_rx_bytes: 0,
            net_throttled_ns: 0,
            proc_count: 0,
            peak_procs: 0,
        }
    }

    fn kernel_cfg(&self) -> JailKernelConfig {
        JailKernelConfig {
            max_mem_bytes: self.limits.max_mem_bytes,
            max_cpu_ns: self.limits.max_cpu_ns,
            cpu_quota_ns: self.limits.cpu_quota_ns,
            cpu_period_ns: self.limits.effective_cpu_period_ns(),
        }
    }

    pub fn to_info(&self) -> JailInfo {
        let kusage = sys::jail_get_usage(SLOT_JAIL_CTRL, self.id).unwrap_or_default();
        let mut info = JailInfo {
            name: [0; 32],
            root_path: [0; 96],
            limits: self.limits,
            usage: JailUsage {
                jail_id: self.id,
                proc_count: self.proc_count,
                mem_bytes: kusage.mem_bytes,
                cpu_ns: kusage.cpu_ns,
                disk_bytes: self.disk.used,
                net_tx_bytes: self.net_tx_bytes,
                net_rx_bytes: self.net_rx_bytes,
                net_throttled_ns: self.net_throttled_ns,
                net_filtered_count: self.filter.total_denied(),
                cpu_throttled_count: kusage.cpu_throttled_count,
                mem_denied_count: kusage.mem_denied_count,
                disk_denied_count: self.disk.denied,
            },
        };
        let nb = self.name.as_bytes();
        let nl = nb.len().min(info.name.len() - 1);
        info.name[..nl].copy_from_slice(&nb[..nl]);
        let rb = self.root_path.as_bytes();
        let rl = rb.len().min(info.root_path.len() - 1);
        info.root_path[..rl].copy_from_slice(&rb[..rl]);
        info
    }
}

pub struct JailManager {
    jails: BTreeMap<u32, JailEntry>,
}

impl Default for JailManager {
    fn default() -> Self {
        Self::new()
    }
}

impl JailManager {
    pub fn new() -> Self {
        let mut mgr = Self {
            jails: BTreeMap::new(),
        };
        // Pre-register default `/linux` jail at slot 1 with unlimited defaults.
        let now = sys::clock_ns();
        let entry = JailEntry::new(
            1,
            String::from("linux"),
            String::from(DEFAULT_LINUX_JAIL_ROOT),
            JailRlimits::UNLIMITED,
            0,
            now,
        );
        let _ = sys::jail_set_config(SLOT_JAIL_CTRL, 1, &entry.kernel_cfg());
        mgr.jails.insert(1, entry);
        mgr
    }

    pub fn get(&self, jail_id: u32) -> Option<&JailEntry> {
        self.jails.get(&jail_id)
    }

    pub fn get_mut(&mut self, jail_id: u32) -> Option<&mut JailEntry> {
        self.jails.get_mut(&jail_id)
    }

    pub fn find_by_name(&self, name: &str) -> Option<u32> {
        self.jails
            .values()
            .find(|j| j.name == name)
            .map(|j| j.id)
    }

    /// Match the deepest (longest-prefix) registered jail confining `host_path`.
    pub fn find_by_host_path(&self, host_path: &str) -> Option<u32> {
        self.jails
            .values()
            .filter(|j| is_confined_to_jail(&j.root_path, host_path))
            .max_by_key(|j| j.root_path.len())
            .map(|j| j.id)
    }

    pub fn registered_roots(&self) -> Vec<(u32, String)> {
        self.jails
            .values()
            .map(|j| (j.id, j.root_path.clone()))
            .collect()
    }

    pub fn create(
        &mut self,
        name: &str,
        root_path: &str,
        limits: JailRlimits,
        initial_disk: u64,
        now_ns: u64,
    ) -> Result<u32, i32> {
        let name = name.trim();
        if name.is_empty() || name.len() >= 32 || name.contains('/') {
            return Err(-EINVAL);
        }
        let canon_root = canonicalize_jail_root(root_path);
        if canon_root == "/" {
            return Err(-EINVAL);
        }
        if let Some(existing_id) = self.find_by_name(name) {
            if let Some(e) = self.jails.get_mut(&existing_id) {
                if e.root_path != canon_root {
                    return Err(-EEXIST);
                }
                e.limits = limits;
                e.disk = ResourceBudget::new(initial_disk);
                e.net_bucket
                    .reconfigure(limits.max_net_bps, limits.effective_net_burst(), now_ns);
                let _ = sys::jail_set_config(SLOT_JAIL_CTRL, existing_id, &e.kernel_cfg());
                return Ok(existing_id);
            }
        }
        let mut free_id = None;
        for cand in 1..(MAX_JAILS as u32) {
            if !self.jails.contains_key(&cand) {
                free_id = Some(cand);
                break;
            }
        }
        let id = free_id.ok_or(-ENOMEM)?;
        let entry = JailEntry::new(
            id,
            String::from(name),
            canon_root,
            limits,
            initial_disk,
            now_ns,
        );
        let _ = sys::jail_set_config(SLOT_JAIL_CTRL, id, &entry.kernel_cfg());
        self.jails.insert(id, entry);
        Ok(id)
    }

    pub fn set_limits(
        &mut self,
        name: &str,
        limits: JailRlimits,
        disk_usage_opt: Option<u64>,
        now_ns: u64,
    ) -> Result<u32, i32> {
        let id = self.find_by_name(name).ok_or(-ENOENT)?;
        let e = self.jails.get_mut(&id).ok_or(-ENOENT)?;
        e.limits = limits;
        if let Some(du) = disk_usage_opt {
            e.disk.used = du;
        }
        e.net_bucket
            .reconfigure(limits.max_net_bps, limits.effective_net_burst(), now_ns);
        let _ = sys::jail_set_config(SLOT_JAIL_CTRL, id, &e.kernel_cfg());
        Ok(id)
    }

    pub fn charge_disk(&mut self, jail_id: u32, growth: u64) -> bool {
        if jail_id == 0 || growth == 0 {
            return true;
        }
        let Some(e) = self.jails.get_mut(&jail_id) else {
            return true;
        };
        e.disk.try_charge(growth, e.limits.max_disk_bytes)
    }

    pub fn release_disk(&mut self, jail_id: u32, freed: u64) {
        if jail_id == 0 || freed == 0 {
            return;
        }
        if let Some(e) = self.jails.get_mut(&jail_id) {
            e.disk.release(freed);
        }
    }

    /// Account network bytes against the jail's token bucket; returns `Ok(())` immediately or
    /// `Err(wait_ns)` if the reply should be delayed until tokens accrue.
    pub fn consume_net_bw(
        &mut self,
        jail_id: u32,
        bytes: u64,
        is_tx: bool,
        now_ns: u64,
    ) -> Result<(), u64> {
        if jail_id == 0 || bytes == 0 {
            return Ok(());
        }
        let Some(e) = self.jails.get_mut(&jail_id) else {
            return Ok(());
        };
        if is_tx {
            e.net_tx_bytes = e.net_tx_bytes.saturating_add(bytes);
        } else {
            e.net_rx_bytes = e.net_rx_bytes.saturating_add(bytes);
        }
        if e.limits.max_net_bps == 0 {
            return Ok(());
        }
        match e.net_bucket.try_consume(bytes, now_ns) {
            Ok(()) => Ok(()),
            Err(wait_ns) => {
                // Drain remaining tokens and advance the refill timestamp across the shaping wait
                // so the delayed interval accounts only for this transfer.
                e.net_bucket.tokens = 0;
                e.net_bucket.last_refill_ns = now_ns.saturating_add(wait_ns);
                e.net_bucket.rem_byte_ns = 0;
                e.net_throttled_ns = e.net_throttled_ns.saturating_add(wait_ns);
                Err(wait_ns)
            }
        }
    }

    pub fn net_max_chunk(&self, jail_id: u32) -> Option<usize> {
        let e = self.jails.get(&jail_id)?;
        if e.limits.max_net_bps == 0 {
            None
        } else {
            Some((e.limits.effective_net_burst() as usize).max(512))
        }
    }

    pub fn inc_proc(&mut self, jail_id: u32) -> bool {
        if jail_id == 0 {
            return true;
        }
        let Some(e) = self.jails.get_mut(&jail_id) else {
            return true;
        };
        if e.limits.max_procs > 0 && e.proc_count >= e.limits.max_procs {
            return false;
        }
        e.proc_count += 1;
        e.peak_procs = e.peak_procs.max(e.proc_count);
        true
    }

    pub fn dec_proc(&mut self, jail_id: u32) {
        if jail_id == 0 {
            return;
        }
        if let Some(e) = self.jails.get_mut(&jail_id) {
            e.proc_count = e.proc_count.saturating_sub(1);
        }
    }

    pub fn stat_by_name(&self, name: &str) -> Option<JailInfo> {
        let id = self.find_by_name(name)?;
        self.jails.get(&id).map(JailEntry::to_info)
    }

    pub fn list_all(&self) -> Vec<JailInfo> {
        self.jails.values().map(JailEntry::to_info).collect()
    }

    pub fn set_filter(&mut self, name: &str, policy: JailFilterPolicy) -> Result<u32, i32> {
        let id = self.find_by_name(name).ok_or(-ENOENT)?;
        let e = self.jails.get_mut(&id).ok_or(-ENOENT)?;
        e.filter.replace_rules(policy);
        // Discard stale rule indices when the policy changes.
        e.activity = inspect::Activity::default();
        Ok(id)
    }

    pub fn get_filter(&self, name: &str) -> Option<JailFilterPolicy> {
        let id = self.find_by_name(name)?;
        self.jails.get(&id).map(|j| j.filter)
    }

    pub fn check_net_egress(
        &mut self,
        jail_id: u32,
        proto: u8,
        dst_ip_be: u32,
        dst_port: u16,
    ) -> bool {
        if jail_id == 0 {
            return true;
        }
        let Some(e) = self.jails.get_mut(&jail_id) else {
            return true;
        };
        e.check(FILTER_DIR_EGRESS, proto, dst_ip_be, dst_port)
    }

    pub fn check_net_ingress(
        &mut self,
        jail_id: u32,
        proto: u8,
        src_ip_be: u32,
        local_port: u16,
    ) -> bool {
        if jail_id == 0 {
            return true;
        }
        let Some(e) = self.jails.get_mut(&jail_id) else {
            return true;
        };
        e.check(FILTER_DIR_INGRESS, proto, src_ip_be, local_port)
    }

    pub fn check_net_bind(&mut self, jail_id: u32, proto: u8, local_port: u16) -> bool {
        if jail_id == 0 {
            return true;
        }
        let Some(e) = self.jails.get_mut(&jail_id) else {
            return true;
        };
        e.check_bind(proto, local_port)
    }
}
