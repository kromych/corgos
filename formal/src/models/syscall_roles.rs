//! Exhaustive checks over every native role and the production syscall policy.

use corgos_abi::cap::CapKind;
use corgos_abi::daemon::{DaemonId, SyscallRole, MAX_DAEMONS};
use corgos_abi::perf::{PERF_PROF_SET_LAYOUT, PERF_PROF_SET_NAME};
use corgos_abi::syscall::*;
use SyscallRole::{Client, Daemon, Init};

fn roles() -> impl Iterator<Item = SyscallRole> {
    [Init, Client].into_iter().chain(DaemonId::ALL.map(Daemon))
}

#[test]
fn only_init_can_create_a_daemon_and_nobody_can_create_init() {
    for parent in roles() {
        for tag in (0..=255).chain([1 << 32, (1 << 32) + 1, u64::MAX]) {
            let child = parent.child_role(tag);
            assert_eq!(
                parent.permits_native(SYS_CAP_CREATE, CapKind::AddressSpace as u64, tag),
                child.is_some()
            );
            let expected = match tag {
                0 if matches!(parent, Init | Daemon(DaemonId::Posix)) => Some(Client),
                1.. if parent == Init && tag <= MAX_DAEMONS as u64 => {
                    Some(Daemon(DaemonId::ALL[tag as usize - 1]))
                }
                _ => None,
            };
            assert_eq!(child, expected);
            if let Some(role) = child {
                assert_ne!(role, Init);
                // Neither a restarted daemon nor any ordinary descendant
                // can assign a role on its next launch.
                for id in DaemonId::ALL {
                    assert_eq!(role.child_role(id as u64 + 1), None);
                }
            }
        }
    }
}

#[test]
fn native_privilege_boundaries() {
    for role in roles() {
        let posix = role == Daemon(DaemonId::Posix);
        let loader = role == Init || posix;
        for call in [
            SYS_THREAD_SPAWN,
            SYS_VM_WRITE,
            SYS_VM_PROTECT,
            SYS_CAP_COPY,
            SYS_ASPACE_KILL,
        ] {
            assert_eq!(role.permits_native(call, 0, 0), loader);
        }
        for call in [
            SYS_VM_CLONE,
            SYS_PERSONALITY_BIND,
            SYS_JAIL_CONFIG,
            SYS_VM_READ,
            SYS_ASPACE_INSPECT,
        ] {
            assert_eq!(role.permits_native(call, 0, 0), posix);
        }
        for op in [PERF_PROF_SET_LAYOUT, PERF_PROF_SET_NAME] {
            assert_eq!(role.permits_native(SYS_PERF_PROFILE, op, 0), loader);
        }
        for kind in [
            CapKind::Irq,
            CapKind::MmioRegion,
            CapKind::IoPort,
            CapKind::ClockControl,
            CapKind::JailControl,
        ] {
            assert_eq!(
                role.permits_native(SYS_CAP_CREATE, kind as u64, 0),
                role == Init
            );
        }
        assert_eq!(role.permits_native(SYS_THREAD_FORK, 0, 0), role == Client);
        assert_eq!(
            role.permits_native(SYS_CLOCK_SET, 0, 0),
            role == Daemon(DaemonId::Net)
        );
        assert_eq!(role.permits_native(SYS_BOOT_INFO_MAP, 0, 0), role == Init);
        for call in 0..=SYS_RANDOM {
            assert!(!role.permits_native(call | (1 << 32), 0, 0));
        }
        assert!(!role.permits_native(SYS_CAP_CREATE, (1 << 32) | CapKind::Endpoint as u64, 0));
        assert!(!role.permits_native(u64::MAX, 0, 0));
    }
    for op in [
        SYS_IRQ_BIND,
        SYS_IRQ_ACK,
        SYS_MMIO_MAP,
        SYS_IOPORT_IN,
        SYS_IOPORT_OUT,
        SYS_FRAME_PHYS,
    ] {
        assert!(!Client.permits_native(op, 0, 0));
        assert!(!Daemon(DaemonId::Posix).permits_native(op, 0, 0));
    }
}
