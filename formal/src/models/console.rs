//! Exercise the same foreground traversal used for display grants and revocations.
use corgos_elf_posix::job_control::{foreground_console_job, ConsoleJob};

#[test]
fn console_requires_a_complete_live_foreground_chain() {
    // Login shell, nested shell and command. Vary each link independently.
    // Only a non-desktop command needs effective root, so an authorized sudo works.
    for mask in 0..(1u32 << 18) {
        let bit = |n: usize| mask & (1 << n) != 0;
        let jobs = std::array::from_fn::<_, 3, _>(|i| {
            let base = 5 * i;
            ConsoleJob {
                parent: i as u32,
                foreground: if i == 2 || bit(15 + i) { 0 } else { i as u32 + 2 },
                session: if bit(base) { 0 } else { 1 },
                controlling_tty: (!bit(base + 1)).then_some(2),
                stdin: Some(if bit(base + 2) { 0 } else { 2 }),
                running: !bit(base + 3),
                jailed: bit(base + 4),
                origin_uid: 1000,
                euid: if i == 2 && !bit(17) { 0 } else { 1000 },
                desktop: false,
            }
        });
        let allowed = foreground_console_job(1, 2, 3, jobs.len(), |pid| {
            jobs.get(pid as usize - 1).copied()
        });
        assert_eq!(allowed, mask == 0, "mask={mask:#x}");
        let desktop = foreground_console_job(1, 2, 3, jobs.len(), |pid| {
            let mut job = *jobs.get(pid as usize - 1)?;
            job.desktop = pid == 3;
            Some(job)
        });
        assert_eq!(desktop, mask & !(1 << 17) == 0, "desktop mask={mask:#x}");
    }
}

#[test]
fn console_rejects_stale_leaders_wrong_parents_and_cycles() {
    let job = ConsoleJob {
        parent: 0, foreground: 0, session: 4, controlling_tty: Some(0),
        stdin: Some(0), running: true, jailed: false, origin_uid: 0, euid: 0, desktop: false,
    };
    assert!(!foreground_console_job(0, 0, 4, 4, |_| Some(job)));
    assert!(!foreground_console_job(5, 0, 4, 4, |_| Some(job)));
    assert!(!foreground_console_job(4, 2, 4, 4, |_| Some(job)));
    assert!(!foreground_console_job(4, 0, 5, 4, |pid| {
        Some(ConsoleJob { foreground: if pid == 4 { 5 } else { 0 }, ..job })
    }));
    assert!(!foreground_console_job(4, 0, 5, 4, |_| {
        Some(ConsoleJob { parent: 4, foreground: 4, ..job })
    }));
}

#[test]
fn unprivileged_desktop_must_belong_to_the_console_login() {
    let leader = ConsoleJob {
        parent: 0, foreground: 5, session: 4, controlling_tty: Some(0),
        stdin: Some(0), running: true, jailed: false, origin_uid: 1000, euid: 1000, desktop: false,
    };
    let owner = ConsoleJob { parent: 4, foreground: 0, desktop: true, ..leader };
    let allowed = |child| foreground_console_job(4, 0, 5, 2, |pid| {
        Some(if pid == 4 { leader } else { child })
    });
    assert!(allowed(owner));
    assert!(!allowed(ConsoleJob { desktop: false, ..owner }));
    assert!(!allowed(ConsoleJob { euid: 1001, ..owner }));
    assert!(!allowed(ConsoleJob { euid: 1001, origin_uid: 1001, ..owner }));
    assert!(!allowed(ConsoleJob { origin_uid: 1001, ..owner }));
    assert!(!allowed(ConsoleJob { session: 5, ..owner }));
    assert!(allowed(ConsoleJob { euid: 0, desktop: false, ..owner }));
}
