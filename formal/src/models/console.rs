//! Exercise the same foreground traversal used for display grants and revocations.
use corgos_elf_posix::job_control::{foreground_console_job, ConsoleJob};

#[test]
fn console_requires_a_complete_live_foreground_chain() {
    // Login shell, nested shell and command. Vary each link independently.
    // Only the command needs effective root, so an authorized sudo works.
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
                root: i == 2 && !bit(17),
            }
        });
        let allowed = foreground_console_job(1, 2, 3, jobs.len(), |pid| {
            jobs.get(pid as usize - 1).copied()
        });
        assert_eq!(allowed, mask == 0, "mask={mask:#x}");
    }
}

#[test]
fn console_rejects_stale_leaders_wrong_parents_and_cycles() {
    let job = ConsoleJob {
        parent: 0, foreground: 0, session: 4, controlling_tty: Some(0),
        stdin: Some(0), running: true, jailed: false, root: true,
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
