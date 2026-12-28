//! Exercise the production foreground checks for display and camera access.
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::{
    camera_relay_timeout, camera_result, camera_selector, PosixOp, BLK_PROC_MAX_BYTES,
    CameraLease, CAMERA_DISPATCH_NS, CAMERA_MJPEG, CAMERA_MJPEG_STREAM, CAMERA_YUY2, POSIX_VFS_BADGE,
};
use corgos_elf_posix::console_lock::{ConsoleLock, IdleWatch, Input};
use corgos_elf_posix::job_control::{
    foreground_camera_job, foreground_console_job, CameraJob, ConsoleJob,
};

#[test]
fn idle_watch_survives_coalesced_lock_notifications() {
    use corgos_elf_posix::auth::MAX_PASSWORD_LEN;
    const SEC: u64 = 1_000_000_000;
    let idle = IpcMsg { tag: PosixOp::SerialSetMode as u64, words: [0, 0, 0, 1, 0, 0], ..Default::default() };
    let ordinary = IpcMsg { tag: PosixOp::SerialSetMode as u64, ..Default::default() };
    // Every sequence of six events. Any number of lock transitions may
    // precede the next poll or the read following a successful poll.
    for mut schedule in 0..6usize.pow(6) {
        let mut lock = ConsoleLock::<2>::new(u64::MAX - 2);
        lock.configure(0, 0, 1, 0);
        lock.configure(0, 3, 1, 0);
        let mut watch = IdleWatch::default();
        watch.set_mode(0, &idle, lock.generation(0));
        let (mut watching, mut locked, mut interrupted) = (true, false, false);
        for step in 1..=6 {
            let event = schedule % 6;
            schedule /= 6;
            let now = step * SEC;
            match event {
                0 => {
                    lock.expire(0, now);
                    locked = true;
                }
                1 | 2 if locked => {
                    lock.input(b'x');
                    assert_eq!(lock.input(b'\n'), Input::Submit);
                    let (epoch, _) = lock.take(&mut [0; MAX_PASSWORD_LEN]).unwrap();
                    assert!(lock.complete(0, epoch, event == 1, now));
                    if event == 1 {
                        locked = false;
                        interrupted = watching;
                    }
                }
                3 => {
                    watch.set_mode(0, &idle, lock.generation(0));
                    watching = true;
                    interrupted = false;
                }
                4 => {
                    watch.set_mode(0, &ordinary, lock.generation(0));
                    watching = false;
                    interrupted = false;
                }
                _ => watch.set_mode(2, &ordinary, lock.generation(1)),
            }
            for op in [PosixOp::Poll, PosixOp::SerialRead] {
                let mut req = IpcMsg { tag: op as u64, ..Default::default() };
                assert!(!watch.attach(2, &mut req));
                assert_eq!(IdleWatch::decode(&req), None);
                assert_eq!(watch.attach(0, &mut req), watching);
                assert_eq!(lock.interrupted(0, IdleWatch::decode(&req)), locked || interrupted);
                assert_eq!(lock.interrupted(0, None), locked);
            }
        }
    }
}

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
        // A camera client may be the ordinary login owner or an authorized sudo.
        let camera = foreground_camera_job(1, 2, 3, jobs.len(), |pid| {
            let job = *jobs.get(pid as usize - 1)?;
            Some(CameraJob {
                job, uid: job.euid, multiplexed: false, stdout: Some(2), stderr: Some(2),
            })
        });
        assert_eq!(camera.is_some(), mask & !(1 << 17) == 0, "camera mask={mask:#x}");
    }
}

#[test]
fn camera_checks_credentials_and_both_outputs_at_every_link() {
    // Vary multiplexing, redirection, account switches and mismatched real
    // and effective IDs at each link. Either descendant may lose its origin.
    for login in [0, 1000] {
        for mask in 0..(1u32 << 17) {
            let bit = |n: usize| mask & (1 << n) != 0;
            let camera = foreground_camera_job(1, 2, 3, 3, |pid| {
                let base = 5 * (pid as usize - 1);
                let uid = if bit(base + 3) { 1001 } else { login };
                let other = if uid == 0 { 1000 } else { 0 };
                Some(CameraJob {
                    job: ConsoleJob {
                        parent: pid - 1,
                        foreground: if pid == 3 { 0 } else { pid + 1 },
                        session: 1, controlling_tty: Some(2), stdin: Some(2),
                        running: true, jailed: false, desktop: false,
                        origin_uid: if pid > 1 && bit(13 + pid as usize) { 1001 } else { login },
                        euid: if bit(base + 4) { other } else { uid },
                    },
                    uid,
                    multiplexed: bit(base),
                    stdout: (!bit(base + 1)).then_some(2),
                    stderr: Some(if bit(base + 2) { 1 } else { 2 }),
                })
            });
            assert_eq!(camera.is_some(), mask == 0, "login={login} mask={mask:#x}");
        }
    }
}

#[test]
fn camera_relay_binds_the_format_and_only_forwards_live_posix_requests() {
    let mut msg = IpcMsg {
        tag: PosixOp::CameraCapture as u64, caps: [7, 0, 0, 0], cap_count: 1,
        ..Default::default()
    };
    for bus in [0, 1, 255, 256, u64::MAX] {
        for slot in [0, 1, 255, 256, u64::MAX] {
            let selected = (bus, slot) == (0, 0) || matches!((bus, slot), (1..=255, 1..=255));
            for format in [CAMERA_MJPEG, CAMERA_YUY2, CAMERA_MJPEG_STREAM, 2, 257, u64::MAX] {
                let valid = selected && matches!(format, CAMERA_MJPEG | CAMERA_YUY2 | CAMERA_MJPEG_STREAM);
                msg.words = [bus, slot, 0, 0, 0, format];
                assert_eq!(camera_selector(&msg).ok(), valid.then_some([bus, slot, format]));
                check_camera_relay(msg, valid);
            }
        }
    }
}

fn check_camera_relay(mut msg: IpcMsg, selected: bool) {
    for badge in [0, POSIX_VFS_BADGE, u64::MAX] {
        msg.badge = badge;
        for token in [0, 1, u64::MAX] {
            for cancel in 0..=2 {
                for deadline in [9, 10, 11, u64::MAX] {
                    msg.words[2..5].copy_from_slice(&[token, cancel, deadline]);
                    let allowed = selected && badge == POSIX_VFS_BADGE && deadline > 10
                        && (cancel == 0 || cancel == 1 && token != 0);
                    let expected = allowed.then(|| (deadline - 10).min(CAMERA_DISPATCH_NS));
                    assert_eq!(camera_relay_timeout(&msg, true, 10).ok(), expected,
                        "badge={badge} words={:?}", msg.words);
                    assert!(camera_relay_timeout(&msg, false, 10).is_err());
                }
            }
        }
    }
}

#[test]
fn camera_lease_never_revives_or_extends_past_the_hard_stop() {
    let budget = CameraLease::MAX_NS;
    let idle = CameraLease::IDLE_NS;
    for start in [0, 100, u64::MAX - budget, u64::MAX - idle, u64::MAX] {
        for interval in [10_000_000, idle - 1, idle, idle + 1, budget] {
            let mut lease = CameraLease::new(start);
            let mut now = start;
            let end = start.saturating_add(budget);
            loop {
                let previous = lease.deadline();
                assert!(previous <= end && previous <= now.saturating_add(idle));
                now = now.saturating_add(interval);
                let next = lease.renew(now);
                if now >= previous {
                    assert!(next.is_err());
                    assert!(lease.renew(now.saturating_add(1)).is_err());
                    assert_eq!(lease.deadline(), previous);
                    break;
                }
                assert_eq!(next, Ok(end.min(now.saturating_add(idle))));
            }
        }
    }
}

#[test]
fn camera_frame_bounds_distinguish_mjpeg_from_packed_pixel_pairs() {
    // Cover both parities, a full 512x256 YUY2 window and the 16-bit limit.
    let dims = (0..=16u64).chain([255, 256, 257, 512, 65534, 65535, 65536]);
    let max = BLK_PROC_MAX_BYTES as u64;
    for w in dims.clone() {
        for h in dims.clone() {
            let pixels = (1..=65535).contains(&w) && (1..=65535).contains(&h);
            let raw = w * h * 2;
            for n in [0, 3, 4, raw.saturating_sub(1), raw, raw + 1, max, max + 1, u64::MAX] {
                let msg = IpcMsg { words: [n, w, h, 0, 0, 0], ..Default::default() };
                let bounded = pixels && (4..=max).contains(&n);
                let exact = bounded && w.is_multiple_of(2) && n == raw;
                let frame = (n as usize, w as u32, h as u32);
                assert_eq!(camera_result(&msg, CAMERA_MJPEG).ok(), bounded.then_some(frame));
                assert_eq!(camera_result(&msg, CAMERA_YUY2).ok(), exact.then_some(frame));
                assert_eq!(camera_result(&msg, CAMERA_MJPEG_STREAM).ok(), bounded.then_some(frame));
                assert!(camera_result(&msg, 2).is_err());
            }
        }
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

#[test]
fn successful_reads_account_for_every_accepted_pipe_byte() {
    use corgos_abi::posix::{EAGAIN, EFAULT};
    use corgos_elf_posix::pipe;
    use std::collections::VecDeque;

    // Every seven-operation interleaving of bounded writes, short and
    // long reads, and failed copies. Distinct bytes expose reordering.
    for mut schedule in 0..4usize.pow(7) {
        let mut queue = VecDeque::with_capacity(4);
        let mut sent = 0u8;
        let mut received = 0u8;
        for _ in 0..7 {
            let op = schedule % 4;
            schedule /= 4;
            let pending = (sent - received) as usize;
            match op {
                0 => {
                    let result = pipe::write(&mut queue, 4, &[sent, sent + 1, sent + 2], false);
                    let n = (4 - pending).min(3);
                    assert_eq!(result, if n == 0 { Err(-EAGAIN) } else { Ok((n, None)) });
                    sent += n as u8;
                }
                1 => {
                    let result = pipe::read(&mut queue, 3, |_, _| Err(-EFAULT));
                    assert_eq!(result, if pending == 0 { Ok(0) } else { Err(-EFAULT) });
                }
                _ => {
                    let limit = if op == 2 { 1 } else { 4 };
                    let result = pipe::read(&mut queue, limit, |first, second| {
                        for byte in first.iter().chain(second) {
                            assert_eq!(*byte, received);
                            received += 1;
                        }
                        Ok(())
                    });
                    assert_eq!(result, Ok(limit.min(pending)));
                }
            }
            assert!(queue.iter().copied().eq(received..sent));
        }
    }
}
