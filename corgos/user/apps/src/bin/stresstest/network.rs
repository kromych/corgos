//! Pinned duplex HTTPS measurements with a common starting gate.
use super::{
    fill_pattern, fork_retry_eagain, http_get_stream_with_store, http_post_stream_with_store,
    load_stress_trust_store, posix, pprintln, sys, tls, HttpError, StressConnector, TrustStore,
    SIGKILL, WNOHANG,
};
use alloc::{format, string::String, vec::Vec};

#[path = "plan.rs"]
mod plan;
pub(super) use plan::Interface;
use plan::{Plan, PER_DIRECTION};

pub(super) fn worker(
    base: &str,
    bytes: u64,
    unix_secs: u64,
    store: &TrustStore,
    interface: Option<&Interface>,
    index: usize,
    upload: bool,
) -> ! {
    let mut entropy = [0u8; 32];
    sys::random_bytes(&mut entropy);
    tls::mix_entropy(&entropy);
    entropy.fill(0);
    core::hint::black_box(&entropy);
    let mut conn = StressConnector {
        interface,
        connected: false,
    };
    let mut count = 0;
    let result = if upload {
        let url = format!("{base}/ul/{index}");
        let mut blk = 0u32;
        http_post_stream_with_store(&mut conn, &url, unix_secs, Some(store), bytes, |dst| {
            let take = ((bytes - count) as usize).min(dst.len());
            fill_pattern(&mut dst[..take], (index as u8).wrapping_add(7), blk);
            count += take as u64;
            blk += 1;
            Ok(take)
        })
        .and_then(|(code, body)| {
            if code != 200 {
                return Err(HttpError::HttpStatus(code));
            }
            let text = core::str::from_utf8(&body).map_err(|_| HttpError::BadResponse)?;
            if text.trim() != format!("OK {bytes}") {
                return Err(HttpError::BadResponse);
            }
            Ok(())
        })
    } else {
        let url = format!("{base}/dl/{index}?bytes={bytes}");
        http_get_stream_with_store(
            &mut conn,
            &url,
            unix_secs,
            Some(store),
            0,
            |_, length, _| {
                if length.is_some_and(|n| n != bytes) {
                    Err(HttpError::BadResponse)
                } else {
                    Ok(())
                }
            },
            |chunk| {
                count += chunk.len() as u64;
                if count > bytes {
                    Err(HttpError::BadResponse)
                } else {
                    Ok(())
                }
            },
        )
        .map(|_| ())
    };
    if result.is_err() || count != bytes {
        let name = interface.map_or("default", |n| n.name.as_str());
        let direction = if upload { "ul" } else { "dl" };
        let line =
            format!("[https] nic={name} {direction}/{index} {result:?} bytes={count}/{bytes}\n");
        let _ = posix::write(2, line.as_bytes());
        posix::exit(1);
    }
    posix::exit(0)
}

pub(super) fn stop_workers(pids: &[i32]) {
    for &pid in pids {
        if pid > 0 {
            let _ = posix::kill(pid as u32, SIGKILL);
        }
    }
    for &pid in pids {
        if pid > 0 {
            let _ = posix::waitpid(pid, 0);
        }
    }
}

const GROUP: usize = PER_DIRECTION * 2;

fn collect(
    pids: &mut [i32],
    nics: &[Interface],
    start: u64,
    elapsed: &mut [[u64; 2]],
) -> Result<(), &'static str> {
    let mut left = pids.len();
    while left != 0 {
        // Bound even a peer that stalls after accepting a TLS connection.
        if sys::clock_ns().saturating_sub(start) >= 180_000_000_000 {
            return Err("worker timeout");
        }
        let (pid, status) = posix::waitpid(-1, WNOHANG).map_err(|_| "waitpid failed")?;
        if pid == 0 {
            posix::nanosleep(2_000_000);
            continue;
        }
        let i = pids
            .iter()
            .position(|&p| p == pid as i32)
            .ok_or("unknown worker")?;
        pids[i] = 0;
        if status != 0 {
            let direction = if i % 2 == 0 { "dl" } else { "ul" };
            pprintln!(
                "[https] nic={} {direction}/{} pid={pid} status={status:#x}",
                nics[i / GROUP].name,
                (i % GROUP) / 2
            );
            return Err("incomplete transfer group");
        }
        // Workers alternate download and upload. Each direction ends when
        // its last child on this interface has been reaped.
        elapsed[i / GROUP][i % 2] = sys::clock_ns().saturating_sub(start).max(1);
        left -= 1;
    }
    Ok(())
}

pub(super) fn run(args: &[String]) -> Result<(), &'static str> {
    let plan = Plan::parse(
        args,
        &posix::net_stat(1).map_err(|_| "cannot read interfaces")?,
    )?;
    let unix_secs =
        corgos_apps::net_client::unix_seconds().map_err(|_| "check the system clock")?;
    let store = load_stress_trust_store();
    let mut pids = Vec::with_capacity(plan.nics.len() * GROUP);
    let mut elapsed = alloc::vec![[0; 2]; plan.nics.len()];
    let (gate, release) = posix::pipe().map_err(|_| "cannot create start gate")?;
    for nic in &plan.nics {
        pprintln!(
            "[HTTPS8] nic={} source={} 8DL+8UL bytes/worker={}",
            nic.name,
            nic.ip,
            nic.bytes
        );
        for i in 0..GROUP {
            let pid = fork_retry_eagain();
            if pid < 0 {
                posix::close(release);
                posix::close(gate);
                stop_workers(&pids);
                return Err("cannot launch all workers");
            }
            if pid == 0 {
                posix::close(release);
                if posix::read(gate, &mut [0]) != 1 {
                    posix::exit(1);
                }
                posix::close(gate);
                worker(
                    plan.url,
                    nic.bytes,
                    unix_secs,
                    &store,
                    Some(nic),
                    i / 2,
                    i % 2 != 0,
                );
            }
            pids.push(pid);
        }
    }
    // Release every group together. No completed group is counted until all
    // transfers have been reaped and the per-interface counters corroborate it.
    posix::close(gate);
    let start = sys::clock_ns();
    let released = posix::write(release, &alloc::vec![1; pids.len()]);
    posix::close(release);
    if released != pids.len() as isize {
        stop_workers(&pids);
        return Err("cannot release all workers");
    }
    if let Err(e) = collect(&mut pids, &plan.nics, start, &mut elapsed) {
        stop_workers(&pids);
        return Err(e);
    }
    plan.verify(&posix::net_stat(1).map_err(|_| "cannot read final counters")?)?;
    for (nic, [rx_ns, tx_ns]) in plan.nics.iter().zip(elapsed) {
        let payload = nic.bytes * PER_DIRECTION as u64;
        // Tenths of a decimal megabit per second, using application bytes.
        let rx = payload * 80_000 / rx_ns;
        let tx = payload * 80_000 / tx_ns;
        pprintln!(
            "[HTTPS8 PASS] nic={} source={} 8DL+8UL rx_bytes={payload} tx_bytes={payload} rx={}.{} Mbps tx={}.{} Mbps rx_ms={} tx_ms={}",
            nic.name, nic.ip, rx / 10, rx % 10, tx / 10, tx % 10,
            rx_ns.div_ceil(1_000_000), tx_ns.div_ceil(1_000_000)
        );
    }
    Ok(())
}
