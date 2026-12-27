//! Compare periodic samples from the same CPU. A short transfer may end
//! before the next sample. An unchanged counter set is then unavailable.
use corgos_abi::perf::PerfSample;

#[derive(Debug, PartialEq, Eq)]
pub struct Delta {
    pub syscalls: u64,
    pub irqs: u64,
    pub ctx: u64,
    pub faults: u64,
    pub busy_ms: u64,
    pub span_ms: u64,
}

pub fn delta(start: &PerfSample, end: &PerfSample) -> Option<Delta> {
    if start.cpu_id != end.cpu_id
        || start.sample_seq == 0
        || start.sample_seq >= end.sample_seq
        || start.timestamp_ns >= end.timestamp_ns
    {
        return None;
    }
    Some(Delta {
        syscalls: end.syscalls.checked_sub(start.syscalls)?,
        irqs: end.irqs.checked_sub(start.irqs)?,
        ctx: end.ctx_switches.checked_sub(start.ctx_switches)?,
        faults: end.page_faults.checked_sub(start.page_faults)?,
        busy_ms: end.busy_ns.checked_sub(start.busy_ns)? / 1_000_000,
        span_ms: (end.timestamp_ns - start.timestamp_ns) / 1_000_000,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_periodic_deltas_from_lifetime_totals() {
        let a = PerfSample {
            sample_seq: 19,
            cpu_id: 3,
            timestamp_ns: 9_000_000_000,
            busy_ns: 6_000_000_000,
            syscalls: 4100,
            irqs: 550,
            ctx_switches: 980,
            page_faults: 1,
            ..Default::default()
        };
        let b = PerfSample {
            sample_seq: 20,
            timestamp_ns: 9_250_000_000,
            busy_ns: 6_140_000_000,
            syscalls: 4113,
            irqs: 556,
            ctx_switches: 984,
            ..a
        };
        assert_eq!(
            delta(&a, &b),
            Some(Delta {
                syscalls: 13,
                irqs: 6,
                ctx: 4,
                faults: 0,
                busy_ms: 140,
                span_ms: 250
            })
        );
        assert_eq!(delta(&a, &a), None);
        assert_eq!(delta(&b, &a), None);
        assert_eq!(delta(&a, &PerfSample { cpu_id: 4, ..b }), None);
        assert_eq!(delta(&a, &PerfSample { syscalls: 0, ..b }), None);
        assert_eq!(delta(&PerfSample { sample_seq: 0, ..a }, &b), None);
    }
}
