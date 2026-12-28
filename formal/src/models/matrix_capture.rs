//! Check the actual Snout confirmation and microphone lease implementations.
//! Sample just before and at both ends of each authority window. The model
//! assumes the caller discards a call generation on any session revocation.
#[path = "../../../corgos/net/src/matrix/consent.rs"]
mod consent;
use crate::model_checker::{check_progress, FormalModel};
use consent::{mic_deadline, Camera, MicAction};
use corgos_abi::microphone::{Lease, HARD_NS, IDLE_NS};

const TIMES: &[u64] = &[
    0, 249, 250, 9999, 10000, 14999, 15000, 59999, 60000, 60249, 60250, 70000, 85000, 150000,
];
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Voice {
    Muted,
    Prompt(u64),
    Active(u64),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct State {
    step: usize,
    camera: Camera,
    verified: bool,
    // Independently model the last prompt and accepted consent time.
    prompt: Option<u64>,
    grant: Option<u64>,
    voice: Voice,
}
struct Capture;
impl FormalModel for Capture {
    type State = State;
    fn name(&self) -> &'static str {
        "SnoutCameraConsent"
    }
    fn initial_states(&self) -> Vec<State> {
        vec![State {
            step: 0,
            camera: Camera::default(),
            verified: false,
            prompt: None,
            grant: None,
            voice: Voice::Muted,
        }]
    }
    fn next_states(&self, s: &State) -> Vec<(&'static str, State)> {
        let now = TIMES[s.step];
        let mut out = Vec::new();
        if self.is_valid_terminal(s) {
            return out;
        }
        if s.step + 1 < TIMES.len() {
            let mut n = *s;
            n.step += 1;
            let next = TIMES[n.step];
            n.camera.refresh(n.verified, next);
            n.grant = n.grant.filter(|t| next - t < 60_000);
            n.prompt = n.prompt.filter(|t| next - t < 10_000);
            n.voice = match n.voice {
                Voice::Prompt(since) if next - since >= 10_000 => Voice::Muted,
                Voice::Active(since) if next >= mic_deadline(since) => Voice::Muted,
                voice => voice,
            };
            out.push(("advance time", n));
        }
        let mut n = *s;
        n.verified = !s.verified;
        n.camera.refresh(n.verified, now);
        if !n.verified {
            n.grant = None;
            n.prompt = None;
            n.voice = Voice::Muted;
        }
        out.push(("verification, expiry or foreground loss", n));
        if !matches!(s.voice, Voice::Prompt(_)) {
            let mut n = *s;
            n.camera.prompt(s.verified, now);
            if s.verified && s.grant.is_none() && s.prompt.is_none() {
                n.prompt = Some(now);
            }
            out.push(("request camera", n));
        }
        for yes in [true, false] {
            let mut n = *s;
            let valid =
                n.prompt.take().is_some_and(|start| now - start >= 250) && yes && s.verified;
            assert_eq!(n.camera.reply(yes, s.verified, now), valid);
            if valid {
                n.grant = Some(now);
            }
            out.push(("confirm, decline or receive stray input", n));
        }
        // M must always mute live input, even during a camera question
        // or if the publisher lost permission before the next dispatch.
        for permission in [false, true] {
            let mut n = *s;
            let engaged = s.voice != Voice::Muted;
            let allowed = s.verified && permission;
            let action = n.camera.microphone(engaged, allowed);
            n.prompt = None;
            if engaged {
                assert_eq!(action, MicAction::Mute);
                n.voice = Voice::Muted;
            } else if allowed {
                assert_eq!(
                    action,
                    MicAction::Request {
                        stop_camera: n.grant.is_some()
                    }
                );
                n.grant = None;
                n.voice = Voice::Prompt(now);
            } else {
                assert_eq!(action, MicAction::Ignore);
            }
            out.push(("microphone key", n));
        }
        if matches!(s.voice, Voice::Prompt(_)) {
            for accepted in [false, true] {
                let mut n = *s;
                n.voice = if accepted {
                    Voice::Active(now)
                } else {
                    Voice::Muted
                };
                out.push(("physical microphone prompt resolved", n));
            }
        }
        out.push((
            "stop",
            State {
                camera: Camera::Off,
                grant: None,
                prompt: None,
                ..*s
            },
        ));
        out
    }
    fn check_invariants(&self, s: &State) -> Result<(), String> {
        let now = TIMES[s.step];
        if s.camera.allows(false, now)
            || s.camera.allows(s.verified, now) != s.grant.is_some()
            || s.camera.waiting() != s.prompt.is_some()
            || (!s.verified && (s.prompt.is_some() || s.grant.is_some()))
        {
            return Err("camera pending or active outside its consent window".into());
        }
        if (!s.verified && s.voice != Voice::Muted)
            || (matches!(s.voice, Voice::Prompt(_)) && s.camera != Camera::Off)
            || matches!(s.voice, Voice::Active(since) if now - since >= 60_000)
        {
            return Err("camera behind microphone prompt or expired microphone".into());
        }
        Ok(())
    }
    fn is_valid_terminal(&self, s: &State) -> bool {
        s.step + 1 == TIMES.len() && !s.verified && s.camera == Camera::Off
    }
}

#[test]
fn camera_requires_fresh_consent() {
    let report = check_progress(&Capture, 10000).unwrap();
    println!("{report:?}");
    assert!(report.states_explored > 60);
}

#[test]
fn microphone_renewals_stop_at_idle_or_hard_expiry() {
    // The IPC and HDA setup take time after the caller starts polling.
    // Local expiry must always precede the actual driver hard limit.
    for before in [0, 999_999, 12_345_678_901, u64::MAX - HARD_NS] {
        for dispatch_ns in [0, 1, 20_000_000, 250_000_000] {
            let driver_start = before.saturating_add(dispatch_ns);
            let limit = driver_start.saturating_add(HARD_NS);
            assert!(mic_deadline(before / 1_000_000) <= limit / 1_000_000);
        }
    }
    for origin in [0, 1, u64::MAX - HARD_NS, u64::MAX - IDLE_NS] {
        let mut lease = Lease::new(1, origin);
        let limit = origin.saturating_add(HARD_NS);
        for i in 0..=120 {
            let now = origin.saturating_add(i * (IDLE_NS / 2));
            let mut expired = lease;
            assert!(!expired.delivered(expired.deadline));
            assert!(!expired.delivered(expired.deadline.saturating_add(1)));
            assert_eq!(lease.delivered(now), now < limit);
            assert!(lease.deadline <= limit);
        }
    }
}
