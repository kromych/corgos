//! Camera approval belongs to a single foreground call. The worker creates
//! a fresh gate per generation. Roster and key renewals never extend sharing.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum Camera {
    #[default]
    Off,
    Pending(u64),
    Sharing(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MicAction {
    Ignore,
    Mute,
    Request { stop_camera: bool },
}

/// The console can combine keys into one read, or a media callback may
/// poll it again before the previous command was handled. Preserve stop
/// requests, but never start capture or approve a prompt from a burst.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallKey {
    Single(u8),
    MuteOnly,
    Ignore,
}

impl CallKey {
    pub fn read(pending: Option<Self>, keys: &[u8]) -> Self {
        if keys == [27] || keys.iter().any(|b| matches!(b, 3 | 4 | b'q' | b'Q')) {
            return Self::Single(b'q');
        }
        if let (None, [k]) = (pending, keys) {
            return Self::Single(k.to_ascii_lowercase());
        }
        if matches!(pending, Some(Self::Single(b'm') | Self::MuteOnly))
            || keys.iter().any(|b| b.eq_ignore_ascii_case(&b'm'))
        {
            Self::MuteOnly
        } else {
            Self::Ignore
        }
    }

    pub fn command(self, engaged: bool) -> u8 {
        match self {
            Self::Single(k) => k,
            Self::MuteOnly if engaged => b'm',
            _ => 0,
        }
    }
}

/// The driver starts its hard timer during START, before codec setup
/// returns. The application must stop no later than the driver.
pub fn mic_deadline(before_start_ms: u64) -> u64 {
    before_start_ms.saturating_add(corgos_abi::microphone::HARD_NS / 1_000_000)
}

impl Camera {
    /// Handle M before interpreting an answer to a camera prompt. A pending
    /// microphone request can be cancelled even if publication permission
    /// has since changed. A live camera needs fresh consent after the
    /// console takes over input for the microphone challenge.
    pub fn microphone(&mut self, engaged: bool, allowed: bool) -> MicAction {
        if self.waiting() {
            *self = Self::Off;
        }
        if engaged {
            return MicAction::Mute;
        }
        if !allowed {
            return MicAction::Ignore;
        }
        let stop_camera = matches!(self, Self::Sharing(_));
        *self = Self::Off;
        MicAction::Request { stop_camera }
    }

    pub fn prompt(&mut self, verified: bool, now: u64) {
        if verified && *self == Self::Off {
            *self = Self::Pending(now);
        }
    }
    pub fn waiting(self) -> bool {
        matches!(self, Self::Pending(_))
    }
    pub fn reply(&mut self, yes: bool, verified: bool, now: u64) -> bool {
        let Self::Pending(since) = *self else {
            return false;
        };
        // A buffered keystroke from before the prompt is not an answer.
        let accept = yes && verified && (250..10000).contains(&now.saturating_sub(since));
        *self = if accept {
            Self::Sharing(now.saturating_add(60_000))
        } else {
            Self::Off
        };
        accept
    }
    pub fn refresh(&mut self, verified: bool, now: u64) {
        if !verified
            || match *self {
                Self::Pending(since) => now.saturating_sub(since) >= 10_000,
                Self::Sharing(end) => now >= end,
                Self::Off => false,
            }
        {
            *self = Self::Off;
        }
    }
    pub fn allows(self, verified: bool, now: u64) -> bool {
        verified && matches!(self, Self::Sharing(end) if now < end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesced_keys_can_only_stop_capture() {
        for keys in [b"mY".as_slice(), b"CM", b"mm", b"m\r"] {
            let burst = CallKey::read(None, keys);
            let pending = CallKey::read(None, &keys[..1]);
            assert_eq!(CallKey::read(Some(pending), &keys[1..]), burst);
            assert_eq!(burst.command(true), b'm');
            assert_eq!(burst.command(false), 0);
            assert_eq!(CallKey::read(Some(burst), b"Q").command(true), b'q');
        }
        assert_eq!(CallKey::read(None, b"cy").command(true), 0);
        assert_eq!(CallKey::read(None, b"M").command(false), b'm');
        assert_eq!(CallKey::read(None, b"mQ").command(true), b'q');
    }

    #[test]
    fn mute_precedes_camera_confirmation_and_cancels_pending_input() {
        for allowed in [false, true] {
            let mut camera = Camera::Off;
            camera.prompt(true, 0);
            assert_eq!(camera.microphone(true, allowed), MicAction::Mute);
            assert!(!camera.reply(true, true, 300));
            assert_eq!(camera, Camera::Off);
        }
    }

    #[test]
    fn microphone_challenge_cannot_resume_a_stale_camera() {
        let mut camera = Camera::Off;
        camera.prompt(true, 0);
        assert!(camera.reply(true, true, 300));
        assert_eq!(camera.microphone(false, false), MicAction::Ignore);
        assert!(camera.allows(true, 350));
        assert_eq!(
            camera.microphone(false, true),
            MicAction::Request { stop_camera: true }
        );
        assert!(!camera.allows(true, 3000));
        assert!(!camera.reply(true, true, 3000));
        camera.prompt(true, 3100);
        assert!(camera.reply(true, true, 3400));
        assert_eq!(camera.microphone(true, true), MicAction::Mute);
        assert!(camera.allows(true, 3500));
    }
}
