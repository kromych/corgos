//! Camera approval belongs to a single foreground call. The worker creates
//! a fresh gate per generation. Roster and key renewals never extend sharing.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum Camera {
    #[default]
    Off,
    Pending(u64),
    Sharing(u64),
}
impl Camera {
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
