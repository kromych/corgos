//! Require a fresh keypress after a send or discard prompt.
use corgos_gfx::mail::{Action, Mail, Page};

pub(super) fn batch(
    mail: &mut Mail,
    bytes: &[u8],
    mut feed: impl FnMut(&mut Mail, u8),
    mut discard_pending: impl FnMut() -> Result<bool, &'static str>,
) -> Result<(), &'static str> {
    for &byte in bytes {
        let old = mail.page;
        feed(mail, byte);
        if mail.closed {
            break;
        }
        if old != mail.page && matches!(mail.page, Page::Confirm | Page::Discard) {
            // A paste can cross the read boundary immediately after Ctrl-S.
            // Drop both the rest of this batch and input queued before display.
            for _ in 0..16 {
                if !discard_pending()? {
                    return Ok(());
                }
            }
            mail.act(Action::Back);
            mail.status = "Input still pending. Review the draft again".into();
            break;
        }
    }
    Ok(())
}
