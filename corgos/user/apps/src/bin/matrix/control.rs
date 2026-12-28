//! Foreground, single-room call controls. A notification never bypasses the
//! service check, the live roster or a fresh user gesture at the console.
use super::*;
use calls::Status;

pub(super) fn key(ms: i32) -> Result<Option<u8>> {
    foreground()?;
    let mut fds = [PollFd {
        fd: 0,
        events: POLLIN,
        revents: 0,
    }];
    match posix::poll_timeout(&mut fds, ms) {
        0 => Ok(None),
        1 if fds[0].revents == POLLIN => {
            let mut keys = [0; 32];
            let n = posix::read(0, &mut keys);
            if n <= 0 {
                return Err(CONSOLE);
            }
            if keys[..n as usize]
                .iter()
                .any(|k| matches!(k, 3 | 4 | 27 | b'q' | b'Q'))
            {
                return Ok(Some(b'q'));
            }
            Ok((n == 1).then_some(keys[0].to_ascii_lowercase()))
        }
        _ => Err(CONSOLE),
    }
}

pub(super) fn keyboard<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    foreground()?;
    if posix::set_tty_mode(0, false, false) != 0 {
        return Err(CONSOLE);
    }
    let result = f();
    if posix::set_tty_mode(0, true, true) != 0 {
        return Err(CONSOLE);
    }
    pprintln!();
    result
}

pub(super) fn clear_input() -> Result<()> {
    if key(0)?.is_some() {
        return Err("clear pending input and try again");
    }
    Ok(())
}

fn details(account: &Account, room: &str, call: &Target) -> Result<()> {
    pprintln!("Matrix video   Camera off   Mic muted");
    pprintln!("Account  {}   Device  {}", account.user, account.device);
    pprintln!("Room     {room}");
    for user in call.peers.values() {
        pprintln!("Peer     {user}");
    }
    pprintln!("Service  {}", call.service.signal);
    if !call.service.via_home {
        pprintln!(
            "OpenID   {}",
            call.service.element.as_deref().ok_or(BAD_TRANSPORT)?
        );
    }
    pprintln!("Media server can access this call");
    Ok(())
}

pub(super) fn confirm(
    account: &Account,
    room: &str,
    call: &Target,
    peer: Option<&str>,
) -> Result<()> {
    keyboard(|| {
        details(account, room, call)?;
        clear_input()?;
        if let Some(peer) = peer {
            pprint!("Ring {peer} as a viewer? [y/N] ");
        } else {
            pprint!("Join as a viewer? [y/N] ");
        }
        let end = now() + 60_000;
        while now() < end {
            match key(100)? {
                Some(b'y') => return foreground(),
                Some(_) => break,
                None => {}
            }
        }
        Err("join cancelled")
    })
}

pub(super) fn send_event(
    client: &Client<'_>,
    room: &str,
    kind: &str,
    body: &Value,
) -> Result<String> {
    let path = format!(
        "{}/send/{kind}/{:016x}",
        matrix::room_path(room)?,
        sys::random_word()
    );
    let receipt = client.put(&path, body)?;
    sent(&receipt)?;
    Ok(receipt["event_id"].as_str().ok_or(INVALID)?.into())
}

pub(super) fn recheck(call: &calls::Incoming, account: &Account, room: &Room) -> Result<()> {
    let message = match call.status(room, &account.user, now()) {
        Status::Active => return Ok(()),
        Status::Missed => "Missed Matrix call",
        Status::AnsweredElsewhere => "Answered on another device",
        Status::DeclinedElsewhere => "Declined on another device",
        Status::Cancelled => "Caller left or cancelled",
    };
    Err(message)
}

pub(super) fn wait(
    client: &Client<'_>,
    account: &Account,
    dir: &Directory,
    room: &mut Room,
) -> Result<Target> {
    keyboard(|| {
        clear_input()?;
        pprintln!("Waiting for Matrix calls in {}   [Q] Cancel", room.room);
        let call = loop {
            if !room.joined(&account.user) {
                return Err(CHANGED);
            }
            if let Some(call) = room.signals.incoming(room, &account.user, now()) {
                break call;
            }
            if key(150)? == Some(b'q') {
                return Err("stopped waiting");
            }
            client.poll(room, 750)?;
        };
        let (target, _) = dir.target(room, account, now(), None)?;
        clear_input()?;
        pprintln!("Incoming Matrix call from {}", call.caller);
        details(account, &room.room, &target)?;
        pprintln!("[A] Answer as viewer   [D] Decline   [Q] Cancel");
        loop {
            recheck(&call, account, room)?;
            let choice = key(150)?;
            if choice == Some(b'q') {
                return Err("stopped waiting");
            }
            // Always reconcile a reply with a current sync. A second device
            // could have answered or declined while this prompt was visible.
            client.poll(room, if choice.is_some() { 0 } else { 500 })?;
            foreground()?;
            recheck(&call, account, room)?;
            if dir.target(room, account, now(), None)?.0 != target {
                return Err(CHANGED);
            }
            match choice {
                Some(b'a') => return Ok(target),
                Some(b'd') => {
                    send_event(
                        client,
                        &room.room,
                        calls::DECLINE,
                        &calls::decline(&call.event),
                    )?;
                    return Err("Declined Matrix call");
                }
                _ => {}
            }
        }
    })
}

impl Membership<'_> {
    pub(super) fn answer(
        &self,
        dir: &Directory,
        room: &Room,
        peer: &str,
    ) -> Result<Option<Target>> {
        if room.partner(&self.account.user)? != peer || room.open() {
            return Err(CHANGED);
        }
        let members = room.members(now());
        if !members.iter().any(|m| {
            m.sender == self.account.user
                && m.id == self.member
                && m.generation == Some(self.generation)
        }) {
            return Err(CHANGED);
        }
        if members.len() == 1 {
            return Ok(None);
        }
        let (call, _) = dir.target(
            room,
            self.account,
            now(),
            Some((&self.member, self.generation)),
        )?;
        if call.service != self.target.service
            || call.server != self.target.server
            || call.peers.len() != 1
            || !call.peers.values().all(|sender| sender == peer)
        {
            return Err(CHANGED);
        }
        Ok(Some(call))
    }

    pub(super) fn ring(&mut self, dir: &Directory, room: &mut Room, peer: &str) -> Result<()> {
        keyboard(|| {
            if self.answer(dir, room, peer)?.is_some() {
                return Err(CHANGED);
            }
            let own = room.members(now()).pop().ok_or(CHANGED)?;
            clear_input()?;
            let end = now() + calls::LIFETIME;
            let event = send_event(
                self.client,
                self.room,
                calls::NOTICE,
                &calls::notification(&own.event_id, wall()),
            )?;
            pprintln!("Ringing {peer}   [Q] Cancel");
            loop {
                if key(150)? == Some(b'q') {
                    return Err("call cancelled");
                }
                self.client.poll(room, 500)?;
                foreground()?;
                if now() >= end {
                    return Err("No answer");
                }
                if let Some(target) = self.answer(dir, room, peer)? {
                    self.target = target;
                    return Ok(());
                }
                if room.signals.declined(room, peer, &event, now()) {
                    return Err("Call declined");
                }
                self.renew()?;
            }
        })
    }
}
