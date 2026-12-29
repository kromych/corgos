//! Terminal adapter for the same account, worker and actions as desktop PawPost.
use corgos_abi::{
    input::*,
    posix::{PollFd, EAGAIN, EINTR, POLLERR, POLLHUP, POLLIN, POLLNVAL},
};
use corgos_apps::{blocking_io::write_all, mail::Loader};
use corgos_elf_posix::editor::{Decoder, Key};
use corgos_gfx::mail::{Mail, Page};
use libposix as posix;

#[path = "tui/prompt.rs"]
mod prompt;
#[path = "tui/view.rs"]
mod view;

type Result<T> = core::result::Result<T, &'static str>;

#[derive(Default)]
struct Keys {
    decoder: Decoder,
    escape: [u8; 6],
    used: usize,
}

impl Keys {
    fn feed(&mut self, mail: &mut Mail, byte: u8, rows: usize) {
        // Reuse the editor's incremental UTF-8, CRLF and navigation decoder.
        // Recognize the extra function keys over CSI or SS3 on terminals.
        if !self.decoder.waiting() {
            self.used = 0;
        }
        if (self.decoder.waiting() || byte == 27) && self.used < self.escape.len() {
            self.escape[self.used] = byte;
            self.used += 1;
        }
        let key = self.decoder.feed(byte);
        if self.decoder.waiting() {
            return;
        }
        let code = match key {
            Some(Key::Esc) => KEY_ESC,
            Some(Key::Enter) => KEY_ENTER,
            Some(Key::Backspace) => KEY_BS,
            Some(Key::Delete) => KEY_DELETE,
            Some(Key::Left) => KEY_LEFT,
            Some(Key::Right) => KEY_RIGHT,
            Some(Key::Up) => KEY_UP,
            Some(Key::Down) => KEY_DOWN,
            Some(Key::Home) => KEY_HOME,
            Some(Key::End) => KEY_END,
            Some(Key::PageUp) => KEY_PGUP,
            Some(Key::PageDown) => KEY_PGDN,
            Some(Key::Ctrl(b'p')) if mail.page == Page::Login => KEY_F2,
            Some(Key::Ctrl(c)) => u16::from(c & 31),
            Some(Key::Text(c)) if c.is_ascii() => c as u16,
            Some(Key::Text(c)) => return mail.type_char(c),
            None => match &self.escape[..self.used] {
                b"\x1bOQ" | b"\x1b[12~" => KEY_F2,
                b"\x1bOR" | b"\x1b[13~" => KEY_F3,
                b"\x1bOS" | b"\x1b[14~" => KEY_F4,
                b"\x1b[15~" => KEY_F5,
                _ => return,
            },
        };
        mail.key(code, rows);
    }
}

enum Input {
    Idle,
    Retry,
    Bytes(usize),
}

fn read_input(input: &mut [u8], timeout: i32) -> Result<Input> {
    let mut poll = [PollFd {
        fd: 0,
        events: POLLIN,
        revents: 0,
    }];
    let ready = posix::poll_timeout(&mut poll, timeout);
    if ready == -EINTR {
        return Ok(Input::Retry);
    }
    if ready == 0 {
        return Ok(Input::Idle);
    }
    if ready < 0
        || poll[0].revents & (POLLERR | POLLHUP | POLLNVAL) != 0
        || poll[0].revents & POLLIN == 0
    {
        return Err("terminal disconnected");
    }
    let n = posix::read_private(0, input);
    if n == -EINTR as isize || n == -EAGAIN as isize {
        return Ok(Input::Retry);
    }
    if n <= 0 {
        return Err("terminal read failed");
    }
    Ok(Input::Bytes(n as usize))
}

fn discard_pending() -> Result<bool> {
    let mut extra = [0; 256];
    let result = read_input(&mut extra, 20);
    extra.fill(0);
    core::hint::black_box(&extra);
    result.map(|input| !matches!(input, Input::Idle))
}

fn interactive(mail: &mut Mail) -> Result<()> {
    let mut loader = Loader::default();
    let mut keys = Keys::default();
    let mut view = view::Screen::default();
    let mut redraw = true;
    let mut size = (0, 0);
    let mut input = [0; 256];
    while !mail.closed {
        redraw |= loader.poll(mail);
        let current = posix::tty_size(1).unwrap_or((80, 24));
        if redraw || size != current {
            size = current;
            let frame = view.paint(mail, size);
            write_all(1, frame.as_bytes()).map_err(|_| "terminal write failed")?;
            redraw = false;
        }
        let rows = view.visible(mail.page);
        let timeout = if keys.decoder.waiting() {
            100
        } else if mail.busy() {
            30
        } else {
            400
        };
        let (n, escape) = match read_input(&mut input, timeout)? {
            Input::Retry => continue,
            Input::Idle if keys.decoder.timeout().is_some() => (1, true),
            Input::Idle => continue,
            Input::Bytes(n) => (n, false),
        };
        let result = prompt::batch(
            mail,
            &input[..n],
            |mail, byte| {
                if escape {
                    mail.key(KEY_ESC, rows);
                } else if size.0 >= view::MIN_COLS && size.1 >= view::MIN_ROWS {
                    keys.feed(mail, byte, rows);
                } else if mail.page == Page::Discard && size.0 >= 13 && matches!(byte, b'y' | b'n')
                {
                    mail.key(u16::from(byte), rows);
                } else if byte == 3 || byte == 27 {
                    mail.close();
                }
            },
            discard_pending,
        );
        input.fill(0);
        core::hint::black_box(&input);
        result?;
        redraw = true;
    }
    Ok(())
}

pub(super) fn run() -> Result<()> {
    if !posix::isatty(0) || !posix::isatty(1) {
        return Err("pawpost tui requires an interactive terminal");
    }
    let (_, home) = corgos_apps::account_home(posix::getuid());
    let mut mail = Mail::new(&home);
    if posix::set_tty_mode(0, false, false) < 0 {
        return Err("could not enter terminal input mode");
    }
    let result = interactive(&mut mail);
    drop(mail);
    let restored = posix::set_tty_mode(0, true, true);
    let _ = write_all(1, b"\x1b[0m\x1b[2J\x1b[H\x1b[?25h");
    if restored < 0 {
        return Err("could not restore terminal input mode");
    }
    result
}
