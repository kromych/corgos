//! A single active channel, explicit private messages, no raw command escape.
use crate::text::clean;
use alloc::{format, string::String};

pub const COMMANDS: &str = "/join #room | /part | /msg nick text | /nick nick | /quit | /help";

fn nick(name: &str) -> bool {
    (1..=30).contains(&name.len())
        && !name.starts_with('-')
        && !name.as_bytes()[0].is_ascii_digit()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-[]\\^{}|".contains(&b))
}
fn room(name: &str) -> bool {
    (2..=64).contains(&name.len())
        && name.starts_with('#')
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b",:".contains(&b))
}

pub fn register(name: &str, channel: Option<&str>) -> Result<String, &'static str> {
    if !nick(name) || channel.is_some_and(|chan| !room(chan)) {
        return Err("invalid nickname or channel");
    }
    Ok(format!("NICK {name}\r\nUSER {name} 0 * :{name}\r\n"))
}

#[derive(Debug, PartialEq)]
pub enum Action {
    Display(String),
    Send(String),
    Quit,
}

pub fn input(line: &str, current: &mut String) -> Result<Action, &'static str> {
    if line.chars().any(char::is_control) || line.is_empty() {
        return Err("invalid input");
    }
    let (cmd, arg) = line.split_once(' ').unwrap_or((line, ""));
    let wire = match cmd {
        "/quit" => return Ok(Action::Quit),
        "/help" => return Ok(Action::Display(String::from(COMMANDS))),
        "/nick" if nick(arg) => format!("NICK {arg}"),
        "/join" if room(arg) => {
            *current = String::from(arg);
            format!("JOIN {arg}")
        }
        "/part" if !current.is_empty() => format!("PART {}", core::mem::take(current)),
        "/msg" => {
            let (target, msg) = arg.split_once(' ').ok_or(COMMANDS)?;
            if !nick(target) || msg.is_empty() {
                return Err(COMMANDS);
            }
            format!("PRIVMSG {target} :{msg}")
        }
        _ if line.trim_start().starts_with('/') || current.is_empty() => return Err(COMMANDS),
        _ => format!("PRIVMSG {current} :{line}"),
    };
    if wire.len() > 510 {
        return Err("message too long");
    }
    Ok(Action::Send(wire))
}

pub struct Registration<'a> {
    pub ready: bool,
    pub initial: Option<&'a str>,
}

pub fn incoming(raw: &str, registration: &mut Registration<'_>) -> Action {
    let mut line = raw;
    if line.starts_with('@') {
        line = line.split_once(' ').map_or("", |(_, n)| n.trim_start());
    }
    let mut from = "";
    if let Some(rest) = line.strip_prefix(':').and_then(|s| s.split_once(' ')) {
        from = rest.0.split('!').next().unwrap_or("");
        line = rest.1.trim_start();
    }
    let (cmd, args) = line.split_once(' ').unwrap_or((line, ""));
    if cmd.eq_ignore_ascii_case("PING")
        && (1..=505).contains(&args.len())
        && !args.chars().any(char::is_control)
    {
        return Action::Send(format!("PONG {args}"));
    }
    if cmd == "001" {
        registration.ready = true;
        if let Some(chan) = registration.initial.take() {
            return Action::Send(format!("JOIN {chan}"));
        }
    }
    let text = if matches!(cmd, "PRIVMSG" | "NOTICE") {
        let (target, msg) = args.split_once(' ').unwrap_or(("", args));
        format!(
            "[{target}] <{from}> {}",
            msg.strip_prefix(':').unwrap_or(msg)
        )
    } else {
        format!("* {line}")
    };
    Action::Display(clean(&text, 1024))
}
