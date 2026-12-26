//! Terminal-safe single-line output and strict server names for network clients.
use alloc::string::String;

pub fn clean(input: &str, limit: usize) -> String {
    let mut out = String::new();
    let mut space = false;
    for c in input.chars().take(limit) {
        if c.is_whitespace() {
            space = !out.is_empty();
        } else if !c.is_control()
            && !matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        {
            if space {
                out.push(' ');
            }
            space = false;
            out.push(c);
        }
    }
    out
}

pub fn server(authority: &str, default: u16) -> Result<(&str, u16), &'static str> {
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) if port.bytes().all(|c| c.is_ascii_digit()) => {
            (host, port.parse().map_err(|_| "invalid port")?)
        }
        Some(_) => return Err("invalid port"),
        None => (authority, default),
    };
    if port == 0
        || host.len() > 253
        || host.split('.').any(|part| {
            part.is_empty()
                || part.len() > 63
                || part.starts_with('-')
                || part.ends_with('-')
                || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("expected a hostname with optional :port");
    }
    Ok((host, port))
}
