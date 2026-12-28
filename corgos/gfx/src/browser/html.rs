//! Small, non-recursive HTML reader. No scripting, subresources or file URLs.
//! Both displays use the same printable, fixed-width text and link positions.
use super::{Link, Page, MAX_URL};
use alloc::{format, string::String};

const MAX_TEXT: usize = 128 * 1024;
const MAX_LINKS: usize = 256;

fn ad_link(url: &str, attrs: &str) -> bool {
    // Only match the parsed hostname (or its subdomains). A path, query
    // string or a site like notdoubleclick.net cannot match a suffix here.
    let host = url.strip_prefix("https://").unwrap_or_default()
        .split(['/', ':']).next().unwrap_or_default().trim_end_matches('.');
    const HOSTS: &[&str] = &[
        "doubleclick.net", "googlesyndication.com", "googleadservices.com",
        "amazon-adsystem.com", "adnxs.com", "adsrvr.org", "taboola.com", "outbrain.com",
    ];
    HOSTS.iter().any(|domain| {
        let n = host.len().saturating_sub(domain.len());
        (n == 0 || host.as_bytes()[n - 1] == b'.') && host[n..].eq_ignore_ascii_case(domain)
    }) || attr(attrs, "rel").is_some_and(|rel| {
        rel.split_ascii_whitespace().any(|s| s.eq_ignore_ascii_case("sponsored"))
    })
}

/// Resolve both links and redirect targets under the same HTTPS-only policy.
pub fn resolve(base: &str, href: &str) -> Option<String> {
    let href = href.split('#').next()?.trim();
    if href.is_empty()
        || href.len() > MAX_URL
        || href.bytes().any(|b| !b.is_ascii_graphic() || b == b'\\')
    {
        return None;
    }
    let url = if href.starts_with("https://") {
        String::from(href)
    } else if href.starts_with("//") {
        format!("https:{href}")
    } else {
        // A file opened from the command line has no remote base. Never
        // interpret local paths, javascript: or mailto: as website links.
        if href.split(['/', '?']).next()?.contains(':') {
            return None;
        }
        let path = base.split('?').next()?;
        let (host, name) = path.strip_prefix("https://")?.split_once('/')?;
        if href.starts_with('/') {
            format!("https://{host}{href}")
        } else if href.starts_with('?') {
            format!("{path}{href}")
        } else {
            let dir = name
                .rsplit_once('/')
                .map_or("", |(dir, _)| &name[..dir.len() + 1]);
            format!("https://{host}/{dir}{href}")
        }
    };
    let rest = url.strip_prefix("https://")?;
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..split];
    let host = match authority.split_once(':') {
        Some((host, port))
            if port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().ok()? != 0 =>
        {
            host
        }
        Some(_) => return None,
        None => authority,
    };
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return None;
    }
    let tail = &rest[split..];
    let query = tail.find('?').unwrap_or(tail.len());
    let path = &tail[..query];
    let mut parts = alloc::vec::Vec::new();
    for part in path.split('/').skip(1) {
        match part {
            "." => (),
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    if path.ends_with("/.") || path.ends_with("/..") {
        parts.push("");
    }
    let result = format!("https://{authority}/{}{}", parts.join("/"), &tail[query..]);
    (result.len() <= MAX_URL).then_some(result)
}

fn entity(name: &str) -> Option<char> {
    Some(match name {
        "amp" => '&',
        "quot" => '"',
        "lt" => '<',
        "gt" => '>',
        "apos" | "rsquo" | "lsquo" => '\'',
        "ldquo" | "rdquo" => '"',
        "nbsp" => ' ',
        "mdash" | "ndash" => '-',
        "hellip" => '…',
        _ => {
            let n = name.strip_prefix('#')?;
            let value = if let Some(hex) = n.strip_prefix(['x', 'X']) {
                u32::from_str_radix(hex, 16).ok()?
            } else {
                n.parse().ok()?
            };
            char::from_u32(value)?
        }
    })
}

fn decode(input: &str) -> impl Iterator<Item = char> + '_ {
    let mut chars = input.chars();
    core::iter::from_fn(move || {
        let c = chars.next()?;
        if c == '&' {
            let rest = chars.as_str();
            if let Some(i) = rest.bytes().take(12).position(|b| b == b';') {
                if let Some(value) = entity(&rest[..i]) {
                    chars = rest[i + 1..].chars();
                    return Some(value);
                }
            }
        }
        Some(c)
    })
}

fn text(out: &mut String, raw: &str, pre: bool) {
    for c in decode(raw) {
        if out.len() >= MAX_TEXT {
            break;
        }
        match c {
            '\n' if pre => out.push('\n'),
            ' ' | '\t' if pre => out.push(' '),
            c if c.is_whitespace() || c.is_control() => {
                if !out.is_empty() && !out.ends_with([' ', '\n']) {
                    out.push(' ');
                }
            }
            '‘' | '’' => out.push('\''),
            '“' | '”' => out.push('"'),
            '—' | '–' => out.push('-'),
            '…' => out.push_str("..."),
            c if c.is_ascii_graphic() => out.push(c),
            _ => out.push('?'),
        }
    }
}

fn attr<'a>(mut s: &'a str, key: &str) -> Option<&'a str> {
    while !s.is_empty() {
        s = s.trim_start();
        let i = s
            .find(|c: char| c.is_ascii_whitespace() || c == '=')
            .unwrap_or(s.len());
        let name = &s[..i];
        s = s[i..].trim_start();
        if !s.starts_with('=') {
            continue;
        }
        s = s[1..].trim_start();
        let value;
        if let Some(quote @ ('"' | '\'')) = s.chars().next() {
            (value, s) = s[1..].split_once(quote)?;
        } else {
            let end = s.find(char::is_whitespace).unwrap_or(s.len());
            (value, s) = s.split_at(end);
        }
        if name.eq_ignore_ascii_case(key) {
            return Some(value);
        }
    }
    None
}

fn tag_end(s: &str) -> Option<usize> {
    let mut quote = None;
    for (i, byte) in s.bytes().enumerate() {
        match (quote, byte) {
            (None, b'>') => return Some(i),
            (None, b'"' | b'\'') => quote = Some(byte),
            (Some(b), c) if b == c => quote = None,
            _ => (),
        }
    }
    None
}

impl Page {
    fn newline(&mut self) {
        if !self.text.is_empty() && !self.text.ends_with('\n') {
            self.text.push('\n');
        }
    }

    fn end_link(&mut self) {
        if let Some(link) = self.links.last_mut().filter(|l| l.end == 0) {
            link.end = self.text.len();
        }
    }

    fn tag(&mut self, name: &str, attrs: &str, open: bool) {
        match name {
            "a" => {
                self.end_link();
                if open && self.links.len() < MAX_LINKS {
                    if let Some(target) = attr(attrs, "href")
                        .filter(|v| v.len() <= MAX_URL)
                        .and_then(|v| resolve(&self.url, &decode(v).collect::<String>()))
                    {
                        if !self.show_ads && ad_link(&target, attrs) {
                            self.filtered += 1;
                            return;
                        }
                        self.links.push(Link {
                            start: self.text.len(),
                            end: 0,
                            target,
                        });
                        self.text.push_str(&format!("[{}] ", self.links.len()));
                    }
                }
            }
            "img" if open => {
                if let Some(alt) = attr(attrs, "alt") {
                    text(&mut self.text, alt, false);
                }
            }
            "li" if open => {
                self.newline();
                self.text.push_str("* ");
            }
            "td" | "th" if !open => text(&mut self.text, " ", false),
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                self.newline();
                if open {
                    self.text.push_str("# ");
                }
            }
            "br" if !self.text.ends_with("\n\n") => self.text.push('\n'),
            "hr" | "p" | "pre" | "div" | "section" | "article" | "main" | "nav" | "blockquote"
            | "tr" | "ul" | "ol" | "header" | "footer" | "dt" | "dd" => self.newline(),
            _ => (),
        }
    }

    pub(super) fn parse(url: String, html: &str) -> Self {
        let mut page = Self::render(url, html, false);
        // Keep only bounded text and link positions. No retained HTML,
        // network request or re-parsing when toggling cached pages.
        if page.filtered != 0 {
            let all = Self::render(page.url.clone(), html, true);
            page.alternate = Some((all.text, all.links));
        }
        page
    }

    fn render(url: String, mut html: &str, show_ads: bool) -> Self {
        let mut page = Self {
            url,
            show_ads,
            ..Self::default()
        };
        let mut pre = false;
        while !html.is_empty() && page.text.len() < MAX_TEXT {
            let at = html.find('<').unwrap_or(html.len());
            text(&mut page.text, &html[..at], pre);
            let Some(tail) = html[at..].strip_prefix('<') else {
                break;
            };
            if let Some(comment) = tail.strip_prefix("!--") {
                let Some((_, rest)) = comment.split_once("-->") else {
                    break;
                };
                html = rest;
                continue;
            }
            if !tail.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'))
            {
                page.text.push('<');
                html = tail;
                continue;
            }
            let Some(end) = tag_end(tail) else { break };
            html = &tail[end + 1..];
            let raw = &tail[..end];
            let open = !raw.starts_with('/');
            let tag = raw.trim_start_matches('/');
            let n = tag
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                .unwrap_or(tag.len());
            if n > 16 {
                continue;
            }
            let name = tag[..n].to_ascii_lowercase();
            if open
                && matches!(
                    name.as_str(),
                    "script" | "style" | "template" | "svg" | "title"
                )
            {
                // Scan raw content once, including '<' and quotes in scripts.
                let close = format!("</{name}>");
                let Some(end) = html
                    .as_bytes()
                    .windows(close.len())
                    .position(|s| s.eq_ignore_ascii_case(close.as_bytes()))
                else {
                    break;
                };
                if name == "title" && page.title.is_empty() {
                    text(&mut page.title, &html[..end], false);
                    page.title.truncate(160);
                }
                html = &html[end + close.len()..];
                continue;
            }
            if name == "pre" {
                pre = open;
            }
            page.tag(&name, &tag[n..], open);
        }
        page.end_link();
        if page.text.len() >= MAX_TEXT {
            page.text.push_str("\n[Text truncated]");
        }
        if page.text.is_empty() {
            page.text.push_str("(No readable text)");
        }
        page
    }
}
