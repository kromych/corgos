//! Shared Sniff document, navigation and fixed-width layout. Fetching is
//! handled by the application so the compositor never waits for a server.
mod html;
pub use html::resolve;

use alloc::{format, string::String, vec::Vec};
use core::ops::Range;

pub const MAX_URL: usize = 1024;
pub const MAX_BODY: usize = 2 * 1024 * 1024;
const HISTORY: usize = 4;
const HOME: &str = "<title>Start page</title><h1>Sniff</h1>
<p>Read the text of a web page. Press g to type an HTTPS address.</p>
<br><h2>Start here</h2>
<p><a href='https://example.org/'>Example Domain</a></p>
<p><a href='https://news.ycombinator.com/'>Hacker News</a></p>
<p><a href='https://rust-lang.org/'>Rust</a></p>
<br><h2>Navigation</h2>
<p>Tab selects the next link. Press Enter to follow it or b to go back.</p>
<p>Use the arrows to scroll and Space for the next page. Press q to close.</p>";

struct Link {
    target: String,
    start: usize,
    end: usize,
}

#[derive(Default)]
struct Page {
    url: String,
    title: String,
    text: String,
    links: Vec<Link>,
    alternate: Option<(String, Vec<Link>)>,
    filtered: usize,
    show_ads: bool,
    scroll: usize,
    selected: Option<usize>,
}

impl Page {
    fn show_ads(&mut self, show: bool) {
        if self.show_ads != show {
            self.show_ads = show;
            if let Some((text, links)) = self.alternate.as_mut() {
                core::mem::swap(text, &mut self.text);
                core::mem::swap(links, &mut self.links);
                self.selected = None;
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ink {
    Body,
    Heading,
    Link,
    Selected,
}

pub struct Browser {
    page: Page,
    back: Vec<Page>,
    lines: Vec<Range<usize>>,
    width: usize,
    height: usize,
    pub(crate) address: Option<String>,
    pending: Option<String>,
    mobile: bool,
    error: Option<&'static str>,
}

impl Default for Browser {
    fn default() -> Self {
        Self::home()
    }
}

impl Browser {
    pub fn home() -> Self {
        Self::new(String::new(), HOME)
    }

    pub fn new(url: String, html: &str) -> Self {
        let mut browser = Self {
            page: Page::parse(html::resolve("", &url).unwrap_or_default(), html),
            back: Vec::new(),
            lines: Vec::new(),
            width: 0,
            height: 0,
            address: None,
            pending: None,
            mobile: false,
            error: None,
        };
        browser.resize(78, 21);
        browser
    }

    pub fn url(&self) -> &str {
        &self.page.url
    }

    pub fn title(&self) -> &str {
        &self.page.title
    }

    pub fn text(&self) -> &str {
        &self.page.text
    }

    pub fn links(&self) -> impl Iterator<Item = &str> {
        self.page.links.iter().map(|link| link.target.as_str())
    }

    pub fn error(&self) -> Option<&'static str> {
        self.error
    }

    pub fn address(&self) -> Option<&str> {
        self.address.as_deref()
    }

    pub fn pending(&self) -> Option<&str> {
        self.pending.as_deref()
    }

    pub fn mobile(&self) -> bool {
        self.mobile
    }

    pub fn set_mobile(&mut self, mobile: bool) {
        self.mobile = mobile;
    }

    pub fn show_ads(&mut self, show: bool) {
        self.page.show_ads(show);
        self.wrap();
    }

    pub fn status(&self) -> &str {
        if self.pending.is_some() {
            "Loading...   Esc to cancel"
        } else if let Some(err) = self.error {
            err
        } else if self.address.is_some() {
            "Enter to open   Esc to cancel"
        } else if let Some(i) = self.page.selected {
            &self.page.links[i].target
        } else if self.page.show_ads {
            "a Hide ad links   g Open   Tab Links   b Back   m Mobile   q Quit"
        } else if self.page.filtered != 0 {
            "a Show ad links   g Open   Tab Links   b Back   m Mobile   q Quit"
        } else {
            "g Open   Tab Links   Enter Follow   b Back   m Mobile   q Quit"
        }
    }

    pub fn position(&self) -> (usize, usize) {
        (self.page.scroll + 1, self.lines.len())
    }

    pub fn navigate(&mut self, target: &str) -> Result<(), &'static str> {
        let url = html::resolve("", target).ok_or("Expected an HTTPS address")?;
        self.error = None;
        self.address = None;
        self.pending = Some(url);
        Ok(())
    }

    pub fn complete(&mut self, result: Result<(String, String), &'static str>) {
        if self.pending.take().is_none() {
            return;
        }
        match result {
            Ok((url, body)) => {
                let Some(valid) = html::resolve("", &url) else {
                    self.error = Some("Invalid page address");
                    return;
                };
                let mut page = Page::parse(valid, &body);
                page.show_ads(self.page.show_ads);
                if self.back.len() == HISTORY {
                    self.back.remove(0);
                }
                self.back.push(core::mem::replace(&mut self.page, page));
                self.wrap();
            }
            Err(error) => self.error = Some(error),
        }
    }

    pub fn resize(&mut self, width: usize, height: usize) {
        let width = width.max(1);
        self.height = height.max(1);
        if self.width != width {
            let at = self.lines.get(self.page.scroll).map_or(0, |r| r.start);
            self.width = width;
            self.wrap();
            self.page.scroll = self
                .lines
                .partition_point(|line| line.start <= at)
                .saturating_sub(1);
        }
        self.clamp();
    }

    fn wrap(&mut self) {
        self.lines.clear();
        let text = &self.page.text;
        let mut offset = 0;
        for line in text.split_terminator('\n') {
            let mut start = offset;
            offset += line.len() + 1;
            let end = offset - 1;
            while end - start > self.width {
                let limit = start + self.width;
                let split = text[start..=limit].rfind(' ').filter(|&i| i != 0);
                let stop = split.map_or(limit, |i| start + i);
                self.lines.push(start..stop);
                start = stop + usize::from(split.is_some());
            }
            if start < end || line.is_empty() {
                self.lines.push(start..end);
            }
        }
        self.clamp();
    }

    fn clamp(&mut self) {
        self.page.scroll = self
            .page
            .scroll
            .min(self.lines.len().saturating_sub(self.height));
    }

    /// Emit independently styled spans. All column offsets refer to the same
    /// printable ASCII stream used for hit testing and terminal damage.
    pub fn row(&self, y: usize, mut emit: impl FnMut(&str, Ink)) {
        let Some(line) = self.lines.get(self.page.scroll.saturating_add(y)) else {
            return;
        };
        let links = &self.page.links;
        let mut start = line.start;
        let mut i = links.partition_point(|link| link.end <= start);
        let body = if self.page.text[line.clone()].starts_with("# ") {
            Ink::Heading
        } else {
            Ink::Body
        };
        while let Some(link) = links.get(i).filter(|link| link.start < line.end) {
            if start < link.start {
                emit(&self.page.text[start..link.start], body);
            }
            let end = link.end.min(line.end);
            let ink = if Some(i) == self.page.selected {
                Ink::Selected
            } else {
                Ink::Link
            };
            emit(&self.page.text[start.max(link.start)..end], ink);
            start = end;
            i += 1;
        }
        if start < line.end {
            emit(&self.page.text[start..line.end], body);
        }
    }

    pub fn click(&mut self, x: usize, y: usize) {
        if self.pending.is_some() || self.address.is_some() {
            return;
        }
        if let Some(line) = self.lines.get(self.page.scroll.saturating_add(y)) {
            let at = line.start.saturating_add(x);
            if at < line.end {
                if let Some(link) = self
                    .page
                    .links
                    .iter()
                    .find(|l| (l.start..l.end).contains(&at))
                {
                    self.error = None;
                    self.pending = Some(link.target.clone());
                }
            }
        }
    }

    fn select(&mut self, forward: bool) {
        let links = &self.page.links;
        if links.is_empty() {
            return;
        }
        let top = self.lines[self.page.scroll].start;
        let first = links.partition_point(|l| l.end <= top);
        let n = links.len();
        let i = match (self.page.selected, forward) {
            (Some(i), true) => (i + 1) % n,
            (None, true) => first % n,
            (index, false) => (index.unwrap_or(first) + n - 1) % n,
        };
        self.page.selected = Some(i);
        let row = self
            .lines
            .partition_point(|line| line.end <= links[i].start);
        if row < self.page.scroll || row >= self.page.scroll.saturating_add(self.height) {
            self.page.scroll = row.saturating_sub(self.height / 3);
            self.clamp();
        }
    }

    pub fn scroll(&mut self, delta: isize) {
        self.page.scroll = self.page.scroll.saturating_add_signed(delta);
        self.page.selected = None;
        self.clamp();
    }

    /// Return true when the caller should close the viewer.
    pub fn key(&mut self, key: u8) -> bool {
        self.error = None;
        if self.pending.is_some() {
            if key == 27 {
                self.pending = None;
            }
            return key == b'q';
        }
        if let Some(address) = self.address.as_mut() {
            match key {
                27 => self.address = None,
                8 | 127 => {
                    address.pop();
                }
                21 => address.clear(),
                b'\r' | b'\n' => {
                    let target = if address.contains("://") {
                        address.clone()
                    } else {
                        format!("https://{address}")
                    };
                    self.error = self.navigate(&target).err();
                }
                b'!'..=b'~' if address.len() < MAX_URL => address.push(key as char),
                _ => (),
            }
            return false;
        }
        match key {
            b'q' | 27 => return true,
            b'g' => self.address = Some(String::new()),
            b'b' | 8 | 127 => {
                if let Some(mut previous) = self.back.pop() {
                    previous.show_ads(self.page.show_ads);
                    self.page = previous;
                    self.wrap();
                }
            }
            b'r' if !self.page.url.is_empty() => self.pending = Some(self.page.url.clone()),
            b'a' => self.show_ads(!self.page.show_ads),
            b'm' => {
                self.mobile = !self.mobile;
                if !self.page.url.is_empty() {
                    self.pending = Some(self.page.url.clone());
                }
            }
            b'j' => self.scroll(1),
            b'k' => self.scroll(-1),
            b' ' => self.scroll(self.height.saturating_sub(1).max(1) as isize),
            b'u' => self.scroll(-(self.height.saturating_sub(1).max(1) as isize)),
            b't' => self.scroll(isize::MIN),
            b'G' => self.scroll(isize::MAX),
            b'\t' | b'n' => self.select(true),
            b'p' => self.select(false),
            b'\n' | b'\r' => {
                if self.page.selected.is_none() {
                    self.select(true);
                } else if let Some(i) = self.page.selected {
                    self.pending = Some(self.page.links[i].target.clone());
                }
            }
            _ => (),
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const BASE: &str = "https://example.test:443/a/b/index.html?old";

    #[test]
    fn html_is_inert_and_terminal_safe() {
        let page = Browser::new(
            BASE.into(),
            r#"<TITLE>Test &amp; View</title>
            <sCript>if (a < b) send('not text')</SCRIPT><!-- hidden -->
            <h1>Hello &lt;world&gt;</h1><style>not text</style>
            <p><A title='a > b' HREF="../help?x=a&amp;y=b">go <b>there</b></a></p>
            <img src="ignore" alt="Image text"><a href=javascript:void(0)>blocked</a>
            <a href='file:///secret'>local</a><a href="https://user:pw@bad/">bad</a>
            <li>&#x1b;[2J&#7;&#10;&#x202e;</li>"#,
        );
        assert_eq!(page.title(), "Test & View");
        assert!(page
            .text()
            .contains("# Hello <world>\n[1] go there\nImage text"));
        assert!(!page.text().contains("not text") && !page.text().contains("hidden"));
        assert!(page
            .text()
            .bytes()
            .all(|b| b == b'\n' || (32..=126).contains(&b)));
        assert_eq!(
            page.links().collect::<Vec<_>>(),
            ["https://example.test:443/a/help?x=a&y=b"]
        );
    }

    #[test]
    fn relative_links_follow_the_final_url_only() {
        for (href, target) in [
            ("../a", "https://example.test:443/a/a"),
            ("../../../../a/./", "https://example.test:443/a/"),
            ("//other.test/test", "https://other.test/test"),
            (
                "?q=hello",
                "https://example.test:443/a/b/index.html?q=hello",
            ),
            ("/one#top", "https://example.test:443/one"),
            ("https://example.test?q=x", "https://example.test/?q=x"),
        ] {
            assert_eq!(html::resolve(BASE, href).as_deref(), Some(target));
        }
        for href in [
            "http://other.test",
            "file:/x",
            "data:x",
            "#only",
            "https://user@site/x",
            "a\nb",
            "https://bad:0/x",
        ] {
            assert!(html::resolve(BASE, href).is_none(), "{href}");
        }
        assert!(html::resolve("", "../local").is_none());
    }

    #[test]
    fn views_and_history_share_wrapped_links() {
        let mut b = Browser::new(
            BASE.into(),
            "<p>top<p>middle<p><a href='/x'>a long word</a>",
        );
        b.resize(7, 2);
        b.key(b'\t');
        assert_eq!(b.status(), "https://example.test:443/x");
        let before = b.position();
        let mut styled = String::new();
        b.row(0, |text, ink| {
            assert_eq!(ink, Ink::Selected);
            styled.push_str(text);
        });
        assert!(styled.starts_with("[1]"));
        b.click(2, 0);
        assert_eq!(b.pending(), Some("https://example.test:443/x"));
        b.complete(Ok((
            "https://other.test/a/".into(),
            "<a href=b>B</a>".into(),
        )));
        assert_eq!(b.links().next(), Some("https://other.test/a/b"));
        b.key(b'b');
        assert_eq!(b.position(), before);
        b.key(b'\n');
        b.key(27);
        b.complete(Ok(("https://bad/".into(), "stale".into())));
        assert_eq!(b.url(), BASE);
    }

    #[test]
    fn ad_filter_keeps_links_numbered_and_reversible_offline() {
        let mut b = Browser::new(BASE.into(), r#"
            <a href="//Click.DoubleClick.Net.:443/ad">Offer</a>
            <a href="/deal" rel="nofollow SPONSORED">Sponsor</a>
            <p><a href="https://notdoubleclick.net/news">Read</a></p>
            <a href="/about?host=doubleclick.net">About</a>"#);
        assert_eq!(b.links().count(), 2);
        assert!(b.text().contains("[1] Read") && b.text().contains("[2] About"));
        b.key(b'\t');
        assert_eq!(b.status(), "https://notdoubleclick.net/news");
        b.key(b'a');
        assert!(b.pending().is_none() && b.status().contains("Hide ad links"));
        assert_eq!(b.links().count(), 4);
        assert!(b.text().contains("[3] Read"));
        b.key(b'a');
        b.click(1, 1);
        assert_eq!(b.pending(), Some("https://notdoubleclick.net/news"));
        b.complete(Ok(("https://notdoubleclick.net/news".into(), "News".into())));
        b.key(b'a');
        b.key(b'b');
        assert_eq!(b.links().count(), 4);
        assert!(b.pending().is_none());
    }

    #[test]
    fn mobile_preference_only_reloads_remote_pages() {
        let mut b = Browser::home();
        b.key(b'm');
        assert!(b.mobile() && b.pending().is_none());
        b.navigate(BASE).unwrap();
        b.key(b'm');
        assert!(b.mobile());
        b.complete(Ok((BASE.into(), "mobile".into())));
        b.key(b'm');
        assert!(!b.mobile());
        assert_eq!(b.pending(), Some(BASE));
    }

    #[test]
    fn address_entry_errors_and_limits_are_bounded() {
        let mut b = Browser::home();
        for key in b"gsite.example\r" {
            b.key(*key);
        }
        assert_eq!(b.pending(), Some("https://site.example/"));
        b.complete(Err("offline"));
        assert_eq!(b.status(), "offline");
        assert_eq!(b.title(), "Start page");
        let html = "<a href='/a'>Link</a>".repeat(300) + &"z".repeat(140000);
        let mut page = Browser::new(BASE.into(), &html);
        assert_eq!(page.links().count(), 256);
        assert!(page.text().ends_with("[Text truncated]"));
        for width in [1, 72, 7, 0] {
            page.resize(width, 4);
            page.key(b'G');
            for row in 0..4 {
                let mut chars = 0;
                page.row(row, |s, _| chars += s.len());
                assert!(chars <= width.max(1));
            }
        }
    }
}
