//! Git v2 static pack GETs. A retry only appends to this operation's
//! unpublished file. The pack installer verifies the advertised hash.
use super::{advertise, Error, PackWriter, Result, Transport};
use crate::pack::MAX_DISK_BYTES;
use alloc::{format, string::String, vec::Vec};

const BAD: Error = Error::Invalid("static pack response");
const HEADER_LIMIT: usize = 16 * 1024;
const ATTEMPTS: usize = 3;

/// Validated HTTPS GET. A resume requires both Range and If-Range.
pub struct Request<'a> {
    uri: &'a str,
    resume: Option<(u64, &'a str)>,
}

impl<'a> Request<'a> {
    pub fn uri(&self) -> &'a str {
        self.uri
    }

    pub fn resume(&self) -> Option<(u64, &'a str)> {
        self.resume
    }
}

fn origin(url: &str) -> Result<&str> {
    // Apply the same bounded URL syntax as discovery. In particular,
    // refuse userinfo, queries, fragments and relative path components.
    advertise::discovery_url(url)?;
    let (authority, _) = url
        .strip_prefix("https://")
        .and_then(|s| s.split_once('/'))
        .ok_or(BAD)?;
    Ok(authority)
}

#[derive(Default)]
struct Download {
    size: u64,
    written: u64,
    tag: Option<String>,
}

fn strong(tag: &str) -> bool {
    (2..=256).contains(&tag.len())
        && tag.starts_with('"')
        && tag.ends_with('"')
        && tag.as_bytes()[1..tag.len() - 1]
            .iter()
            .all(|&b| b.is_ascii_graphic() && b != b'"')
}

impl Download {
    fn headers(&mut self, head: &[u8]) -> Result<()> {
        let mut lines = core::str::from_utf8(head).map_err(|_| BAD)?.split("\r\n");
        let mut status = lines.next().ok_or(BAD)?.split(' ');
        if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
            return Err(BAD);
        }
        let code = status
            .next()
            .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
            .ok_or(BAD)?
            .parse::<u16>()
            .map_err(|_| BAD)?;
        if !matches!(code, 200 | 206) {
            return Err(Error::HttpStatus(code));
        }
        let (mut size, mut tag, mut range) = (None, None, None);
        for line in lines {
            let (key, val) = line.split_once(':').ok_or(BAD)?;
            if key.is_empty() || key.bytes().any(|b| !b.is_ascii_graphic()) {
                return Err(BAD);
            }
            let val = val.trim_matches([' ', '\t']);
            if key.eq_ignore_ascii_case("Content-Length") {
                if size.is_some() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(BAD);
                }
                size = Some(val.parse::<u64>().map_err(|_| BAD)?);
            } else if key.eq_ignore_ascii_case("ETag") {
                if tag.replace(val).is_some() {
                    return Err(BAD);
                }
            } else if key.eq_ignore_ascii_case("Content-Range") {
                if range.replace(val).is_some() {
                    return Err(BAD);
                }
            } else if key.eq_ignore_ascii_case("Transfer-Encoding")
                || (key.eq_ignore_ascii_case("Content-Encoding")
                    && !val.eq_ignore_ascii_case("identity"))
            {
                return Err(BAD);
            }
        }
        // A fixed size bounds every write and disambiguates a short body.
        let length = size.ok_or(BAD)?;
        if self.written == 0 {
            if code != 200 || range.is_some() || length < 32 {
                return Err(BAD);
            }
            if length > MAX_DISK_BYTES {
                return Err(Error::TooLarge);
            }
            self.size = length;
            self.tag = tag.filter(|s| strong(s)).map(String::from);
        } else {
            let expected = format!("bytes {}-{}/{}", self.written, self.size - 1, self.size);
            if code != 206
                || tag != self.tag.as_deref()
                || range != Some(expected.as_str())
                || length != self.size - self.written
            {
                return Err(BAD);
            }
        }
        Ok(())
    }

    fn attempt(
        &mut self,
        uri: &str,
        peer: &mut impl Transport,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        let mut header = Vec::new();
        let mut ready = false;
        // Keep the old validator borrowed by the request separate from
        // mutable state while consuming data on the same call stack.
        let validator = self.tag.clone();
        let request = Request {
            uri,
            resume: validator.as_deref().map(|tag| (self.written, tag)),
        };
        peer.download_pack(request, &mut |mut chunk| {
            if !ready {
                while let Some((&byte, rest)) = chunk.split_first() {
                    if header.len() == HEADER_LIMIT {
                        return Err(BAD);
                    }
                    header.push(byte);
                    chunk = rest;
                    if header.ends_with(b"\r\n\r\n") {
                        self.headers(&header[..header.len() - 4])?;
                        ready = true;
                        break;
                    }
                }
            }
            if !chunk.is_empty() {
                if chunk.len() as u64 > self.size - self.written {
                    return Err(BAD);
                }
                write(chunk).map_err(|e| e.during("writing the static pack"))?;
                self.written += chunk.len() as u64;
            }
            Ok(())
        })?;
        if !ready {
            return Err(BAD);
        }
        if self.written != self.size {
            return Err(Error::Io);
        }
        Ok(())
    }
}

/// Only an interrupted, partially received response with a strong ETag
/// qualifies for a retry. Reject a full 200 on resume before writing it.
pub fn download(
    repo_url: &str,
    uri: &str,
    peer: &mut impl Transport,
    write: &mut PackWriter<'_>,
) -> Result<()> {
    if !peer.packfile_uris() || !origin(repo_url)?.eq_ignore_ascii_case(origin(uri)?) {
        return Err(Error::Unsupported("static pack origin"));
    }
    let mut transfer = Download::default();
    for _ in 0..ATTEMPTS {
        let start = transfer.written;
        match transfer.attempt(uri, peer, write) {
            Err(Error::Io)
                if transfer.tag.is_some()
                    && transfer.written > start
                    && transfer.written < transfer.size =>
            {}
            result => return result.map_err(|e| e.during("downloading the static pack")),
        }
    }
    Err(Error::IoDuring("downloading the static pack"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const BASE: &str = "https://mirror.example:8000/repo";
    const URI: &str = "https://mirror.example:8000/pack-abc.pack";

    struct Peer {
        replies: Vec<String>,
        requests: Vec<Option<(u64, String)>>,
    }

    impl Peer {
        fn new(replies: Vec<String>) -> Self {
            Self {
                replies,
                requests: Vec::new(),
            }
        }
    }

    impl Transport for Peer {
        fn advertise(&mut self, _: &str, _: &str) -> Result<Vec<u8>> {
            unreachable!()
        }

        fn exchange(&mut self, _: &str, _: &str, _: &[u8], _: usize) -> Result<Vec<u8>> {
            unreachable!()
        }

        fn packfile_uris(&self) -> bool {
            true
        }

        fn download_pack(
            &mut self,
            request: Request<'_>,
            write: &mut PackWriter<'_>,
        ) -> Result<()> {
            assert_eq!(request.uri(), URI);
            self.requests
                .push(request.resume().map(|(off, tag)| (off, tag.into())));
            let bytes = self.replies.remove(0);
            for part in bytes.as_bytes().chunks(3) {
                write(part)?;
            }
            Ok(())
        }
    }

    fn first() -> String {
        "HTTP/1.1 200 OK\r\nContent-Length: 32\r\nETag: \"a\"\r\n\r\n12345678".into()
    }

    fn resume() -> String {
        format!("HTTP/1.1 206 Partial Content\r\nContent-Length: 24\r\nContent-Range: bytes 8-31/32\r\nETag: \"a\"\r\n\r\n{}", "b".repeat(24))
    }

    #[test]
    fn resumes_only_a_verified_range() {
        let mut peer = Peer::new(vec![first(), resume()]);
        let bytes =
            super::super::collect_response(32, |write| download(BASE, URI, &mut peer, write))
                .unwrap();
        assert_eq!(bytes, format!("12345678{}", "b".repeat(24)).as_bytes());
        assert_eq!(peer.requests, [None, Some((8, "\"a\"".into()))]);
        for invalid in [
            first(),
            resume().replace("206", "200"),
            resume().replace("8-31", "7-31"),
            resume().replace("31/32", "30/32"),
            resume().replace("31/32", "31/33"),
            resume().replace("24", "23"),
            resume().replace("\"a\"", "\"z\""),
            resume().replace("ETag:", "ETag: \"a\"\r\nETag:"),
            resume().replace("ETag:", "Content-Encoding: gzip\r\nETag:"),
        ] {
            let mut peer = Peer::new(vec![first(), invalid]);
            let mut written = Vec::new();
            assert_eq!(
                download(BASE, URI, &mut peer, &mut |bytes| {
                    written.extend_from_slice(bytes);
                    Ok(())
                }),
                Err(BAD)
            );
            assert_eq!(written, b"12345678");
        }
    }

    #[test]
    fn retries_are_bounded_and_require_a_strong_validator() {
        for response in [
            first().replace("\"a\"", "W/\"a\""),
            first().replace("ETag", "Date"),
            first().replace("\"a\"", "\"a\" extra"),
        ] {
            let mut peer = Peer::new(vec![response]);
            assert!(download(BASE, URI, &mut peer, &mut |_| Ok(())).is_err());
            assert_eq!(peer.requests.len(), 1);
        }

        let part = resume().replace(&"b".repeat(24), "bb");
        let next = part.replace("8-31", "10-31").replace("24", "22");
        let mut peer = Peer::new(vec![first(), part, next]);
        assert!(download(BASE, URI, &mut peer, &mut |_| Ok(())).is_err());
        assert_eq!(peer.requests.len(), ATTEMPTS);
    }

    #[test]
    fn never_retry_local_failures_or_follow_an_external_uri() {
        let mut peer = Peer::new(vec![first()]);
        let mut accepted = false;
        let result = download(BASE, URI, &mut peer, &mut |_| {
            if accepted {
                return Err(Error::Io);
            }
            accepted = true;
            Ok(())
        });
        assert_eq!(result, Err(Error::IoDuring("writing the static pack")));
        for uri in [
            "http://mirror.example:8000/a",
            "https://user@mirror.example:8000/a",
            "https://mirror.example/a",
            "https://mirror.example:8000.evil/a",
            "https://mirror.example:8000/path?key=value",
            "https://mirror.example:8000/../a",
        ] {
            assert!(download(BASE, uri, &mut peer, &mut |_| Ok(())).is_err());
        }
        assert_eq!(peer.requests.len(), 1);
    }
}
