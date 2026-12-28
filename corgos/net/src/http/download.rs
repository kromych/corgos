//! A single staged file across interrupted requests. Never append a
//! different representation to an accepted prefix. Without a strong ETag,
//! resume only when the caller checks the entire file before publication.
use super::{request_stream, HttpConnector, HttpError, Part, Resource, TlsVerifyMode, TrustStore};
use alloc::string::String;

pub enum Event<'a> {
    Begin { offset: u64, total: Option<u64> },
    Data(&'a [u8]),
}

#[derive(Default)]
pub struct Download {
    bytes: u64,
    total: Option<u64>,
    // A strong tag identifies bytes only within one resource.
    validator: Option<(String, String)>,
    restart: bool,
}

fn strong(tag: &str) -> bool {
    matches!(tag.as_bytes(), [b'"', inner @ .., b'"'] if
        inner.iter().all(|&b| b == b'!' || (0x23..=0x7e).contains(&b)))
}

impl Download {
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Begin always precedes Data. Offset zero requires replacing any
    /// previous prefix. A sink error must abort the entire download.
    #[allow(clippy::too_many_arguments)]
    pub fn attempt(
        &mut self,
        connector: &mut impl HttpConnector,
        url: &str,
        unix_secs: u64,
        store: Option<&TrustStore>,
        verify: TlsVerifyMode,
        check_digest: bool,
        mut sink: impl FnMut(Event<'_>) -> Result<(), HttpError>,
    ) -> Result<u64, HttpError> {
        let resume = !self.restart
            && self.bytes != 0
            && self.total.is_none_or(|len| self.bytes < len)
            && (self.validator.is_some() || check_digest);
        let offset = if resume { self.bytes } else { 0 };
        let validator = self.validator.clone().filter(|_| resume);
        let mut headers = [("If-Range", "")];
        let (target, extra) = match &validator {
            Some((origin, tag)) => {
                headers[0].1 = tag;
                (origin.as_str(), &headers[..])
            }
            None => (url, &headers[..0]),
        };
        let result = request_stream(
            connector,
            target,
            unix_secs,
            store,
            verify,
            offset,
            extra,
            None,
            Resource::Normal,
            |part| match part {
                Part::Headers {
                    resumed,
                    total,
                    url,
                    etag,
                    ..
                } => {
                    let current = etag
                        .filter(|s| strong(s))
                        .map(|s| (String::from(url), String::from(s)));
                    if resumed
                        && (self.total.is_some() && self.total != total
                            || validator.is_some() && validator != current)
                    {
                        return Err(HttpError::BadResponse);
                    }
                    let start = if resumed { offset } else { 0 };
                    sink(Event::Begin {
                        offset: start,
                        total,
                    })?;
                    self.bytes = start;
                    self.total = total;
                    self.validator = current;
                    Ok(())
                }
                Part::Data(bytes) => {
                    sink(Event::Data(bytes))?;
                    self.bytes = self
                        .bytes
                        .checked_add(bytes.len() as u64)
                        .ok_or(HttpError::BadResponse)?;
                    Ok(())
                }
            },
        );
        self.restart = !matches!(result, Err(HttpError::IoError | HttpError::ConnectFailed));
        result.map(|_| self.bytes)
    }
}
