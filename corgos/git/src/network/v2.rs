//! Stateless Git v2 discovery, clones, promised blobs and deepening.
//! Ordinary incremental transfers use v0 with an explicit ACK.
mod response;

use super::{
    advertise::{self, Advertisement, MAX_ADVERTISEMENT},
    collect_response,
    fetch::Selection,
    packet, static_pack, CloneOptions, Transport, UPLOAD,
};
use crate::{refs, text, Error, Kind, Oid, PackWriter, Result};
use alloc::{collections::BTreeSet, format, string::String, vec::Vec};

const BAD: Error = Error::Invalid("Git protocol v2 response");

#[derive(Clone, Copy, Default)]
pub(super) struct Features {
    shallow: bool,
    filter: bool,
    uris: bool,
    sideband_all: bool,
}

impl Features {
    pub(super) fn check(self, options: &CloneOptions) -> Result<()> {
        if options.depth.is_some() && !self.shallow {
            return Err(Error::Unsupported("server does not support shallow clones"));
        }
        if options.blobs_omitted && !self.filter {
            return Err(Error::Unsupported("server does not support filtering"));
        }
        Ok(())
    }
}

fn line(raw: &[u8]) -> Result<&str> {
    let value = text(raw.strip_suffix(b"\n").unwrap_or(raw))?;
    if value.is_empty() || value.bytes().any(|b| b.is_ascii_control()) {
        return Err(BAD);
    }
    Ok(value)
}

fn oid(raw: &str) -> Result<Oid> {
    let id = raw.parse::<Oid>()?;
    if id.0 == [0; 20] {
        return Err(BAD);
    }
    Ok(id)
}

pub(super) fn discover(peer: &mut impl Transport, url: &str) -> Result<Features> {
    peer.protocol_v2(true);
    let bytes = super::discover(peer, url, UPLOAD, None);
    peer.protocol_v2(false);
    capabilities(&bytes?)?.ok_or(Error::Unsupported("fetch requires Git protocol v2"))
}

pub(super) fn capabilities(mut bytes: &[u8]) -> Result<Option<Features>> {
    if bytes.len() > MAX_ADVERTISEMENT {
        return Err(Error::TooLarge);
    }
    // Some smart HTTP servers keep the v0 service prelude even when
    // advertising protocol v2. A stateless upload-pack starts at version 2.
    let mut version = advertise::packet(&mut bytes)?;
    if version == Some(b"# service=git-upload-pack\n") {
        if advertise::packet(&mut bytes)?.is_some() {
            return Err(BAD);
        }
        version = advertise::packet(&mut bytes)?;
    }
    if version != Some(b"version 2\n") {
        return Ok(None);
    }
    let mut features = Features::default();
    let mut commands = BTreeSet::new();
    while let Some(raw) = advertise::packet(&mut bytes)? {
        let entry = line(raw)?;
        let (key, value) = entry.split_once('=').unwrap_or((entry, ""));
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(BAD);
        }
        if matches!(key, "ls-refs" | "fetch" | "object-format") && !commands.insert(key) {
            return Err(BAD);
        }
        match key {
            "object-format" if value != "sha1" => {
                return Err(Error::Unsupported("remote object format"))
            }
            "fetch" => {
                for flag in value.split_ascii_whitespace() {
                    match flag {
                        "shallow" => features.shallow = true,
                        "filter" => features.filter = true,
                        "packfile-uris" => features.uris = true,
                        "sideband-all" => features.sideband_all = true,
                        _ => (),
                    }
                }
            }
            _ => (),
        }
    }
    if !bytes.is_empty() || !commands.contains("ls-refs") || !commands.contains("fetch") {
        return Err(BAD);
    }
    Ok(Some(features))
}

#[derive(Default)]
pub(super) struct Listing {
    refs: Vec<(String, Oid)>,
    caps: String,
}

impl Listing {
    pub(super) fn advertisement(&self) -> Advertisement<'_> {
        Advertisement {
            refs: self
                .refs
                .iter()
                .map(|(name, id)| (name.as_str(), *id))
                .collect(),
            caps: &self.caps,
        }
    }

    fn parse(mut input: &[u8]) -> Result<Self> {
        if input.len() > MAX_ADVERTISEMENT {
            return Err(Error::TooLarge);
        }
        let mut result = Self::default();
        let mut names = BTreeSet::new();
        while let Some(raw) = advertise::packet(&mut input)? {
            let mut fields = line(raw)?.split(' ');
            let id = oid(fields.next().ok_or(BAD)?)?;
            let name = fields.next().ok_or(BAD)?;
            if name != "HEAD" {
                if !name.starts_with("refs/") {
                    return Err(BAD);
                }
                refs::valid(name)?;
            }
            if !names.insert(name) {
                return Err(BAD);
            }
            result.refs.push((name.into(), id));
            let mut symbolic = false;
            let mut peeled = false;
            for attr in fields {
                if let Some(target) = attr.strip_prefix("symref-target:") {
                    if symbolic || !target.starts_with("refs/") {
                        return Err(BAD);
                    }
                    refs::valid(target)?;
                    symbolic = true;
                    if name == "HEAD" {
                        result.caps = format!("symref=HEAD:{target}");
                    }
                } else if let Some(target) = attr.strip_prefix("peeled:") {
                    if peeled || name == "HEAD" {
                        return Err(BAD);
                    }
                    peeled = true;
                    result.refs.push((format!("{name}^{{}}"), oid(target)?));
                } else if attr.is_empty() {
                    return Err(BAD);
                }
            }
            if result.refs.len() > refs::MAX_REFS {
                return Err(Error::TooLarge);
            }
        }
        if !input.is_empty() {
            return Err(BAD);
        }
        Ok(result)
    }
}

fn command(name: &str) -> Result<Vec<u8>> {
    let mut request = Vec::new();
    packet(&mut request, &format!("command={name}\n"))?;
    request.extend_from_slice(b"0001");
    Ok(request)
}

pub(super) fn list(
    peer: &mut impl Transport,
    url: &str,
    clone: bool,
    shallow: bool,
) -> Result<Listing> {
    let mut request = command("ls-refs")?;
    packet(&mut request, "symrefs\n")?;
    packet(&mut request, "peel\n")?;
    if clone {
        packet(&mut request, "ref-prefix HEAD\n")?;
        packet(&mut request, "ref-prefix refs/heads/\n")?;
        if !shallow {
            packet(&mut request, "ref-prefix refs/tags/\n")?;
        }
    }
    request.extend_from_slice(b"0000");
    peer.protocol_v2(true);
    let result = peer.exchange(url, UPLOAD, &request, MAX_ADVERTISEMENT);
    peer.protocol_v2(false);
    Listing::parse(&result?)
}

/// Translate v2's sideband framing to the same full-pack byte stream used
/// by the existing checked importer. This wrapper never offers a local base.
pub(super) struct Reply<'a, T> {
    peer: &'a mut T,
    selection: &'a Selection<'a>,
    uris: bool,
    sideband_all: bool,
}

impl<'a, T: Transport> Reply<'a, T> {
    pub(super) fn new(peer: &'a mut T, selection: &'a Selection, features: Features) -> Self {
        let uris = features.uris
            && peer.packfile_uris()
            && selection.depth.is_none()
            && !selection.blobs_omitted;
        Self {
            peer,
            selection,
            uris,
            sideband_all: uris && features.sideband_all,
        }
    }

    pub(super) fn request(&self, roots: &[(Oid, Option<Kind>)]) -> Result<Vec<u8>> {
        let mut request = command("fetch")?;
        for line in ["ofs-delta\n", "no-progress\n"] {
            packet(&mut request, line)?;
        }
        if self.sideband_all {
            packet(&mut request, "sideband-all\n")?;
        }
        if self.uris {
            packet(&mut request, "packfile-uris https\n")?;
        }
        if let Some(depth) = self.selection.depth {
            for id in &self.selection.declared {
                packet(&mut request, &format!("shallow {id}\n"))?;
            }
            packet(&mut request, &format!("deepen {depth}\n"))?;
            if !self.selection.declared.is_empty() && depth != i32::MAX as u32 {
                packet(&mut request, "deepen-relative\n")?;
            }
        }
        if self.selection.blobs_omitted {
            packet(&mut request, "filter blob:none\n")?;
        }
        for id in roots.iter().map(|(id, _)| *id).collect::<BTreeSet<_>>() {
            packet(&mut request, &format!("want {id}\n"))?;
        }
        packet(&mut request, "done\n")?;
        request.extend_from_slice(b"0000");
        Ok(request)
    }
}

impl<T: Transport> Transport for Reply<'_, T> {
    fn advertise(&mut self, _: &str, _: &str) -> Result<Vec<u8>> {
        Err(BAD)
    }

    fn exchange(
        &mut self,
        url: &str,
        service: &str,
        request: &[u8],
        limit: usize,
    ) -> Result<Vec<u8>> {
        collect_response(limit, |write| {
            self.exchange_stream(url, service, request, limit, write)
        })
    }

    fn exchange_stream(
        &mut self,
        url: &str,
        service: &str,
        request: &[u8],
        limit: usize,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        let mut decoder = response::Decoder::new(self.selection, self.uris, self.sideband_all);
        let mut output = super::bounded_response(limit, write);
        // Budget the decoded pack independently from the packet headers,
        // progress and bounded metadata that wrap it on the wire.
        let wire_limit = limit
            .saturating_add(limit / 16)
            .saturating_add(MAX_ADVERTISEMENT);
        // Stop at the next transport callback even if the server only
        // sends progress packets. The checkout owner joins the writer
        // before reporting its underlying filesystem error.
        let check_writer = || {
            if self.selection.writer_failed.is_some_and(|failed| failed()) {
                return Err(Error::IoDuring("writing verified checkout files"));
            }
            Ok(())
        };
        check_writer()?;
        self.peer.protocol_v2(true);
        let result = self
            .peer
            .exchange_stream(url, service, request, wire_limit, &mut |bytes| {
                check_writer()?;
                decoder.push(bytes, &mut output)
            });
        self.peer.protocol_v2(false);
        result?;
        check_writer()?;
        decoder.finish()
    }

    fn packfile_uris(&self) -> bool {
        self.uris
    }

    fn download_pack(
        &mut self,
        request: static_pack::Request<'_>,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        self.peer.download_pack(request, write)
    }
}
