//! Lightweight `no_std + alloc` RPM repository metadata (`repomd.xml` and `primary.xml`) parser
//! for discovering `.rpm` package locations and SHA-256 checksums.
//!
//! Limitations: uses substring scanning rather than a full markup parser; assumes standard
//! double-quoted attributes and does not decode character entities or namespace prefixes.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmPackageMeta {
    pub name: String,
    pub arch: String,
    pub location_href: String,
    pub sha256: String,
}

fn extract_xml_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    let needle = alloc::format!("{attr}=\"");
    let start = tag.find(&needle)? + needle.len();
    let end = tag[start..].find('"')?;
    Some(&tag[start..start + end])
}

fn extract_tag_text<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = alloc::format!("<{tag}");
    let close = alloc::format!("</{tag}>");
    let start_open = block.find(&open)?;
    let gt = block[start_open..].find('>')? + start_open + 1;
    let end = block[gt..].find(&close)? + gt;
    Some(block[gt..end].trim())
}

/// Extract the relative `href` of `primary.xml.gz` / `primary.xml.zst` from Fedora `repomd.xml`.
pub fn parse_repomd_primary_href(repomd_xml: &str) -> Option<String> {
    let mut rest = repomd_xml;
    while let Some(pos) = rest.find("<data ") {
        let after = &rest[pos..];
        let end = after.find("</data>")?;
        let chunk = &after[..end];
        if chunk.contains("type=\"primary\"") {
            if let Some(loc_pos) = chunk.find("<location ") {
                if let Some(href) = extract_xml_attr(&chunk[loc_pos..], "href") {
                    return Some(String::from(href));
                }
            }
        }
        rest = &after[end + 7..];
    }
    None
}

/// Parse `<package type="rpm">` entries from Fedora `primary.xml`.
pub fn parse_rpm_primary_xml(primary_xml: &str, wanted_arch: &str) -> Vec<RpmPackageMeta> {
    let mut out = Vec::new();
    let mut rest = primary_xml;
    while let Some(pos) = rest.find("<package ") {
        let after = &rest[pos..];
        let Some(end) = after.find("</package>") else {
            break;
        };
        let block = &after[..end];
        let name = extract_tag_text(block, "name").unwrap_or("");
        let arch = extract_tag_text(block, "arch").unwrap_or("");
        let sha256 = extract_tag_text(block, "checksum").unwrap_or("");
        let href = block
            .find("<location ")
            .and_then(|p| extract_xml_attr(&block[p..], "href"))
            .unwrap_or("");
        if !name.is_empty() && !href.is_empty() && (arch == wanted_arch || arch == "noarch") {
            out.push(RpmPackageMeta {
                name: String::from(name),
                arch: String::from(arch),
                location_href: String::from(href),
                sha256: String::from(sha256),
            });
        }
        rest = &after[end + 10..];
    }
    out
}
