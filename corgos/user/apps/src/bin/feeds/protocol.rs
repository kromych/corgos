//! Render RSS 2, RDF/RSS 1, Atom, OPML and X API timelines as plain text.
use crate::text::clean;
use alloc::string::String;
use core::fmt::Write;
use roxmltree::{Document, Node, ParsingOptions};

fn child<'a, 'b>(node: Node<'a, 'b>, name: &str) -> Option<Node<'a, 'b>> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == name)
}

fn content(node: Node<'_, '_>, max: usize) -> String {
    let raw: String = node
        .descendants()
        .filter(|n| n.is_text())
        .filter_map(|n| n.text())
        .flat_map(str::chars)
        .take(max)
        .collect();
    clean(&raw, max)
}

fn web_link(url: &str) -> Option<&str> {
    let url = url.trim();
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host = rest.split(['/', '?', '#']).next()?;
    // Subscription files can contain embedded usernames and passwords.
    if host.is_empty()
        || host.contains('@')
        || url.contains('\\')
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(url)
}

pub fn xml(data: &str, limit: usize, opml: bool) -> Result<String, &'static str> {
    let doc = Document::parse_with_options(
        data,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 16_384,
            ..Default::default()
        },
    )
    .map_err(|_| "invalid or overly complex XML")?;
    let root = doc.root_element();
    let item = match (root.tag_name().name(), opml) {
        ("rss" | "RDF", false) => "item",
        ("feed", false) => "entry",
        ("opml", true) => "outline",
        _ => return Err("expected RSS/Atom or use --opml for subscriptions"),
    };
    let mut out = String::new();
    let mut count = 0;
    for row in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == item)
    {
        if opml {
            let Some(url) = row.attribute("xmlUrl").and_then(web_link) else {
                continue;
            };
            let title = row
                .attribute("title")
                .or_else(|| row.attribute("text"))
                .unwrap_or("feed");
            let _ = writeln!(out, "{}", clean(title, 240));
            let _ = writeln!(out, "  {}", clean(url, 1024));
        } else {
            let title = child(row, "title")
                .or_else(|| child(row, "summary"))
                .or_else(|| child(row, "description"))
                .map(|n| content(n, 240))
                .unwrap_or_else(|| String::from("(untitled)"));
            let _ = writeln!(out, "{title}");
            if let Some(author) = child(row, "author").or_else(|| child(row, "creator")) {
                let _ = writeln!(
                    out,
                    "  by {}",
                    content(child(author, "name").unwrap_or(author), 80)
                );
            }
            if let Some(url) = row
                .children()
                .filter(|n| {
                    n.is_element()
                        && n.tag_name().name() == "link"
                        && n.attribute("rel").unwrap_or("alternate") == "alternate"
                })
                .find_map(|n| web_link(n.attribute("href").or_else(|| n.text())?))
            {
                let _ = writeln!(out, "  {}", clean(url, 1024));
            }
        }
        count += 1;
        if count >= limit {
            break;
        }
    }
    if out.is_empty() {
        out.push_str("(no entries)\n");
    }
    Ok(out)
}

pub fn x(data: &str, limit: usize) -> Result<String, &'static str> {
    let doc = crate::json::parse(data)?;
    if doc["meta"]["result_count"].as_u64() == Some(0) {
        return Ok(String::from("(no posts)\n"));
    }
    let rows = doc["data"].as_array().ok_or("X timeline unavailable")?;
    let mut out = String::new();
    for row in rows.iter().take(limit) {
        let (Some(text), Some(id)) = (row["text"].as_str(), row["id"].as_str()) else {
            continue;
        };
        if valid_id(id) {
            let _ = writeln!(
                out,
                "{}\n  https://x.com/i/web/status/{id}",
                clean(text, 500)
            );
        }
    }
    Ok(out)
}

pub fn valid_id(id: &str) -> bool {
    (1..=20).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit())
}
