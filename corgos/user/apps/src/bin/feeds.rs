//! Read subscriptions and timelines without starting a browser.
#![no_std]
#![no_main]
extern crate alloc;
use alloc::{format, string::String, vec::Vec};
use libposix::{self as posix, pprint, pprintln};

#[path = "social/auth.rs"]
mod auth;
#[path = "feeds/protocol.rs"]
mod feed;
#[path = "social/json.rs"]
mod json;
#[path = "social/request.rs"]
mod request;
#[path = "social/text.rs"]
mod text;

const HELP: &str = "usage: feeds [-n 1..100] hn | reddit SUB | https://HOST/PATH | FILE
       feeds [-n N] --opml FILE
       feeds [-n N] --token FILE x USER_ID
Local files may contain RSS, Atom or X API JSON. OPML lists subscriptions only.";

fn run(mut args: &[&str]) -> Result<String, &'static str> {
    let mut limit = 15;
    let mut token = None;
    while let [key, value, rest @ ..] = args {
        match *key {
            "-n" => {
                limit = value
                    .parse()
                    .ok()
                    .filter(|n| (1..=100).contains(n))
                    .ok_or(HELP)?
            }
            "--token" if token.is_none() => token = Some(*value),
            _ => break,
        }
        args = rest;
    }
    let data = match (args, token) {
        (["--opml", path], None) => return feed::xml(&request::file(path)?, limit, true),
        (["hn"], None) => request::get("https://news.ycombinator.com/rss", None)?,
        (["reddit", sub], None)
            if (1..=21).contains(&sub.len())
                && sub.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
        {
            request::get(&format!("https://www.reddit.com/r/{sub}/.rss"), None)?
        }
        (["x", id], Some(path)) if feed::valid_id(id) => {
            let url = format!(
                "https://api.x.com/2/users/{id}/tweets?max_results={}",
                limit.max(5)
            );
            let token = auth::authorization(request::token_file(path)?)?;
            return feed::x(&request::get(&url, Some(&token))?, limit);
        }
        ([url], None) if url.contains("://") => request::get(url, None)?,
        ([path], None) if !path.starts_with('-') => request::file(path)?,
        _ => return Err(HELP),
    };
    if data.trim_start().starts_with('{') {
        feed::x(&data, limit)
    } else {
        feed::xml(&data, limit, false)
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let argv = posix::read_args(arg0);
    let args: Vec<_> = argv.iter().skip(1).map(String::as_str).collect();
    match args.as_slice() {
        ["-h" | "--help"] => pprintln!("{HELP}"),
        _ => match run(&args) {
            Ok(output) => pprint!("{output}"),
            Err(e) => {
                pprintln!("feeds: {e}");
                posix::exit(1);
            }
        },
    }
    posix::exit(0)
}
