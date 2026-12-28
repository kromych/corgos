//! Offline coverage of the production, no_std network client parsers.
extern crate alloc;
#[path = "../../user/apps/src/bin/feeds/protocol.rs"]
mod feed;
#[path = "../../user/apps/src/bin/irc/protocol.rs"]
mod irc;
#[path = "../../user/apps/src/bin/social/json.rs"]
mod json;
#[path = "../../user/apps/src/bin/social/lines.rs"]
mod lines;
#[path = "../../user/apps/src/bin/matrix/protocol.rs"]
mod matrix;
#[path = "../../user/apps/src/bin/matrix/rtc.rs"]
mod rtc;
#[path = "../../user/apps/src/bin/social/text.rs"]
mod text;

#[test]
fn terminal_text_and_authority() {
    assert_eq!(
        text::clean("  \r\n\x1b[5m A\u{009b}\u{202e} B  ", 100),
        "[5m A B"
    );
    assert_eq!(text::clean("一二三", 2), "一二");
    assert_eq!(text::server("irc.example", 6697), Ok(("irc.example", 6697)));
    assert_eq!(text::server("test.org:8448", 443), Ok(("test.org", 8448)));
    for bad in [
        "",
        ":123",
        "a:0",
        "a:65536",
        "a:12:3",
        "bad.name\r\n",
        "foo/bar",
        "a@b",
        "a..b",
        "-",
        "bad#frag",
        "bad?q",
    ] {
        assert!(text::server(bad, 443).is_err(), "{bad:?}");
    }
}

#[test]
fn feed_fixtures() {
    let rss = include_str!("fixtures/social/news.rss");
    assert_eq!(
        feed::xml(rss, 1, false).unwrap(),
        "CorgOS news & updates\n  https://news.example/1\n"
    );
    assert!(feed::xml(rss, 2, false).unwrap().contains("Second item"));
    assert_eq!(
        feed::xml(include_str!("fixtures/social/atom.xml"), 2, false).unwrap(),
        "Atom post\n  by Sam\n  https://news.example/3\n"
    );
    let opml = include_str!("fixtures/social/subscriptions.opml");
    assert!(feed::xml(opml, 10, false).is_err());
    assert_eq!(
        feed::xml(opml, 1, true).unwrap(),
        "Local news\n  https://news.example/rss\n"
    );
}

#[test]
fn refuse_dynamic_xml_and_non_web_links() {
    let feed = r#"<feed><entry><title>News</title><link href="https://user:private@example.test/"/><link href="https://example.test/public"/></entry></feed>"#;
    assert_eq!(
        feed::xml(feed, 1, false).unwrap(),
        "News\n  https://example.test/public\n"
    );
    let opml = r#"<opml><outline xmlUrl="https://user:private@host.test/"/></opml>"#;
    assert_eq!(feed::xml(opml, 1, true).unwrap(), "(no entries)\n");
    assert!(feed::xml(
        "<!DOCTYPE rss [<!ENTITY a 'unexpected'>]><rss><item><title>&a;</title></item></rss>",
        10,
        false
    )
    .is_err());
    assert!(feed::xml(&format!("<rss>{}</rss>", "<a/>".repeat(16_384)), 10, false).is_err());
    assert_eq!(
        feed::xml(
            "<rss><item><title>Example</title><link>file:///etc/passwd</link></item></rss>",
            1,
            false
        )
        .unwrap(),
        "Example\n"
    );
}

#[test]
fn posts_and_json_limits() {
    assert_eq!(
        feed::x(include_str!("fixtures/social/x.json"), 3).unwrap(),
        "X sample\n  https://x.com/i/web/status/1234\n"
    );
    assert!(feed::x(r#"{"errors":[{"title":"denied"}]}"#, 10).is_err());
    assert!(!feed::valid_id("1/../../"));
    assert!(!feed::valid_id("123\n"));
    assert!(json::parse(&format!("{}0{}", "[".repeat(33), "]".repeat(33))).is_err());
    assert!(json::parse(&format!(r#"{{"message":"\"{}"}}"#, "[{".repeat(100))).is_ok());
}

#[test]
fn matrix_text_and_encryption() {
    let history = matrix::show(include_str!("fixtures/social/matrix.json")).unwrap();
    assert_eq!(
        history,
        "<@pat:example.org> [encrypted]\n<@sam:example.org> Matrix sample\n"
    );
    assert_eq!(
        matrix::show(r#"{"joined_rooms":["!abc:host"]}"#).unwrap(),
        "!abc:host\n"
    );
    assert!(matrix::check_state(
        r#"[{"type":"m.room.create","state_key":"","room_id":"!abc:host"}]"#,
        "!abc:host"
    )
    .is_ok());
    for bad in [
        "[]",
        "{}",
        r#"[{"type":"m.room.create","state_key":""},{"type":"m.room.encryption"}]"#,
        r#"[{"type":"m.room.create","state_key":"","room_id":"!wrong:host"}]"#,
        r#"[{"type":"m.room.create","state_key":"invalid"}]"#,
        "[null]",
    ] {
        assert!(matrix::check_state(bad, "!abc:host").is_err());
    }
}

#[test]
fn matrix_send_path_and_body() {
    assert!(matrix::room_path("a/b").is_err());
    let path = matrix::room_path("!a/b:foo").unwrap();
    assert_eq!(path, "/_matrix/client/v3/rooms/%21a%2Fb%3Afoo");
    assert!(matrix::message("foo\nbar").is_err());
    let body = matrix::message("hello \"世界\"").unwrap();
    assert_eq!(json::parse(&body).unwrap()["body"], "hello \"世界\"");
    let req = matrix::put("example.org", &path, 16, "Bearer sample", &body);
    assert!(req.starts_with("PUT /_matrix/client/v3/rooms/%21a%2Fb%3Afoo/send/m.room.message/0000000000000010 HTTP/1.1\r\nHost: example.org\r\n"));
    assert!(req.contains(&format!("Content-Length: {}\r\n", body.len())));
    assert!(req.ends_with(&format!("\r\n\r\n{body}")));
}

#[test]
fn irc_registration_and_commands() {
    use irc::Action::*;
    assert!(irc::register("bob", Some("#test")).is_ok());
    assert!(irc::register("bad\nnick", None).is_err());
    assert!(irc::register("bob", Some("#room,other")).is_err());
    let mut chan = String::new();
    assert!(irc::input("test", &mut chan).is_err());
    assert_eq!(
        irc::input("/join #test", &mut chan),
        Ok(Send("JOIN #test".into()))
    );
    assert_eq!(
        irc::input("hey", &mut chan),
        Ok(Send("PRIVMSG #test :hey".into()))
    );
    assert_eq!(
        irc::input("/msg sue hi", &mut chan),
        Ok(Send("PRIVMSG sue :hi".into()))
    );
    assert!(irc::input("/msg sue hi\r\nQUIT", &mut chan).is_err());
    assert!(irc::input(" /msg sue private", &mut chan).is_err());
    assert!(irc::input(&"🙂".repeat(128), &mut chan).is_err());
    assert_eq!(
        irc::input("/part", &mut chan),
        Ok(Send("PART #test".into()))
    );
    assert_eq!(irc::input("/quit", &mut chan), Ok(Quit));
}

#[test]
fn irc_fragmented_lines_and_server_ping() {
    use irc::Action::*;
    let mut lines = lines::Lines::default();
    let mut room = irc::Registration {
        ready: false,
        initial: Some("#example"),
    };
    let mut read = |bytes: &[u8]| {
        bytes
            .iter()
            .filter_map(|&b| lines.push(b))
            .collect::<Vec<_>>()
    };
    assert!(read(b"PING :he").is_empty());
    let reply = read(b"llo\r\n:server 001 bob :hi\r\n");
    let actions: Vec<_> = reply
        .iter()
        .map(|line| irc::incoming(line.as_ref().unwrap(), &mut room))
        .collect();
    assert_eq!(
        actions,
        vec![Send("PONG :hello".into()), Send("JOIN #example".into())]
    );
    assert!(room.ready && room.initial.is_none());
    assert_eq!(
        irc::incoming("ping :next", &mut room),
        Send("PONG :next".into())
    );
    assert!(matches!(
        irc::incoming(":server 001 bob :hi", &mut room),
        Display(_)
    ));
    assert_eq!(
        irc::incoming("@tag :sam!a@b PRIVMSG #example :hi\x1b[2J", &mut room),
        Display("[#example] <sam> hi[2J".into())
    );
    assert!(read(&[b'x'; 4097]).is_empty());
    let after = read(b"PING :ignored\nok\n");
    assert_eq!(after.len(), 2);
    assert!(after[0].is_err());
    assert_eq!(after[1], Ok("ok".into()));
}

#[path = "../../user/apps/src/bin/social/auth.rs"]
mod auth;

#[test]
fn credentials_and_redirect_policy() {
    use auth::{authorization, Secret};
    use corgos_net::http::{HttpConnector, HttpError, HttpStream};
    assert_eq!(
        &*authorization(Secret("private-token\r\n".into())).unwrap(),
        "Bearer private-token"
    );
    for token in ["", "   ", "token\r\nNew: header", "space space", "bad\x00"] {
        assert!(authorization(Secret(token.into())).is_err());
    }
    for url in [
        "http://a/path",
        "https://user@host/path",
        "https://host/\r\nHeader",
        "https://host:0/path",
        "https://host/path#fragment",
    ] {
        assert!(auth::https(url).is_err());
    }
    assert!(auth::https("https://host:443/path?query=1").is_ok());
    struct Mock;
    impl HttpStream for Mock {
        fn read(&mut self, _: &mut [u8]) -> Result<usize, HttpError> {
            unreachable!()
        }
        fn write_all(&mut self, _: &[u8]) -> Result<(), HttpError> {
            unreachable!()
        }
    }
    impl HttpConnector for Mock {
        type Stream = Mock;
        fn connect(&mut self, _: &str, _: u16) -> Result<Self::Stream, HttpError> {
            Ok(Mock)
        }
    }
    let mut connector = auth::Once(Some(Mock));
    assert!(connector.connect("host", 443).is_ok());
    assert!(matches!(
        connector.connect("host", 80),
        Err(HttpError::TooManyRedirects)
    ));
}

#[test]
fn backspace_removes_one_unicode_character() {
    let mut line = lines::Lines::default();
    assert!(!line.backspace());
    for b in "hi🌎".bytes() {
        assert!(line.push(b).is_none());
    }
    assert!(line.backspace());
    assert_eq!(line.push(b'\n'), Some(Ok("hi".into())));
}

#[test]
fn matrix_receipt_is_bounded_and_rejects_redirects() {
    use corgos_net::http::{HttpError, HttpStream};
    struct Reply<'a>(&'a [u8]);
    impl HttpStream for Reply<'_> {
        fn read(&mut self, dest: &mut [u8]) -> Result<usize, HttpError> {
            let n = dest.len().min(self.0.len()).min(3);
            dest[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
        fn write_all(&mut self, _: &[u8]) -> Result<(), HttpError> {
            unreachable!()
        }
    }
    let header = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n";
    let data = r#"{"event_id":"$abc:home.test"}"#;
    for framing in [
        format!("\r\n{data}"),
        format!("Content-Length: {}\r\n\r\n{data}", data.len()),
        format!(
            "Transfer-Encoding: chunked\r\n\r\n1\r\n{{\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            data.len() - 1,
            &data[1..]
        ),
    ] {
        assert!(matrix::receipt(&mut Reply(format!("{header}{framing}").as_bytes())).is_ok());
    }
    for bad in [
        "HTTP/1.1 200 OK\r\n",
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n",
        "HTTP/1.1 307 Redirect\r\nContent-Type: application/json\r\n\r\n",
    ] {
        assert!(matrix::receipt(&mut Reply(bad.as_bytes())).is_err());
    }
    for bad in [
        "\r\n{}",
        "\r\n{\"event_id\":\"\"}",
        "\r\n{\"errcode\":\"M_FORBIDDEN\"}",
        "\r\n{\"errcode\":\"oops\",\"event_id\":\"$bad\"}",
        "Content-Length: 64\r\n\r\n{\"event_id\":\"$bad\"}",
        "Transfer-Encoding: chunked\r\n\r\n2\r\n{}",
        "Transfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}",
    ] {
        assert!(matrix::receipt(&mut Reply(format!("{header}{bad}").as_bytes())).is_err());
    }
    assert!(matrix::receipt(&mut Reply(&[b'a'; 16385])).is_err());
}

#[path = "social/rtc.rs"]
mod rtc_tests;

#[path = "../../user/apps/src/bin/matrix/enroll.rs"]
mod enroll;

#[test]
fn matrix_device_sessions_are_host_bound_and_bounded() {
    let owner = enroll::account("@pat:example.org", "SNOUT").unwrap();
    let mut data = String::new();
    let host = "homeserver.example.org:8448";
    assert!(enroll::session(host, "plain-token").unwrap().is_none());
    enroll::save(&mut data, host, &owner, "fixture-only").unwrap();
    let (user, token) = enroll::session(host, &data).unwrap().unwrap();
    assert_eq!(user, owner);
    assert_eq!(token, "fixture-only");
    assert!(enroll::session("homeserver.example.org", &data).is_err());
    assert!(enroll::session("unrelated.example.org:8448", &data).is_err());
    assert!(enroll::session(host, &format!("{data}\nfield")).is_err());
    for value in ["", "two\nlines", "token\r", "a b", &"a".repeat(3073)] {
        assert!(enroll::save(&mut String::new(), host, &owner, value).is_err());
    }
}

#[test]
fn matrix_password_login_always_requests_a_new_device() {
    use serde_json::json;
    assert!(!enroll::supports_password(
        &json!({"flows":[{"type":"m.login.sso"}]})
    ));
    assert!(enroll::supports_password(
        &json!({"flows":[{"type":"m.login.password"}]})
    ));
    let user = "@pat:example.org";
    let example = "123 \" \\ α";
    let mut out = String::new();
    enroll::login(&mut out, user, example).unwrap();
    let body = json::parse(&out).unwrap();
    assert_eq!(body["identifier"], json!({"type":"m.id.user","user":user}));
    assert_eq!(body["password"], example);
    assert_eq!(body["refresh_token"], false);
    assert!(body.get("device_id").is_none());
    assert!(enroll::login(&mut String::new(), user, "").is_err());
    assert!(enroll::login(&mut String::new(), user, "a\nb").is_err());
}

#[test]
fn matrix_queries_require_complete_matching_responses() {
    use serde_json::json;
    let owner = enroll::account("@pat:example.org", "SNOUT").unwrap();
    let empty = json!({"device_keys":{}, "failures":{}});
    assert_eq!(enroll::query(&empty, &owner), Ok(None));
    let keys = json!({"user_id":owner.user, "device_id":owner.device});
    let mut doc = json!({"device_keys":{&owner.user:{&owner.device:keys}}});
    assert_eq!(enroll::query(&doc, &owner), Ok(Some(&keys)));
    doc["device_keys"][&owner.user][&owner.device]["device_id"] = json!("OTHER");
    assert!(enroll::query(&doc, &owner).is_err());
    for bad in [
        json!({}),
        json!({"device_keys":{},"failures":{"example.org":{}}}),
        json!({"device_keys":{&owner.user:null}}),
        json!({"device_keys":{&owner.user:{&owner.device:null}}}),
    ] {
        assert!(enroll::query(&bad, &owner).is_err());
    }
    assert_eq!(enroll::count(&json!({"one_time_key_counts":{}})), Ok(0));
    assert_eq!(
        enroll::count(&json!({"one_time_key_counts":{"signed_curve25519":23}})),
        Ok(23)
    );
    assert!(enroll::count(&json!({"one_time_key_counts":{"signed_curve25519":-1}})).is_err());
    assert!(enroll::count(&json!({})).is_err());
}

#[path = "../../user/apps/src/bin/matrix/protection.rs"]
mod protection;
#[path = "social/protected.rs"]
mod protected_tests;
