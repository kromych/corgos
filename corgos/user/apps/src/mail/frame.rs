//! One bounded frame per anonymous pipe. The reader only accepts a
//! response to its own request and consumes the entire frame.
use super::{Request, Result};
use alloc::{string::String, vec::Vec};
use corgos_gfx::mail::{File, Letter, Reply, Row};

pub(super) const LIMIT: usize = 1024 * 1024;
const BAD: &str = "Incomplete mail worker reply";

#[derive(Default)]
struct Frame(Vec<u8>);
impl Frame {
    fn number(&mut self, n: u32) {
        self.0.extend_from_slice(&n.to_le_bytes());
    }
    fn text(&mut self, s: &str) {
        self.number(s.len() as u32);
        self.0.extend_from_slice(s.as_bytes());
    }
    fn row(&mut self, r: &Row) {
        self.number(r.uid);
        self.text(&r.from);
        self.text(&r.subject);
        self.text(&r.date);
    }
    fn file(&mut self, f: &File) {
        self.text(&f.name);
        self.number(f.bytes as u32);
        self.text(&f.digest);
        self.text(&f.path);
    }
}

pub(super) fn encode(result: Result<Reply>) -> Vec<u8> {
    let mut f = Frame::default();
    match result {
        Err(reason) => {
            f.number(0);
            f.text(reason);
        }
        Ok(Reply::List(validity, rows)) => {
            f.number(1);
            f.number(validity);
            f.number(rows.len() as u32);
            for row in &rows {
                f.row(row);
            }
        }
        Ok(Reply::Open(letter)) => {
            f.number(2);
            f.row(&letter.row);
            f.text(&letter.reply_to);
            f.text(&letter.body);
            f.number(letter.files.len() as u32);
            for part in &letter.files {
                f.file(part);
            }
        }
        Ok(Reply::Attached(file)) => {
            f.number(3);
            f.file(&file);
        }
        Ok(Reply::Saved) => f.number(4),
        Ok(Reply::Sent) => f.number(5),
    }
    if f.0.len() > LIMIT {
        return encode(Err("Mailbox display data exceeds 1 MiB"));
    }
    f.0
}

struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn number(&mut self) -> Result<u32> {
        let (word, tail) = self.0.split_first_chunk::<4>().ok_or(BAD)?;
        self.0 = tail;
        Ok(u32::from_le_bytes(*word))
    }
    fn text(&mut self) -> Result<String> {
        let len = self.number()? as usize;
        let (bytes, tail) = self.0.split_at_checked(len).ok_or(BAD)?;
        self.0 = tail;
        Ok(core::str::from_utf8(bytes).map_err(|_| BAD)?.into())
    }
    fn row(&mut self) -> Result<Row> {
        Ok(Row {
            uid: self.number()?,
            from: self.text()?,
            subject: self.text()?,
            date: self.text()?,
        })
    }
    fn file(&mut self) -> Result<File> {
        Ok(File {
            name: self.text()?,
            bytes: self.number()? as usize,
            digest: self.text()?,
            path: self.text()?,
        })
    }
}

pub(super) fn decode(data: &[u8], request: Request) -> core::result::Result<Reply, String> {
    let mut f = Reader(data);
    let reply = match (f.number()?, request) {
        (0, _) => return Err(f.text()?),
        (1, Request::List) => {
            let validity = f.number()?;
            let n = f.number()?;
            if n > 50 || validity == 0 {
                return Err(BAD.into());
            }
            Reply::List(validity, (0..n).map(|_| f.row()).collect::<Result<_>>()?)
        }
        (2, Request::Open) => {
            let row = f.row()?;
            let reply_to = f.text()?;
            let body = f.text()?;
            let n = f.number()?;
            if n > 64 {
                return Err(BAD.into());
            }
            let files = (0..n).map(|_| f.file()).collect::<Result<_>>()?;
            Reply::Open(Letter {
                row,
                reply_to,
                body,
                files,
            })
        }
        (3, Request::Attach) => Reply::Attached(f.file()?),
        (4, Request::Save) => Reply::Saved,
        (5, Request::Send) => Reply::Sent,
        _ => return Err(BAD.into()),
    };
    if !f.0.is_empty() {
        return Err(BAD.into());
    }
    Ok(reply)
}
