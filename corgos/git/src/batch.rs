//! Line-delimited cat-file requests share one verified object store and
//! its pack readers. Bound each input line independently of stream size.
use super::{text, Error, Fs, Oid, Repository, Result};
use alloc::{format, vec::Vec};

pub(super) fn read_objects(
    fs: &impl Fs,
    root: &str,
    contents: bool,
    input: &mut dyn FnMut(&mut [u8]) -> Result<usize>,
    output: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let repo = Repository::open(fs, root)?;
    let emit = |line: &[u8], out: &mut dyn FnMut(&[u8]) -> Result<()>| {
        let name = text(line)?;
        let lookup = || {
            let id = if let Ok(id) = name.parse::<Oid>() {
                id
            } else {
                repo.resolve(name)?
            };
            Ok((id, repo.object(id)?))
        };
        match lookup() {
            Ok((id, obj)) => {
                out(format!("{id} {} {}\n", obj.kind.name(), obj.data.len()).as_bytes())?;
                if contents {
                    out(&obj.data)?;
                    out(b"\n")?;
                }
            }
            Err(Error::NotFound) => out(format!("{name} missing\n").as_bytes())?,
            Err(e) => return Err(e),
        }
        Ok(())
    };
    let mut buf = [0u8; 4096];
    let mut line = Vec::new();
    loop {
        let n = input(&mut buf)?;
        if n == 0 {
            if !line.is_empty() {
                emit(&line, output)?;
            }
            return Ok(());
        }
        for &b in buf.get(..n).ok_or(Error::Io)? {
            if b == b'\n' {
                emit(&line, output)?;
                line.clear();
            } else {
                if line.len() == 4096 {
                    return Err(Error::TooLarge);
                }
                line.push(b);
            }
        }
    }
}
