//! Feed interrupted HTTP downloads to the actual ext2 staging and rename
//! operations. Then explore sector persistence for every successful trace.
use super::*;
use corgos_net::http::{
    download::{Download, Event},
    HttpConnector, HttpError, HttpStream,
};
use corgos_net::pki::TlsVerifyMode;
use std::io::{Cursor, Read};

const STAGE: &str = "/bin/incoming";
const LIVE: &str = "/bin/sh";

use std::cell::RefCell;

#[derive(Default)]
struct Peer {
    reply: Vec<u8>,
    request: Rc<RefCell<String>>,
}
impl HttpConnector for Peer {
    type Stream = Wire;
    fn connect(&mut self, _: &str, _: u16) -> Result<Wire, HttpError> {
        self.request.borrow_mut().clear();
        Ok(Wire {
            bytes: Cursor::new(std::mem::take(&mut self.reply)),
            request: self.request.clone(),
        })
    }
}

struct Wire {
    bytes: Cursor<Vec<u8>>,
    request: Rc<RefCell<String>>,
}
impl HttpStream for Wire {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
        let take = buf.len().min(157);
        self.bytes
            .read(&mut buf[..take])
            .map_err(|_| HttpError::IoError)
    }
    fn write_all(&mut self, buf: &[u8]) -> Result<(), HttpError> {
        self.request
            .borrow_mut()
            .push_str(std::str::from_utf8(buf).unwrap());
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Scenario {
    Honored,
    Full,
    Changed,
    Short,
    Unusable,
    FailedWrite,
    WrongDigest,
    NoValidator,
    WeakValidator,
}

fn attempt(
    fs: &mut ExtFs<CachedBlockDev<Disk>>,
    peer: &mut Peer,
    download: &mut Download,
    digest: bool,
    fail_write: bool,
) -> Result<u64, HttpError> {
    let mut pos = download.bytes() as usize;
    download.attempt(
        peer,
        "http://fixture.test/note",
        1,
        None,
        TlsVerifyMode::Strict,
        digest,
        |part| {
            match part {
                Event::Begin { offset: 0, .. } if pos > 0 => {
                    fs.truncate_file(STAGE).unwrap();
                    pos = 0;
                }
                Event::Begin { offset, .. } => assert_eq!(pos as u64, offset),
                Event::Data(bytes) => {
                    // The sink observes short writes before accepting the chunk.
                    for part in bytes.chunks(97) {
                        let n = fs.write_file(STAGE, pos, part).unwrap();
                        if fail_write || n != part.len() {
                            return Err(HttpError::CallbackFailed);
                        }
                        pos += n;
                    }
                }
            }
            Ok(())
        },
    )
}

#[test]
fn retry_then_publish() {
    use Scenario::*;
    let mut checked = 0;
    let mut states = 0;
    let mut transitions = 0;
    for cut in [1, SECTOR, NEW.len() - 1] {
        for scenario in [
            Honored,
            Full,
            Changed,
            Short,
            Unusable,
            FailedWrite,
            WrongDigest,
            NoValidator,
            WeakValidator,
        ] {
            let mut base = Replacement::ext2_fixture();
            base.events.borrow_mut().clear();
            let mut fs = ExtFs::mount(CachedBlockDev::new(base.clone(), 16)).unwrap();
            fs.create_file(STAGE, 0o755).unwrap();
            let mut download = Download::default();
            let mut peer = Peer::default();
            let tag = match scenario {
                NoValidator | WrongDigest => "",
                WeakValidator => "ETag: W/\"a\"\r\n",
                _ => "ETag: \"a\"\r\n",
            };
            let digest = scenario == WrongDigest;
            peer.reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{tag}\r\n",
                NEW.len()
            )
            .into_bytes();
            let whole = matches!(scenario, Full | NoValidator | WeakValidator);
            peer.reply
                .extend(vec![if whole { 0x11 } else { NEW[0] }; cut]);
            assert_eq!(
                attempt(&mut fs, &mut peer, &mut download, digest, false),
                Err(HttpError::IoError)
            );
            assert_eq!(download.bytes(), cut as u64);
            assert_eq!(fs.read_file(LIVE, 0, NEW.len()).unwrap(), OLD);

            let start = if whole { 0 } else { cut };
            let length = NEW.len();
            let status = if whole {
                "200 OK".to_string()
            } else {
                let offset = if scenario == Unusable { cut + 1 } else { cut };
                format!(
                    "206 Partial Content\r\nContent-Range: bytes {offset}-{}/{length}",
                    length - 1
                )
            };
            let tag = if matches!(scenario, Changed | Full) {
                "ETag: \"b\"\r\n"
            } else {
                tag
            };
            peer.reply = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{tag}\r\n",
                length - start
            )
            .into_bytes();
            let end = length - usize::from(scenario == Short);
            let byte = if matches!(scenario, Changed | WrongDigest) {
                0x93
            } else {
                NEW[0]
            };
            peer.reply.extend(vec![byte; end - start]);
            let result = attempt(
                &mut fs,
                &mut peer,
                &mut download,
                digest,
                scenario == FailedWrite,
            );
            let request = peer.request.borrow();
            let ranged = !matches!(scenario, NoValidator | WeakValidator);
            assert_eq!(
                request.contains(&format!("Range: bytes={cut}-\r\n")),
                ranged
            );
            assert_eq!(request.contains("If-Range: \"a\""), ranged && !digest);
            assert_eq!(
                result.is_ok(),
                whole || matches!(scenario, Honored | WrongDigest),
                "{scenario:?}"
            );
            fs.device().flush_all().unwrap();
            let bytes = fs.read_file(STAGE, 0, length + 1).unwrap();
            // Model the final digest by exact byte equality. The guest test
            // runs the real digest calculation on the staged file.
            if result.is_ok() && (!digest || bytes == NEW) {
                assert_eq!(bytes, NEW);
                fs.rename(STAGE, LIVE).unwrap();
                fs.device().flush_all().unwrap();
                let model = Replacement::collect(Format::Ext2, base, None);
                let stats = check_progress(&model, 4096).unwrap();
                transitions += stats.transitions_checked;
                states += stats.states_explored;
            } else {
                fs.unlink(STAGE).unwrap();
                fs.device().flush_all().unwrap();
                drop(fs);
                for (block, page) in base.events.take().into_iter().flatten() {
                    base.blocks.insert(block, page);
                }
                let cold = ExtFs::mount(base).unwrap();
                assert_eq!(cold.read_file(LIVE, 0, length + 1).unwrap(), OLD);
                assert_eq!(
                    cold.stat_path(STAGE).err(),
                    Some(-corgos_abi::posix::ENOENT)
                );
                assert_eq!(cold.check_volume().errors, 0);
            }
            checked += 1;
        }
    }
    println!("{checked} transfer schedules, {states} states and {transitions} transitions across successful traces");
}
