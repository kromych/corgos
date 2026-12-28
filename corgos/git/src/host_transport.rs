//! Host TLS and SSH are delegated only to the user's curl and OpenSSH.
//! No repository configuration, hooks, askpass programs or shell evaluation.
use crate::host::err;
use corgos_git::{
    advertise::MAX_ADVERTISEMENT,
    network::{
        authorization, bounded_response, collect_response, service_url, ssh_target, stream_seconds,
        Request, Transport, EXCHANGE_SECONDS,
    },
    Error, PackWriter, Result,
};
use std::{
    io::{Read, Write},
    process::{ChildStdin, ChildStdout, Command, ExitStatus, Stdio},
    sync::mpsc::{self, RecvTimeoutError, Sender},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const FAILED: Error = Error::Invalid("Git transport (check trust, authorization and remote)");
const IDLE: Duration = Duration::from_secs(EXCHANGE_SECONDS);

fn read_response(mut input: impl Read, write: &mut PackWriter<'_>) -> Result<()> {
    let mut buf = vec![0; 64 * 1024];
    loop {
        match input.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => write(&buf[..n])?,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(err(e)),
        }
    }
}

/// Reap the child on short replies, failed writes, interrupted negotiations
/// and early returns. A peer that keeps the stream open cannot block forever.
struct Session {
    input: Option<ChildStdin>,
    output: ChildStdout,
    deadline: Sender<Option<Instant>>,
    waiter: Option<JoinHandle<std::io::Result<ExitStatus>>>,
}

impl Session {
    fn open(cmd: &mut Command) -> Result<Self> {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(err)?;
        let input = child.stdin.take();
        let output = child.stdout.take().ok_or(FAILED)?;
        let (deadline, updates) = mpsc::channel();
        let waiter = thread::spawn(move || {
            let mut deadline = Instant::now() + IDLE;
            loop {
                if let Some(status) = child.try_wait()? {
                    return Ok(status);
                }
                if Instant::now() >= deadline {
                    break;
                }
                match updates.recv_timeout(Duration::from_millis(25)) {
                    Ok(Some(next)) => deadline = next,
                    Err(RecvTimeoutError::Timeout) => (),
                    Ok(None) | Err(RecvTimeoutError::Disconnected) => break,
                }
            }
            let _ = child.kill();
            child.wait()?;
            Err(std::io::ErrorKind::TimedOut.into())
        });
        Ok(Self {
            input,
            output,
            deadline,
            waiter: Some(waiter),
        })
    }

    fn advertisement(&mut self) -> Result<Vec<u8>> {
        let mut result = Vec::new();
        loop {
            let mut raw = [0; 4];
            self.output.read_exact(&mut raw).map_err(|_| FAILED)?;
            if !raw.iter().all(u8::is_ascii_hexdigit) {
                return Err(FAILED);
            }
            let n = usize::from_str_radix(std::str::from_utf8(&raw).map_err(|_| FAILED)?, 16)
                .map_err(|_| FAILED)?;
            let start = result.len();
            if start + n.max(4) > MAX_ADVERTISEMENT {
                return Err(Error::ResponseTooLarge(MAX_ADVERTISEMENT));
            }
            result.extend_from_slice(&raw);
            if n == 0 {
                return Ok(result);
            }
            if !(4..=65520).contains(&n) {
                return Err(FAILED);
            }
            result.resize(start + n, 0);
            self.output
                .read_exact(&mut result[start + 4..])
                .map_err(|_| FAILED)?;
        }
    }

    fn finish(
        mut self,
        request: Option<&mut Request<'_>>,
        seconds: u64,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        let mut next_update = Instant::now();
        let end = next_update + Duration::from_secs(seconds);
        let mut input = self.input.take().ok_or(FAILED)?;
        if let Some(request) = request {
            let mut buf = vec![0; 64 * 1024];
            while request.remaining() > 0 {
                let n = request.read(&mut buf)?;
                input.write_all(&buf[..n]).map_err(|_| FAILED)?;
            }
        }
        drop(input);
        read_response(&mut self.output, &mut |chunk| {
            // The helper remains on its original short deadline until
            // data starts flowing. Coalesce progress updates to 1 Hz.
            if seconds > EXCHANGE_SECONDS {
                let now = Instant::now();
                if now >= end {
                    return Err(FAILED);
                }
                if now >= next_update {
                    let _ = self.deadline.send(Some((now + IDLE).min(end)));
                    next_update = now + Duration::from_secs(1);
                }
            }
            write(chunk)
        })?;
        let status = self
            .waiter
            .take()
            .ok_or(FAILED)?
            .join()
            .map_err(|_| FAILED)?
            .map_err(err)?;
        if !status.success() {
            return Err(FAILED);
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(handle) = self.waiter.take() {
            let _ = self.deadline.send(None);
            let _ = handle.join();
        }
    }
}

pub struct Peer<'a> {
    auth: Option<&'a str>,
    ssh: Option<Session>,
    v2: bool,
    static_deadline: Option<Instant>,
}

impl<'a> Peer<'a> {
    pub fn new(auth: Option<&'a str>) -> Self {
        Self {
            auth,
            ssh: None,
            v2: false,
            static_deadline: None,
        }
    }

    fn https(
        &self,
        url: &str,
        service: &str,
        request: Option<&mut Request<'_>>,
        seconds: u64,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        let target = service_url(url, service, request.is_none())?;
        let mut cmd = Command::new("curl");
        cmd.args([
            "--disable",
            "--silent",
            "--fail",
            "--globoff",
            "--proto",
            "=https",
            "--connect-timeout",
            "15",
            "--max-time",
            &(seconds - 10).to_string(),
            "--location",
            "--max-redirs",
            "0",
        ]);
        if self.v2 {
            cmd.args(["--header", "Git-Protocol: version=2"]);
        }
        if let Some(path) = self.auth {
            let meta = std::fs::symlink_metadata(path).map_err(err)?;
            const BAD: Error = Error::Invalid("private HTTPS authorization file");
            if !meta.is_file() || meta.len() > 4096 || path == "-" {
                return Err(BAD);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if !matches!(meta.mode() & 0o7777, 0o400 | 0o600) || meta.nlink() != 1 {
                    return Err(BAD);
                }
            }
            let mut bytes = std::fs::read(path).map_err(err)?;
            let validated = authorization(&bytes).map(|_| ());
            bytes.fill(0);
            std::hint::black_box(&bytes);
            validated?;
            cmd.arg("--header").arg(format!("@{path}"));
        }
        let kind = if let Some(body) = &request {
            // --data-binary @- buffers all of stdin. Use curl's upload
            // reader with a fixed length and a single POST instead.
            cmd.args([
                "--upload-file",
                "-",
                "--request",
                "POST",
                "--http1.1",
                "--header",
            ])
            .arg(format!("Content-Length: {}", body.remaining()))
            .args([
                "--header",
                "Transfer-Encoding:",
                "--header",
                "Expect:",
                "--header",
            ])
            .arg(format!("Content-Type: application/x-{service}-request"));
            "result"
        } else {
            "advertisement"
        };
        cmd.arg("--header")
            .arg(format!("Accept: application/x-{service}-{kind}"));
        cmd.arg("--url").arg(target);
        Session::open(&mut cmd)?.finish(request, seconds, write)
    }

    fn request(
        &mut self,
        url: &str,
        service: &str,
        request: &mut Request<'_>,
        seconds: u64,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        if url.starts_with("https://") {
            self.https(url, service, Some(request), seconds, write)
        } else {
            self.ssh
                .take()
                .ok_or(FAILED)?
                .finish(Some(request), seconds, write)
        }
    }
}

impl Transport for Peer<'_> {
    fn protocol_v2(&mut self, enabled: bool) {
        self.v2 = enabled;
    }

    fn anonymous_https(&self) -> bool {
        self.auth.is_none()
    }

    fn packfile_uris(&self) -> bool {
        self.auth.is_none()
    }

    fn download_pack(
        &mut self,
        request: corgos_git::network::static_pack::Request<'_>,
        write: &mut PackWriter<'_>,
    ) -> Result<()> {
        // Only the static GET can be retried. Do not replay a Git POST,
        // inherit its Authorization header or follow a remote redirect.
        // One budget for every URI and retry advertised in this clone.
        let now = Instant::now();
        let end = self
            .static_deadline
            .get_or_insert_with(|| now + Duration::from_secs(stream_seconds("git-upload-pack")));
        let seconds = end.saturating_duration_since(now).as_secs();
        if seconds == 0 {
            return Err(Error::IoDuring("static pack deadline exceeded"));
        }
        let mut cmd = Command::new("curl");
        cmd.args([
            "--disable",
            "--silent",
            "--globoff",
            "--proto",
            "=https",
            "--connect-timeout",
            "15",
            "--max-time",
            &seconds.to_string(),
            "--http1.1",
            "--include",
            "--suppress-connect-headers",
            "--header",
            "Accept-Encoding: identity",
            "--url",
            request.uri(),
        ]);
        if let Some((offset, tag)) = request.resume() {
            cmd.arg("--range")
                .arg(format!("{offset}-"))
                .arg("--header")
                .arg(format!("If-Range: {tag}"));
        }
        Session::open(&mut cmd)?
            .finish(None, seconds, write)
            .map_err(|e| if e == FAILED { Error::Io } else { e })
    }

    fn advertise(&mut self, url: &str, service: &str) -> Result<Vec<u8>> {
        self.static_deadline = None;
        if url.starts_with("https://") {
            return collect_response(MAX_ADVERTISEMENT, |write| {
                self.https(url, service, None, EXCHANGE_SECONDS, write)
            });
        }
        if self.auth.is_some() || !matches!(service, "git-upload-pack" | "git-receive-pack") {
            return Err(FAILED);
        }
        let target = ssh_target(url)?;
        let mut cmd = Command::new("ssh");
        cmd.args([
            "-T",
            "-oBatchMode=yes",
            "-oStrictHostKeyChecking=yes",
            "-oForwardAgent=no",
            "-oClearAllForwardings=yes",
            "-oConnectTimeout=15",
            "-oControlPath=none",
        ]);
        if let Some(file) = std::env::var_os("CORGIT_SSH_CONFIG") {
            cmd.arg("-F").arg(file);
        }
        cmd.arg("-p")
            .arg(target.port.to_string())
            .arg("-l")
            .arg(target.user)
            .arg("--")
            .arg(target.host)
            .arg(format!("{service} '{}'", target.path));
        let mut child = Session::open(&mut cmd)?;
        let ad = child.advertisement()?;
        self.ssh = Some(child);
        Ok(ad)
    }

    fn exchange(
        &mut self,
        url: &str,
        service: &str,
        request: &[u8],
        limit: usize,
    ) -> Result<Vec<u8>> {
        collect_response(limit, |write| {
            self.request(
                url,
                service,
                &mut Request::bytes(request),
                EXCHANGE_SECONDS,
                write,
            )
        })
    }

    fn upload(&mut self, url: &str, request: &mut Request<'_>, limit: usize) -> Result<Vec<u8>> {
        collect_response(limit, |write| {
            self.request(url, "git-receive-pack", request, EXCHANGE_SECONDS, write)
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
        self.request(
            url,
            service,
            &mut Request::bytes(request),
            stream_seconds(service),
            &mut bounded_response(limit, write),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn fragmented_reply_retries_interrupted_reads() {
        struct Fragments(&'static [u8], bool);
        impl Read for Fragments {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.1 = !self.1;
                if self.1 {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.0.read(&mut buf[..1])
            }
        }
        let data = b"0008NAK\nPACK";
        let reply = collect_response(data.len(), |write| {
            read_response(Fragments(data, false), write)
        });
        assert_eq!(reply.unwrap(), data);
    }

    #[test]
    fn writer_failure_stops_reading_immediately() {
        let mut response = io::repeat(0).take(1024 * 1024);
        let error = read_response(&mut response, &mut |_| Err(Error::NoSpace));
        assert_eq!(error, Err(Error::NoSpace));
        assert_eq!(response.limit(), 1024 * 1024 - 64 * 1024);
    }

    #[cfg(unix)]
    #[test]
    fn expired_deadline_interrupts_a_silent_helper() {
        let session = Session::open(Command::new("sleep").arg("10")).unwrap();
        session.deadline.send(Some(Instant::now())).unwrap();
        assert_eq!(
            session.finish(None, stream_seconds("git-upload-pack"), &mut |_| Ok(())),
            Err(Error::Io)
        );
    }

    #[cfg(unix)]
    #[test]
    fn expired_deadline_interrupts_a_blocked_upload() {
        let session = Session::open(Command::new("sleep").arg("10")).unwrap();
        let data = vec![0; 1024 * 1024];
        let mut request = Request::bytes(&data);
        session.deadline.send(Some(Instant::now())).unwrap();
        assert!(session
            .finish(Some(&mut request), EXCHANGE_SECONDS, &mut |_| Ok(()))
            .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn failed_process_invalidates_even_a_complete_response() {
        let mut command = Command::new("sh");
        command.args(["-c", "printf pack; exit 1"]);
        let session = Session::open(&mut command).unwrap();
        let mut data = Vec::new();
        let result = session.finish(None, EXCHANGE_SECONDS, &mut |chunk| {
            data.extend_from_slice(chunk);
            Ok(())
        });
        assert_eq!(data, b"pack");
        assert_eq!(result, Err(FAILED));
    }
}
