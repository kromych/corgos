//! Host TLS and SSH are delegated only to the user's curl and OpenSSH.
//! No repository configuration, hooks, askpass programs or shell evaluation.
use crate::host::err;
use corgos_git::{
    advertise::MAX_ADVERTISEMENT,
    network::{authorization, service_url, ssh_target, Transport},
    Error, Result,
};
use std::{
    io::{Read, Write},
    process::{ChildStdin, ChildStdout, Command, ExitStatus, Stdio},
    sync::mpsc::{self, RecvTimeoutError, Sender},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const FAILED: Error = Error::Invalid("Git transport (check trust, authorization and remote)");

/// Reap the child on short replies, failed writes, interrupted negotiations
/// and early returns. A peer that keeps the stream open cannot block forever.
struct Session {
    input: Option<ChildStdin>,
    output: ChildStdout,
    stop: Sender<()>,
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
        let (stop, cancel) = mpsc::channel();
        let waiter = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(300);
            loop {
                if let Some(status) = child.try_wait()? {
                    return Ok(status);
                }
                if Instant::now() >= deadline
                    || !matches!(
                        cancel.recv_timeout(Duration::from_millis(25)),
                        Err(RecvTimeoutError::Timeout)
                    )
                {
                    let _ = child.kill();
                    return child.wait();
                }
            }
        });
        Ok(Self {
            input,
            output,
            stop,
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

    fn finish(mut self, request: &[u8], limit: usize) -> Result<Vec<u8>> {
        self.input
            .take()
            .ok_or(FAILED)?
            .write_all(request)
            .map_err(|_| FAILED)?;
        let mut bytes = Vec::new();
        (&mut self.output)
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(err)?;
        if bytes.len() > limit {
            return Err(Error::ResponseTooLarge(limit));
        }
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
        Ok(bytes)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(handle) = self.waiter.take() {
            let _ = self.stop.send(());
            let _ = handle.join();
        }
    }
}

pub struct Peer<'a> {
    auth: Option<&'a str>,
    ssh: Option<Session>,
}

impl<'a> Peer<'a> {
    pub fn new(auth: Option<&'a str>) -> Self {
        Self { auth, ssh: None }
    }

    fn https(
        &self,
        url: &str,
        service: &str,
        request: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<u8>> {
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
            "290",
            "--location",
            "--max-redirs",
            "0",
        ]);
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
        let kind = if request.is_some() {
            cmd.args(["--data-binary", "@-", "--header", "Expect:", "--header"])
                .arg(format!("Content-Type: application/x-{service}-request"));
            "result"
        } else {
            "advertisement"
        };
        cmd.arg("--header")
            .arg(format!("Accept: application/x-{service}-{kind}"));
        cmd.arg("--url").arg(target);
        Session::open(&mut cmd)?.finish(request.unwrap_or_default(), limit)
    }
}

impl Transport for Peer<'_> {
    fn advertise(&mut self, url: &str, service: &str) -> Result<Vec<u8>> {
        if url.starts_with("https://") {
            return self.https(url, service, None, MAX_ADVERTISEMENT);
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
        if url.starts_with("https://") {
            self.https(url, service, Some(request), limit)
        } else {
            self.ssh.take().ok_or(FAILED)?.finish(request, limit)
        }
    }
}
