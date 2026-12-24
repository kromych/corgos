//! Interactive serial POSIX shell (`/bin/sh`).
//!
//! Supports pipelines (`|`), input/output redirection (`<`, `>`, `>>`),
//! command chaining (`;`), background execution (`&`), `-c <cmd>`, `--tty1`,
//! `--no-rc`, startup execution of `/etc/rc.sh`, and builtins (`cd`, `pwd`,
//! `help`, `exit`, `sync`, `shutdown`).
//!
//! Known limitations: single/double quotes only (no backslash escapes,
//! variable expansion, globbing, subshells, or control-flow constructs).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{O_APPEND, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY};
use libcorgo::sys;
use libposix::{self as posix, pprint, pprintln};

fn resolve_cmd_path(cmd: &str) -> String {
    if cmd.contains('/') {
        String::from(cmd)
    } else {
        format!("/bin/{cmd}")
    }
}

fn tokenize(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in line.chars() {
        match (quote, ch) {
            (None, '"' | '\'') => quote = Some(ch),
            (Some(q), c) if q == c => quote = None,
            (None, ' ' | '\t') => {
                if !cur.is_empty() {
                    out.push(core::mem::take(&mut cur));
                }
            }
            (None, '|' | '>' | '<' | ';') => {
                if !cur.is_empty() {
                    out.push(core::mem::take(&mut cur));
                }
                let mut tok = String::new();
                tok.push(ch);
                out.push(tok);
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    // Merge adjacent '>' '>' into ">>"
    let mut merged = Vec::new();
    let mut i = 0;
    while i < out.len() {
        if out[i] == ">" && i + 1 < out.len() && out[i + 1] == ">" {
            merged.push(String::from(">>"));
            i += 2;
        } else {
            merged.push(out[i].clone());
            i += 1;
        }
    }
    merged
}

struct SimpleCmd {
    argv: Vec<String>,
    redir_in: Option<String>,
    redir_out: Option<(String, bool)>, // (path, append)
}

fn parse_simple(tokens: &[String]) -> Option<SimpleCmd> {
    let mut argv = Vec::new();
    let mut redir_in = None;
    let mut redir_out = None;
    let mut i = 0;
    while i < tokens.len() {
        match tokens[i].as_str() {
            "<" if i + 1 < tokens.len() => {
                redir_in = Some(tokens[i + 1].clone());
                i += 2;
            }
            ">" if i + 1 < tokens.len() => {
                redir_out = Some((tokens[i + 1].clone(), false));
                i += 2;
            }
            ">>" if i + 1 < tokens.len() => {
                redir_out = Some((tokens[i + 1].clone(), true));
                i += 2;
            }
            _ => {
                argv.push(tokens[i].clone());
                i += 1;
            }
        }
    }
    if argv.is_empty() {
        None
    } else {
        Some(SimpleCmd {
            argv,
            redir_in,
            redir_out,
        })
    }
}

fn run_builtin(cmd: &SimpleCmd) -> bool {
    match cmd.argv[0].as_str() {
        "cd" => {
            let target = cmd.argv.get(1).map_or("/", |s| s.as_str());
            if posix::chdir(target) < 0 {
                pprintln!("cd: cannot enter '{target}'");
            }
            true
        }
        "pwd" => {
            pprintln!("{}", posix::getcwd());
            true
        }
        "help" => {
            pprintln!("CorgOS POSIX Shell (event-driven serial TTY)");
            pprintln!("Builtins: cd, pwd, help, exit, sync, shutdown");
            pprintln!("Utilities: ls, cat, echo, mkdir, rm, stat, uname, date, ntpdate, jail, perf,");
            pprintln!("           ip, ping, ps, free, du, tree, uptime, iostat, netstat, lspci, lsusb,");
            pprintln!("           lsblk, iso, dd, mount, umount, reboot, poweroff, sshd, scp, pkgget");
            pprintln!("Supports: pipes (|), redirection (>, >>, <), chaining (;)");
            true
        }
        "exit" => {
            let code = cmd
                .argv
                .get(1)
                .and_then(|s| s.parse::<i32>().ok())
                .unwrap_or(0);
            posix::exit(code);
        }
        "sync" => {
            let _ = posix::sync();
            true
        }
        "shutdown" => {
            pprintln!("Syncing filesystems and shutting down CorgOS cleanly...");
            let _ = posix::sync();
            sys::shutdown(0);
        }
        _ => false,
    }
}

fn exec_simple_in_child(cmd: &SimpleCmd) -> ! {
    if let Some(ref in_path) = cmd.redir_in {
        let fd = posix::open(in_path, O_RDONLY, 0);
        if fd < 0 {
            pprintln!("sh: cannot open '{in_path}'");
            posix::exit(1);
        }
        posix::dup2(fd, 0);
        posix::close(fd);
    }
    if let Some((ref out_path, append)) = cmd.redir_out {
        let flags = O_WRONLY | O_CREAT | if append { O_APPEND } else { O_TRUNC };
        let fd = posix::open(out_path, flags, 0o644);
        if fd < 0 {
            pprintln!("sh: cannot open '{out_path}' for write");
            posix::exit(1);
        }
        posix::dup2(fd, 1);
        posix::close(fd);
    }
    let path = resolve_cmd_path(&cmd.argv[0]);
    let refs: Vec<&str> = cmd.argv.iter().map(|s| s.as_str()).collect();
    posix::execve(&path, &refs);
    pprintln!("sh: command not found: {}", cmd.argv[0]);
    posix::exit(127);
}

fn run_pipeline(tokens: &[String], background: bool) {
    let stages: Vec<&[String]> = tokens.split(|t| t == "|").filter(|s| !s.is_empty()).collect();
    if stages.is_empty() {
        return;
    }
    if stages.len() == 1 {
        let Some(cmd) = parse_simple(stages[0]) else {
            return;
        };
        if !background && cmd.redir_in.is_none() && cmd.redir_out.is_none() && run_builtin(&cmd) {
            return;
        }
        let pid = posix::fork();
        if pid == 0 {
            exec_simple_in_child(&cmd);
        } else if pid > 0 {
            if background {
                pprintln!("[bg] started pid {pid}");
            } else {
                let _ = posix::waitpid(pid, 0);
            }
        }
        return;
    }

    // Multi-stage pipeline using POSIX `pipe()` + `fork()` + `dup2()` + `execve()`.
    let mut prev_read_fd: Option<i32> = None;
    let mut child_pids = Vec::new();
    for (idx, stage) in stages.iter().enumerate() {
        let Some(cmd) = parse_simple(stage) else {
            continue;
        };
        let is_last = idx + 1 == stages.len();
        let next_pipe = if !is_last { posix::pipe().ok() } else { None };
        let pid = posix::fork();
        if pid == 0 {
            if let Some(rfd) = prev_read_fd {
                posix::dup2(rfd, 0);
                posix::close(rfd);
            }
            if let Some((nr, nw)) = next_pipe {
                posix::close(nr);
                posix::dup2(nw, 1);
                posix::close(nw);
            }
            exec_simple_in_child(&cmd);
        } else if pid > 0 {
            child_pids.push(pid);
        }
        if let Some(rfd) = prev_read_fd {
            posix::close(rfd);
        }
        if let Some((nr, nw)) = next_pipe {
            posix::close(nw);
            prev_read_fd = Some(nr);
        } else {
            prev_read_fd = None;
        }
    }
    if !background {
        for cpid in child_pids {
            let _ = posix::waitpid(cpid, 0);
        }
    }
}

fn execute_line(line: &str) {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return;
    }
    let tokens = tokenize(trimmed);
    for segment in tokens.split(|t| t == ";") {
        if segment.is_empty() {
            continue;
        }
        if segment.last().map(|s| s.as_str()) == Some("&") {
            let body = &segment[..segment.len() - 1];
            if !body.is_empty() {
                run_pipeline(body, true);
            }
        } else {
            run_pipeline(segment, false);
        }
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    if args.len() >= 3 && args[1] == "-c" {
        execute_line(&args[2]);
        posix::exit(0);
    }
    let is_tty1 = args.iter().any(|a| a == "--tty1");
    let no_rc = is_tty1 || args.iter().any(|a| a == "--no-rc");

    if is_tty1 {
        pprintln!("\nWelcome to CorgOS Secondary Console (tty1 — live profiler & admin shell)");
        pprintln!("Type 'perf top' or 'perf stacks 3' to inspect live stack backtraces while console 0 runs builds.");
    } else {
        pprintln!("\nWelcome to CorgOS POSIX Serial Shell (microkernel, event-driven, SMP)");
        pprintln!("Type 'help' for commands, 'perf' for periodic hardware PMU telemetry, 'posixtest' for full self-test.");
    }

    // Run `/etc/rc.sh` on startup when present and not suppressed.
    if !no_rc {
        if let Ok(script) = posix::read_file_to_string("/etc/rc.sh") {
            for line in script.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    pprintln!("+ {trimmed}");
                    execute_line(trimmed);
                }
            }
        }
    }

    let mut buf = [0u8; 256];
    let mut line = String::new();
    loop {
        let cwd = posix::getcwd();
        if is_tty1 {
            pprint!("corgos[tty1]:{cwd}$ ");
        } else {
            pprint!("corgos:{cwd}$ ");
        }
        line.clear();
        let mut eof = false;
        loop {
            let n = posix::read(0, &mut buf);
            if n <= 0 {
                eof = true;
                break;
            }
            let chunk = core::str::from_utf8(&buf[..n as usize]).unwrap_or("");
            line.push_str(chunk);
            if line.ends_with('\n') {
                break;
            }
        }
        execute_line(&line);
        if eof {
            posix::exit(0);
        }
    }
}
