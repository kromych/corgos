//! Interactive serial POSIX shell (`/bin/sh`).
//!
//! Supports pipelines (`|`), input/output redirection (`<`, `>`, `>>`),
//! command chaining (`;`), background execution (`&`), `-c <cmd>`, `--tty1`,
//! `--no-rc`, startup execution of `/etc/rc.sh`, interactive line editing and
//! persistent command history (`Up`/`Down`, `Left`/`Right`, `Home`/`End`,
//! `Ctrl-A`/`E`/`K`/`U`/`W`/`L`, `!!`, `!<n>`), and builtins (`cd`, `pwd`,
//! `clear`, `history`, `help`, `exit`, `sync`, `shutdown`).
//!
//! Known limitations: single/double quotes only (no backslash escapes,
//! variable expansion, globbing, subshells, or control-flow constructs).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{O_APPEND, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY, SIGINT};
use corgos_elf_posix::line_edit::{CommandHistory, LineEditor, LineEvent};
use libcorgo::sys;
use libposix::{self as posix, pprint, pprintln};

const HISTORY_PATH: &str = "/.sh_history";
const HISTORY_MAX_ENTRIES: usize = 256;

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

fn save_history(history: &CommandHistory) {
    let fd = posix::open(HISTORY_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0o600);
    if fd < 0 {
        return;
    }
    let data = history.serialize();
    let bytes = data.as_bytes();
    let mut off = 0usize;
    while off < bytes.len() {
        let take = (bytes.len() - off).min(4096);
        let n = posix::write(fd, &bytes[off..off + take]);
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
    posix::close(fd);
}

fn run_builtin(cmd: &SimpleCmd, history: &mut CommandHistory) -> bool {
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
        "clear" => {
            let _ = posix::write(1, b"\x1b[2J\x1b[H");
            true
        }
        "history" => {
            if cmd.argv.get(1).map(String::as_str) == Some("-c") {
                history.clear();
                save_history(history);
            } else {
                for (idx, entry) in history.entries().iter().enumerate() {
                    pprintln!("{:>4}  {}", idx + 1, entry);
                }
            }
            true
        }
        "help" => {
            pprintln!("CorgOS shell");
            pprintln!("Builtins: cd, pwd, clear, history [-c], help, exit, sync, wait, shutdown");
            pprintln!("Utilities: ls, cat, echo, mkdir, rm, stat, uname, date, ntpdate, jail, perf, btop,");
            pprintln!("           dmesg, ip, ping, ps, kill, free, du, tree, uptime, iostat, netstat,");
            pprintln!("           lspci, lsusb, lsblk, mkfs, iso, dd, mount, umount, reboot, poweroff, sshd, scp, pkgget");
            pprintln!("Keys: Up/Down history, Left/Right/Home/End edit, Ctrl-L clear, Alt+1..9 consoles");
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
        "wait" => {
            while let Ok((_, status)) = posix::waitpid(-1, 0) {
                if (status & 0x7F) == SIGINT {
                    break;
                }
            }
            true
        }
        "shutdown" => {
            pprintln!("Syncing filesystems and shutting down CorgOS...");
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

fn run_pipeline(tokens: &[String], background: bool, history: &mut CommandHistory) -> bool {
    let stages: Vec<&[String]> = tokens.split(|t| t == "|").filter(|s| !s.is_empty()).collect();
    if stages.is_empty() {
        return false;
    }
    if stages.len() == 1 {
        let Some(cmd) = parse_simple(stages[0]) else {
            return false;
        };
        if !background
            && cmd.redir_in.is_none()
            && cmd.redir_out.is_none()
            && run_builtin(&cmd, history)
        {
            return false;
        }
        let pid = posix::fork();
        if pid == 0 {
            exec_simple_in_child(&cmd);
        } else if pid > 0 {
            if background {
                pprintln!("[bg] started pid {pid}");
            } else if let Ok((_, status)) = posix::waitpid(pid, 0) {
                return (status & 0x7F) == SIGINT;
            }
        }
        return false;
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
    let mut interrupted = false;
    if !background {
        for cpid in child_pids {
            if let Ok((_, status)) = posix::waitpid(cpid, 0) {
                if (status & 0x7F) == SIGINT {
                    interrupted = true;
                }
            }
        }
    }
    interrupted
}

fn execute_line(line: &str, history: &mut CommandHistory) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return false;
    }
    let tokens = tokenize(trimmed);
    for segment in tokens.split(|t| t == ";") {
        if segment.is_empty() {
            continue;
        }
        if segment.last().map(|s| s.as_str()) == Some("&") {
            let body = &segment[..segment.len() - 1];
            if !body.is_empty() {
                run_pipeline(body, true, history);
            }
        } else if run_pipeline(segment, false, history) {
            return true;
        }
    }
    false
}

fn read_line_interactive(
    prompt: &str,
    editor: &mut LineEditor,
    history: &CommandHistory,
    pending_in: &mut VecDeque<u8>,
) -> Option<String> {
    let mut read_buf = [0u8; 64];
    let mut out_buf = Vec::with_capacity(128);
    let _ = posix::set_tty_mode(0, false, false);
    let result = 'outer: loop {
        while let Some(b) = pending_in.pop_front() {
            out_buf.clear();
            let ev = editor.feed_byte(b, prompt, history, &mut out_buf);
            if !out_buf.is_empty() {
                let _ = posix::write(1, &out_buf);
            }
            match ev {
                LineEvent::Continue => {}
                LineEvent::Submit(line) => break 'outer Some(line),
                LineEvent::Interrupt => {
                    pprint!("{prompt}");
                }
                LineEvent::Eof => break 'outer None,
            }
        }
        let n = posix::read(0, &mut read_buf);
        if n <= 0 {
            break 'outer None;
        }
        for &b in &read_buf[..n as usize] {
            pending_in.push_back(b);
        }
    };
    let _ = posix::set_tty_mode(0, true, true);
    result
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let mut history = CommandHistory::new(HISTORY_MAX_ENTRIES);
    if args.len() >= 3 && args[1] == "-c" {
        execute_line(&args[2], &mut history);
        posix::exit(0);
    }
    let is_tty1 = args.iter().any(|a| a == "--tty1");
    let vt_num: Option<u8> = args
        .windows(2)
        .find(|w| w[0] == "--vt")
        .and_then(|w| w[1].parse::<u8>().ok())
        .filter(|&n| (1..=9).contains(&n));
    let no_rc = is_tty1 || vt_num.is_some() || args.iter().any(|a| a == "--no-rc");

    if is_tty1 {
        pprintln!("\nCorgOS tty1");
        pprintln!("Type 'perf top' or 'perf stacks 3' to inspect stack backtraces.");
    } else if let Some(n) = vt_num {
        pprintln!("\nCorgOS tty{n}");
    } else {
        pprintln!("\nCorgOS");
        pprintln!("Type 'help' for commands, 'dmesg' for logs, Alt+1..9 for consoles.");
    }

    // Run `/etc/rc.sh` on startup when present and not suppressed.
    if !no_rc {
        if let Ok(script) = posix::read_file_to_string("/etc/rc.sh") {
            for line in script.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    pprintln!("+ {trimmed}");
                    if execute_line(trimmed, &mut history) {
                        break;
                    }
                }
            }
        }
    }

    if let Ok(saved) = posix::read_file_to_string(HISTORY_PATH) {
        history.load_from_text(&saved);
    }

    let interactive_tty = posix::isatty(0);
    let mut editor = LineEditor::new();
    let mut pending_in: VecDeque<u8> = VecDeque::new();
    let mut raw_buf = [0u8; 256];
    let mut plain_line = String::new();

    loop {
        let cwd = posix::getcwd();
        let prompt = if is_tty1 {
            format!("corgos[tty1]:{cwd}$ ")
        } else if let Some(n) = vt_num {
            format!("corgos[tty{n}]:{cwd}$ ")
        } else {
            format!("corgos:{cwd}$ ")
        };
        pprint!("{prompt}");

        let submitted = if interactive_tty {
            let Some(line) = read_line_interactive(&prompt, &mut editor, &history, &mut pending_in)
            else {
                pprintln!("");
                posix::exit(0);
            };
            line
        } else {
            plain_line.clear();
            let mut eof = false;
            loop {
                let n = posix::read(0, &mut raw_buf);
                if n <= 0 {
                    eof = true;
                    break;
                }
                let chunk = core::str::from_utf8(&raw_buf[..n as usize]).unwrap_or("");
                plain_line.push_str(chunk);
                if plain_line.ends_with('\n') {
                    break;
                }
            }
            if eof && plain_line.is_empty() {
                posix::exit(0);
            }
            plain_line.clone()
        };

        let trimmed = submitted.trim();
        let effective = if let Some(expanded) = history.expand(trimmed) {
            pprintln!("{expanded}");
            expanded
        } else {
            String::from(trimmed)
        };
        if !effective.is_empty() && !effective.starts_with('#') {
            if effective != "history -c" {
                let prev_len = history.len();
                let prev_last = history.entries().last().cloned();
                history.push(&effective);
                if history.len() != prev_len || history.entries().last() != prev_last.as_ref() {
                    save_history(&history);
                }
            }
            execute_line(&effective, &mut history);
        }
    }
}
