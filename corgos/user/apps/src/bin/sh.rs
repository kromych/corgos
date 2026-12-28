//! Interactive POSIX shell (`/bin/sh`).
//!
//! Supports pipelines (`|`), input/output redirection (`<`, `>`, `>>`),
//! command lists (`;`, `&&`, `||`), background execution (`&`), POSIX job control
//! (`jobs [-l]`, `fg [%id]`, `bg [%id]`, `Ctrl-Z` `SIGTSTP`, `wait`),
//! `-c <cmd>`, `--tty1`, `--vt <n>`, `--no-rc`, startup execution of `/etc/rc.sh`,
//! interactive line editing and persistent command history (`Up`/`Down`,
//! `Left`/`Right`, `Home`/`End`, `Ctrl-A`/`E`/`K`/`U`/`W`/`L`, `!!`, `!<n>`),
//! and builtins (`cd`, `pwd`, `clear`, `history`, `help`, `exit`, `sync`).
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
use corgos_abi::posix::{
    signal_name, wifstopped, wstopsig, PollFd, O_APPEND, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY,
    POLLIN, SIGCONT, SIGINT, SIGKILL, S_IFDIR, S_IFMT, S_IFREG, WCONTINUED, WNOHANG, WUNTRACED,
};
use corgos_elf_posix::auth::{find_user_by_uid, parse_passwd};
use corgos_elf_posix::job_control::{
    format_job_line, parse_shell_line, shell_status, JobState, JobTable, Pipeline, SimpleCmd, SHELL_BUILTINS,
};
use corgos_elf_posix::line_edit::{
    compute_completion, extract_completion_context, format_completion_columns, quote_completion,
    CommandHistory,
    CompletionOutcome, LineEditor, LineEvent,
};
use libposix::{self as posix, pprint, pprintln};

const HISTORY_MAX_ENTRIES: usize = 256;

#[derive(Clone, Copy)]
struct IdleSaver {
    local: Option<u32>,
    force_pty: bool,
}

impl IdleSaver {
    fn seconds(self) -> u32 {
        if self.force_pty || self.local == Some(0) {
            return 0;
        }
        posix::console_idle_timeout().map_or(0, |default| self.local.unwrap_or(default))
    }
}

fn user_home_dir() -> String {
    let euid = posix::geteuid();
    if let Ok(text) = posix::read_file_to_string("/etc/passwd") {
        let users = parse_passwd(&text);
        if let Some(u) = find_user_by_uid(&users, euid) {
            return u.home.clone();
        }
    }
    if euid == 0 {
        String::from("/root")
    } else {
        String::from("/tmp")
    }
}

fn user_history_path() -> String {
    let home = user_home_dir();
    if home == "/" {
        String::from("/.sh_history")
    } else {
        format!("{}/.sh_history", home.trim_end_matches('/'))
    }
}

fn resolve_cmd_path(cmd: &str) -> String {
    if cmd.contains('/') {
        String::from(cmd)
    } else {
        format!("/bin/{cmd}")
    }
}

struct Outcome {
    code: i32,
    stop: bool,
}

impl Outcome {
    fn exit(code: i32) -> Self {
        Self { code, stop: false }
    }
}

fn save_history(history: &CommandHistory) {
    let path = user_history_path();
    let fd = posix::open(&path, O_WRONLY | O_CREAT | O_TRUNC, 0o600);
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

/// Reap any exited/stopped/continued background children without blocking and print completion lines.
fn reap_background_jobs(jobs: &mut JobTable, print_notes: bool) {
    loop {
        match posix::waitpid(-1, WNOHANG | WUNTRACED | WCONTINUED) {
            Ok((0, _)) | Err(_) => break,
            Ok((pid, status)) => {
                jobs.apply_wait_status(pid, status);
            }
        }
    }
    let notes = jobs.drain_completed_notifications();
    if print_notes {
        for line in notes {
            pprintln!("{line}");
        }
    }
}

/// Wait for a foreground job (`pids`) until all stages exit or any stage is stopped by `Ctrl+Z`.
/// The final stage determines the pipeline status. Ctrl-C or Ctrl-Z ends the list.
fn wait_foreground_job(
    pids: &[u32],
    cmd_text: &str,
    existing_job_id: Option<u32>,
    jobs: &mut JobTable,
) -> Outcome {
    if pids.is_empty() {
        return Outcome::exit(1);
    }
    let leader = pids[0];
    let _ = posix::set_fg_pid(leader);
    let mut result = Outcome::exit(1);
    let mut stopped_sig: Option<i32> = None;

    for &cpid in pids {
        // Skip stages already marked exited in an existing job brought back with `fg`.
        if let Some(jid) = existing_job_id {
            if let Some(j) = jobs.get(jid) {
                if let Some(pos) = j.pids.iter().position(|&p| p == cpid) {
                    if j.exited[pos] {
                        continue;
                    }
                }
            }
        }
        match posix::waitpid(cpid as i32, WUNTRACED) {
            Ok((wpid, status)) => {
                if wifstopped(status) {
                    let sig = wstopsig(status);
                    stopped_sig = Some(sig);
                    if existing_job_id.is_some() {
                        jobs.apply_wait_status(wpid, status);
                    }
                    break;
                }
                if existing_job_id.is_some() {
                    jobs.apply_wait_status(wpid, status);
                }
                result.code = shell_status(status);
                let sig = status & 0x7F;
                if sig == SIGINT {
                    result.stop = true;
                } else if sig != 0 {
                    let sname = signal_name(sig).unwrap_or("?");
                    let dumped = if (status & 0x80) != 0 {
                        " (core dumped)"
                    } else {
                        ""
                    };
                    pprintln!("sh: pid {wpid} terminated by SIG{sname}({sig}){dumped}");
                }
            }
            Err(_) => result.code = 1,
        }
    }

    let _ = posix::set_fg_pid(0);

    if let Some(sig) = stopped_sig {
        let jid = if let Some(id) = existing_job_id {
            jobs.set_state(id, JobState::Stopped(sig));
            id
        } else {
            jobs.add_job(pids.to_vec(), String::from(cmd_text), JobState::Stopped(sig))
        };
        if let Some(j) = jobs.get(jid) {
            let mark = jobs.marker(jid);
            pprintln!("{}", format_job_line(j, mark, false));
        }
        return Outcome { code: 128 + sig, stop: true };
    }
    if let Some(id) = existing_job_id {
        jobs.remove_job(id);
    }
    if result.stop {
        result.code = 128 + SIGINT;
    }
    result
}

fn run_builtin(
    cmd: &SimpleCmd,
    history: &mut CommandHistory,
    jobs: &mut JobTable,
    saver: &mut IdleSaver,
) -> Option<Outcome> {
    let ok = Some(Outcome::exit(0));
    let failed = Some(Outcome::exit(1));
    match cmd.argv[0].as_str() {
        "true" | ":" => ok,
        "false" => failed,
        "screensaver" => match cmd.argv.get(1).map(String::as_str) {
            Some("off") => {
                saver.local = Some(0);
                pprintln!("screensaver: idle auto-start disabled");
                ok
            }
            Some("-t" | "--timeout") => {
                if let Some(val) = cmd.argv.get(2) {
                    if val == "default" {
                        saver.local = None;
                    } else if val == "off" {
                        saver.local = Some(0);
                    } else if let Ok(sec) = val.parse::<u32>() {
                        saver.local = Some(if sec == 0 { 0 } else { sec.clamp(5, 86400) });
                    } else {
                        pprintln!("screensaver: invalid timeout '{val}'");
                        return failed;
                    }
                }
                let seconds = saver.seconds();
                if seconds == 0 {
                    pprintln!("screensaver: idle timeout is disabled");
                } else {
                    pprintln!("screensaver: idle timeout is {seconds}s");
                }
                ok
            }
            _ => None,
        },
        "cd" => {
            let home = user_home_dir();
            let target = cmd.argv.get(1).map_or(home.as_str(), |s| s.as_str());
            if posix::chdir(target) < 0 {
                pprintln!("cd: cannot enter '{target}'");
                return failed;
            }
            ok
        }
        "umask" => {
            if let Some(arg) = cmd.argv.get(1) {
                if let Ok(m) = u32::from_str_radix(arg, 8) {
                    if m <= 0o777 {
                        let _ = posix::umask(m);
                    } else {
                        pprintln!("umask: invalid octal mask '{arg}'");
                        return failed;
                    }
                } else {
                    pprintln!("umask: invalid octal mask '{arg}'");
                    return failed;
                }
            } else {
                let cur = posix::umask(0o022);
                let _ = posix::umask(cur);
                pprintln!("{cur:04o}");
            }
            ok
        }
        "pwd" => {
            pprintln!("{}", posix::getcwd());
            ok
        }
        "clear" => {
            Some(Outcome::exit(i32::from(posix::write(1, b"\x1b[2J\x1b[H") < 0)))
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
            ok
        }
        "jobs" => {
            reap_background_jobs(jobs, true);
            let show_pids = cmd.argv.iter().skip(1).any(|a| a == "-l");
            for line in jobs.format_listing(show_pids) {
                pprintln!("{line}");
            }
            ok
        }
        "fg" => {
            reap_background_jobs(jobs, true);
            let spec = cmd.argv.get(1).map(String::as_str);
            let Some(jid) = jobs.resolve_spec(spec) else {
                pprintln!("fg: no such job");
                return failed;
            };
            let (live_pids, all_pids, cmd_text) = match jobs.get(jid) {
                Some(j) => (j.live_pids(), j.pids.clone(), j.cmd.clone()),
                None => return failed,
            };
            pprintln!("{cmd_text}");
            jobs.set_state(jid, JobState::Running);
            for &pid in &live_pids {
                let _ = posix::kill(pid, SIGCONT);
            }
            Some(wait_foreground_job(&all_pids, &cmd_text, Some(jid), jobs))
        }
        "bg" => {
            reap_background_jobs(jobs, true);
            let spec = cmd.argv.get(1).map(String::as_str);
            let Some(jid) = jobs.resolve_spec(spec) else {
                pprintln!("bg: no such job");
                return failed;
            };
            let (live_pids, cmd_text) = match jobs.get(jid) {
                Some(j) => (j.live_pids(), j.cmd.clone()),
                None => return failed,
            };
            jobs.set_state(jid, JobState::Running);
            for &pid in &live_pids {
                let _ = posix::kill(pid, SIGCONT);
            }
            let mark = jobs.marker(jid);
            pprintln!("[{jid}]{mark} {cmd_text} &");
            ok
        }
        "help" => {
            pprintln!("CorgOS shell");
            pprintln!("Console idle timer: screensaver -t [SEC|default], screensaver off");
            pprintln!("Builtins: true, false, cd, pwd, clear, history [-c], jobs [-l], fg [%n], bg [%n], wait, help, exit, sync");
            pprintln!("Utilities: ls, cat, echo, mkdir, rm, stat, uname, hostname, ddns, date, ntpdate, sleep, jail, perf, btop,");
            pprintln!("           nano, su, sudo, passwd, useradd,");
            pprintln!("           desktop, display, screenshot, screensaver, dmesg, ip, ping, ps, kill, free, du, tree, uptime,");
            pprintln!("           iostat, netstat, lspci, lsusb, lsblk, mkfs, e2fsck, iso, dd, mount, umount, reboot, poweroff, shutdown, sshd, ssh, scp, fetch, cowsay, volume, bark, aynid, pkgget");
            pprintln!("Keys: Tab autocomplete, Up/Down history, Left/Right/Home/End edit, Ctrl-C interrupt, Ctrl-Z suspend, Ctrl-L clear, Alt+1..9 consoles, Alt+-/+/= audio");
            pprintln!("Supports: pipes (|), redirection (>, >>, <), chaining (; && ||), background jobs (&)");
            ok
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
            Some(Outcome::exit(i32::from(posix::sync() < 0)))
        }
        "wait" => {
            if let Some(arg) = cmd.argv.get(1) {
                let pids = if arg.starts_with('%') {
                    let Some(job) = jobs.resolve_spec(Some(arg)).and_then(|id| jobs.get(id)) else {
                        pprintln!("wait: no such job '{arg}'");
                        return failed;
                    };
                    job.live_pids()
                } else if let Ok(pid) = arg.parse::<u32>() {
                    alloc::vec![pid]
                } else {
                    return failed;
                };
                let mut code = 0;
                for pid in pids {
                    let Ok((wpid, st)) = posix::waitpid(pid as i32, 0) else { return failed };
                    jobs.apply_wait_status(wpid, st);
                    code = shell_status(st);
                }
                let _ = jobs.drain_completed_notifications();
                return Some(Outcome::exit(code));
            }
            while let Ok((wpid, status)) = posix::waitpid(-1, 0) {
                jobs.apply_wait_status(wpid, status);
                if (status & 0x7F) == SIGINT {
                    break;
                }
            }
            let _ = jobs.drain_completed_notifications();
            ok
        }
        _ => None,
    }
}

fn redirect_fd(src: i32, dst: i32) {
    if src != dst {
        if posix::dup2(src, dst) < 0 {
            posix::exit(1);
        }
        posix::close(src);
    }
}

fn exec_simple_in_child(cmd: &SimpleCmd) -> ! {
    if let Some(ref in_path) = cmd.redir_in {
        let fd = posix::open(in_path, O_RDONLY, 0);
        if fd < 0 {
            pprintln!("sh: cannot open '{in_path}'");
            posix::exit(1);
        }
        redirect_fd(fd, 0);
    }
    if let Some((ref out_path, append)) = cmd.redir_out {
        let flags = O_WRONLY | O_CREAT | if append { O_APPEND } else { O_TRUNC };
        let fd = posix::open(out_path, flags, 0o644);
        if fd < 0 {
            pprintln!("sh: cannot open '{out_path}' for write");
            posix::exit(1);
        }
        redirect_fd(fd, 1);
    }
    match cmd.argv[0].as_str() {
        "true" | ":" => posix::exit(0),
        "false" => posix::exit(1),
        _ => {}
    }
    let path = resolve_cmd_path(&cmd.argv[0]);
    let refs: Vec<&str> = cmd.argv.iter().map(|s| s.as_str()).collect();
    let rc = posix::execve(&path, &refs);
    let (status, reason) = corgos_elf_posix::exec_error::classify(&path, rc);
    let _ = posix::write(2, format!("sh: {}: {reason}\n", cmd.argv[0]).as_bytes());
    posix::exit(status);
}

fn run_pipeline(
    pipeline: Pipeline,
    history: &mut CommandHistory,
    jobs: &mut JobTable,
    saver: &mut IdleSaver,
) -> Outcome {
    let Pipeline { stages, background, text, .. } = pipeline;
    if !background && stages.len() == 1 {
        let cmd = &stages[0];
        if cmd.redir_in.is_none() && cmd.redir_out.is_none() {
            if let Some(result) = run_builtin(cmd, history, jobs, saver) {
                return result;
            }
        }
    }

    let mut prev_read_fd = None;
    let mut child_pids = Vec::new();
    for (idx, cmd) in stages.iter().enumerate() {
        let next_pipe = if idx + 1 == stages.len() {
            None
        } else if let Ok(pair) = posix::pipe() {
            Some(pair)
        } else {
            break;
        };
        let pid = posix::fork_job(!background && idx == 0);
        if pid == 0 {
            if let Some(rfd) = prev_read_fd {
                redirect_fd(rfd, 0);
            }
            if let Some((nr, nw)) = next_pipe {
                posix::close(nr);
                redirect_fd(nw, 1);
            }
            exec_simple_in_child(cmd);
        }
        if let Some(rfd) = prev_read_fd.take() {
            posix::close(rfd);
        }
        if let Some((nr, nw)) = next_pipe {
            posix::close(nw);
            prev_read_fd = Some(nr);
        }
        if pid < 0 {
            break;
        }
        child_pids.push(pid as u32);
    }
    if child_pids.len() != stages.len() {
        if let Some(fd) = prev_read_fd {
            posix::close(fd);
        }
        for pid in child_pids {
            let _ = posix::kill(pid, SIGKILL);
            let _ = posix::waitpid(pid as i32, 0);
        }
        if !background {
            let _ = posix::set_fg_pid(0);
        }
        pprintln!("sh: cannot start pipeline");
        return Outcome::exit(1);
    }
    if background {
        let last = child_pids.last().copied().unwrap_or(0);
        let jid = jobs.add_job(child_pids, text, JobState::Running);
        pprintln!("[{jid}] {last}");
        Outcome::exit(0)
    } else {
        wait_foreground_job(&child_pids, &text, None, jobs)
    }
}

fn execute_line(
    line: &str,
    history: &mut CommandHistory,
    jobs: &mut JobTable,
    saver: &mut IdleSaver,
) -> Outcome {
    let mut result = Outcome::exit(0);
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return result;
    }
    let pipelines = match parse_shell_line(trimmed) {
        Ok(pipelines) => pipelines,
        Err(reason) => {
            pprintln!("sh: syntax error: {reason}");
            return Outcome { code: 2, stop: true };
        }
    };
    // Equal precedence, evaluated left-to-right. Skipping a command leaves
    // the status of the last pipeline actually executed intact.
    for pipeline in pipelines {
        if pipeline.run_if.accepts(result.code) {
            result = run_pipeline(pipeline, history, jobs, saver);
            if result.stop {
                break;
            }
        }
    }
    result
}

fn run_idle_screensaver() {
    let pid = posix::fork();
    if pid == 0 {
        posix::execve("/bin/screensaver", &["screensaver", "--idle"]);
        posix::exit(0);
    } else if pid > 0 {
        let _ = posix::waitpid(pid, 0);
    }
}

fn list_dir_names(dir: &str) -> Vec<(String, u8)> {
    let mut names = Vec::new();
    if let Ok(ents) = posix::getdents(dir) {
        for ent in ents {
            let nlen = (ent.d_namlen as usize).min(ent.d_name.len());
            if let Ok(name) = core::str::from_utf8(&ent.d_name[..nlen]) {
                if !matches!(name, "" | "." | "..") && !name.chars().any(char::is_control) {
                    names.push((String::from(name), ent.d_type));
                }
            }
        }
    }
    names
}

fn handle_tab_completion(prompt: &str, editor: &mut LineEditor, out_buf: &mut Vec<u8>) {
    let ctx = extract_completion_context(editor.buffer_str(), editor.cursor());
    let mut candidates: Vec<String> = Vec::new();
    let (dir_prefix, match_prefix, is_path_mode) = if ctx.is_command_pos {
        for &b in SHELL_BUILTINS {
            candidates.push(String::from(b));
        }
        for (name, _) in list_dir_names("/bin") {
            candidates.push(name);
        }
        (String::new(), ctx.token.clone(), false)
    } else {
        let (dir_disp, search_dir, base_prefix) = match ctx.token.rfind('/') {
            Some(slash) => {
                let disp = &ctx.token[..=slash];
                let sdir = if slash == 0 { "/" } else { &ctx.token[..slash] };
                (String::from(disp), String::from(sdir), String::from(&ctx.token[slash + 1..]))
            }
            None => (String::new(), posix::getcwd(), ctx.token.clone()),
        };
        let show_hidden = base_prefix.starts_with('.');
        for (name, dtype) in list_dir_names(&search_dir) {
            if !name.starts_with(&base_prefix) || (!show_hidden && name.starts_with('.')) {
                continue;
            }
            // Trust known dirent types. Follow symlinks and resolve unknown types only on matches.
            let is_dir = match dtype {
                2 => true,
                1 | 3..=6 => false,
                _ => {
                    let path = format!("{}/{name}", search_dir.trim_end_matches('/'));
                    posix::stat(&path).is_ok_and(|st| (st.st_mode & S_IFMT) == S_IFDIR)
                }
            };
            if is_dir {
                candidates.push(format!("{name}/"));
            } else {
                candidates.push(name);
            }
        }
        (dir_disp, base_prefix, true)
    };

    match compute_completion(&match_prefix, &candidates) {
        CompletionOutcome::None => {}
        CompletionOutcome::Unique(chosen) => {
            let mut repl = quote_completion(&format!("{dir_prefix}{chosen}"));
            if (!is_path_mode || !chosen.ends_with('/'))
                && !editor.buffer_str()[ctx.token_end..].starts_with([' ', '\t'])
            {
                repl.push(' ');
            }
            out_buf.clear();
            editor.replace_range(ctx.token_start, ctx.token_end, &repl, prompt, out_buf);
            if !out_buf.is_empty() {
                let _ = posix::write(1, out_buf);
            }
        }
        CompletionOutcome::CommonPrefix { prefix, .. } => {
            let repl = quote_completion(&format!("{dir_prefix}{prefix}"));
            out_buf.clear();
            editor.replace_range(ctx.token_start, ctx.token_end, &repl, prompt, out_buf);
            if !out_buf.is_empty() {
                let _ = posix::write(1, out_buf);
            }
        }
        CompletionOutcome::Ambiguous(matches) => {
            let cols = posix::tty_size(1).map(|(c, _)| c).unwrap_or(80);
            let grid = format_completion_columns(&matches, cols);
            let _ = posix::write(1, b"\n");
            let _ = posix::write(1, grid.as_bytes());
            out_buf.clear();
            editor.redraw(prompt, out_buf);
            if !out_buf.is_empty() {
                let _ = posix::write(1, out_buf);
            }
        }
    }
}

fn read_line_interactive(
    prompt: &str,
    editor: &mut LineEditor,
    history: &CommandHistory,
    pending_in: &mut VecDeque<u8>,
    saver: IdleSaver,
) -> Option<String> {
    let mut saver_idle_sec = saver.seconds();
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
                LineEvent::Complete => {
                    handle_tab_completion(prompt, editor, &mut out_buf);
                }
                LineEvent::Submit(line) => break 'outer Some(line),
                LineEvent::Interrupt => {
                    pprint!("{prompt}");
                }
                LineEvent::Eof => break 'outer None,
            }
        }
        if saver_idle_sec > 0 {
            let mut pfds = [PollFd {
                fd: 0,
                events: POLLIN,
                revents: 0,
            }];
            let wait_ms = saver_idle_sec.saturating_mul(1000).min(i32::MAX as u32) as i32;
            let rc = posix::poll_timeout(&mut pfds, wait_ms);
            if rc == 0 {
                // A VT switch or system policy change can occur during poll.
                let current = saver.seconds();
                if current != saver_idle_sec {
                    saver_idle_sec = current;
                    continue;
                }
                run_idle_screensaver();
                let _ = posix::set_tty_mode(0, false, false);
                let cur_text = editor.buffer_str();
                pprint!("{prompt}{cur_text}");
                let back = editor.tail_display_cols();
                if back > 0 {
                    let seq = format!("\x1b[{back}D");
                    let _ = posix::write(1, seq.as_bytes());
                }
                continue;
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

fn trusted_startup_script() -> bool {
    [("/", S_IFDIR), ("/etc", S_IFDIR), ("/etc/rc.sh", S_IFREG)]
        .iter()
        .all(|&(path, kind)| {
            posix::lstat(path).is_ok_and(|st| {
                st.st_dev == 1 && st.st_uid == 0 && st.st_mode & (S_IFMT | 0o022) == kind
                    && (kind != S_IFREG || st.st_nlink == 1)
            })
        })
}

fn login(args: &[String]) -> ! {
    loop {
        if let Ok((uid, _)) = posix::console_login() {
            if uid != 0 {
                let _ = posix::chdir(&user_home_dir());
            }
            // Drop the entire boot shell, including its history, jobs, and
            // privileged address space. The server keeps the console role.
            let argv: Vec<&str> = args.iter().map(String::as_str).collect();
            posix::execve("/bin/sh", &argv);
            pprintln!("login: cannot start shell");
            posix::exit(1);
        }
        pprintln!("Login incorrect");
        posix::nanosleep(1_000_000_000);
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    // Only posixd can designate a console. No command-line flag, including
    // --pty or -c, can suppress authentication for a new console.
    let needs_login = posix::console_login_required().unwrap_or_else(|_| posix::exit(1));
    let mut history = CommandHistory::new(HISTORY_MAX_ENTRIES);
    let mut jobs = JobTable::new();
    let mut saver = IdleSaver { local: None, force_pty: false };
    if !needs_login && args.get(1).is_some_and(|arg| arg == "-c") {
        let Some(line) = args.get(2) else { posix::exit(2) };
        let result = execute_line(line, &mut history, &mut jobs, &mut saver);
        posix::exit(result.code);
    }
    if !needs_login {
        if let Some(path) = args.get(1).filter(|arg| !arg.starts_with('-')) {
            let Ok(script) = posix::read_file_to_string(path) else {
                pprintln!("sh: cannot read '{path}'");
                posix::exit(1);
            };
            let mut result = Outcome::exit(0);
            for line in script.lines().map(str::trim) {
                if !line.is_empty() && !line.starts_with('#') {
                    result = execute_line(line, &mut history, &mut jobs, &mut saver);
                    if result.stop {
                        break;
                    }
                }
            }
            posix::exit(result.code);
        }
    }
    let is_tty1 = args.iter().any(|a| a == "--tty1");
    let force_pty = args.iter().any(|a| a == "--pty");
    let vt_num: Option<u8> = args
        .windows(2)
        .find(|w| w[0] == "--vt")
        .and_then(|w| w[1].parse::<u8>().ok())
        .filter(|&n| (1..=9).contains(&n));
    let no_rc = is_tty1 || force_pty || vt_num.is_some() || args.iter().any(|a| a == "--no-rc");
    saver.force_pty = force_pty;

    // Only the primary boot shell runs the trusted startup script, once.
    if needs_login && posix::getpid() == 1 && !no_rc && trusted_startup_script() {
        if let Ok(script) = posix::read_file_to_string("/etc/rc.sh") {
            for line in script.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    pprintln!("+ {trimmed}");
                    if execute_line(trimmed, &mut history, &mut jobs, &mut saver).stop {
                        break;
                    }
                }
            }
        }
    }

    if needs_login {
        login(&args);
    }
    if is_tty1 {
        pprintln!("\nCorgOS tty1");
        pprintln!("Type 'perf top' or 'perf stacks 3' to inspect stack backtraces.");
    } else if let Some(n) = vt_num {
        pprintln!("\nCorgOS tty{n}");
    } else {
        pprintln!("\nCorgOS");
        pprintln!("Type 'help' for commands, 'dmesg' for logs, Alt+1..9 for consoles.");
    }

    let hist_path = user_history_path();
    if let Ok(saved) = posix::read_file_to_string(&hist_path) {
        history.load_from_text(&saved);
    }

    let interactive_tty = force_pty || posix::isatty(0);
    let mut editor = LineEditor::new();
    let mut pending_in: VecDeque<u8> = VecDeque::new();
    let mut raw_buf = [0u8; 256];
    let mut plain_line = String::new();

    loop {
        reap_background_jobs(&mut jobs, interactive_tty);
        let cwd = posix::getcwd();
        let host = posix::gethostname();
        let sigil = if posix::geteuid() == 0 { '#' } else { '$' };
        let prompt = if is_tty1 {
            format!("{host}[tty1]:{cwd}{sigil} ")
        } else if let Some(n) = vt_num {
            format!("{host}[tty{n}]:{cwd}{sigil} ")
        } else {
            format!("{host}:{cwd}{sigil} ")
        };
        pprint!("{prompt}");

        let submitted = if interactive_tty {
            let Some(line) = read_line_interactive(
                &prompt,
                &mut editor,
                &history,
                &mut pending_in,
                saver,
            ) else {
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
            execute_line(&effective, &mut history, &mut jobs, &mut saver);
        }
    }
}
