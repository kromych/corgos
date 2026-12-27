//! POSIX shell job-control table and command-list parser (`#![forbid(unsafe_code)]`).
//!
//! Tracks background (`&`) and suspended (`Ctrl+Z` / `SIGTSTP`) jobs with
//! POSIX job IDs (`[1]`, `[2]`, ...), current (`+`) / previous (`-`) job markers,
//! `%n` / `%+` / `%%` / `%-` job specifiers, and multi-stage pipeline PID tracking.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::posix::{signal_name, wifcontinued, wifstopped, wstopsig};

/// Session and terminal facts supplied by posixd, never by the calling program.
#[derive(Clone, Copy)]
pub struct ConsoleJob {
    pub parent: u32,
    pub foreground: u32,
    pub session: u32,
    pub controlling_tty: Option<u8>,
    pub stdin: Option<u8>,
    pub running: bool,
    pub jailed: bool,
    pub origin_uid: u32,
    pub euid: u32,
    pub desktop: bool,
}

/// Follow the active login's foreground choices, checking both ends of
/// each parent-child edge. A background subshell cannot promote itself.
/// Only the login owner can run an unprivileged desktop. An authorized
/// command through sudo retains the original login identity.
pub fn foreground_console_job(
    leader: u32,
    tty: u8,
    requester: u32,
    limit: usize,
    lookup: impl FnMut(u32) -> Option<ConsoleJob>,
) -> bool {
    foreground_login_job(leader, tty, requester, limit, lookup)
        .is_some_and(|job| job.euid == 0 || job.desktop && job.euid == job.origin_uid)
}

/// The camera policy also checks both output descriptors, which need not
/// be terminals for ordinary display clients.
#[derive(Clone, Copy)]
pub struct CameraJob {
    pub job: ConsoleJob,
    pub uid: u32,
    pub multiplexed: bool,
    pub stdout: Option<u8>,
    pub stderr: Option<u8>,
}

pub fn foreground_camera_job(
    leader: u32,
    tty: u8,
    requester: u32,
    limit: usize,
    mut lookup: impl FnMut(u32) -> Option<CameraJob>,
) -> Option<ConsoleJob> {
    foreground_login_job(leader, tty, requester, limit, |pid| {
        let c = lookup(pid)?;
        if c.multiplexed || c.uid != c.job.euid || (c.uid != c.job.origin_uid && c.uid != 0)
            || c.stdout != Some(tty) || c.stderr != Some(tty)
        {
            return None;
        }
        Some(c.job)
    })
}

/// Verify the foreground chain independently of any device's UID policy.
fn foreground_login_job(
    leader: u32,
    tty: u8,
    requester: u32,
    limit: usize,
    mut lookup: impl FnMut(u32) -> Option<ConsoleJob>,
) -> Option<ConsoleJob> {
    if leader == 0 || requester == 0 {
        return None;
    }
    let mut current = leader;
    let mut parent = None;
    let mut login_uid = None;
    for _ in 0..limit {
        let job = lookup(current)?;
        let owner = *login_uid.get_or_insert(job.origin_uid);
        if !job.running || job.jailed || job.session != leader
            || job.origin_uid != owner
            || job.controlling_tty != Some(tty) || job.stdin != Some(tty)
            || parent.is_some_and(|pid| job.parent != pid)
        {
            return None;
        }
        if job.foreground == 0 {
            return (current == requester).then_some(job);
        }
        parent = Some(current);
        current = job.foreground;
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    Running,
    Stopped(i32),
    Done(i32),
}

#[derive(Debug, Clone)]
pub struct JobEntry {
    pub id: u32,
    pub pids: Vec<u32>,
    pub exited: Vec<bool>,
    pub state: JobState,
    pub cmd: String,
    pub notified: bool,
}

impl JobEntry {
    pub fn leader_pid(&self) -> u32 {
        self.pids.first().copied().unwrap_or(0)
    }

    pub fn last_pid(&self) -> u32 {
        self.pids.last().copied().unwrap_or(0)
    }

    pub fn live_pids(&self) -> Vec<u32> {
        self.pids
            .iter()
            .zip(self.exited.iter())
            .filter(|&(_, &ex)| !ex)
            .map(|(&p, _)| p)
            .collect()
    }

    pub fn contains_pid(&self, pid: u32) -> bool {
        self.pids.contains(&pid)
    }
}

pub const SHELL_BUILTINS: &[&str] = &[
    ":",
    "bg",
    "cd",
    "clear",
    "exit",
    "false",
    "fg",
    "help",
    "history",
    "jobs",
    "pwd",
    "screensaver",
    "sync",
    "true",
    "umask",
    "wait",
];

#[derive(Default, Debug)]
pub struct SimpleCmd {
    pub argv: Vec<String>,
    pub redir_in: Option<String>,
    pub redir_out: Option<(String, bool)>, // (path, append)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunIf {
    Always,
    Success,
    Failure,
}

impl RunIf {
    pub fn accepts(self, code: i32) -> bool {
        match self {
            Self::Always => true,
            Self::Success => code == 0,
            Self::Failure => code != 0,
        }
    }
}

#[derive(Debug)]
pub struct Pipeline {
    pub stages: Vec<SimpleCmd>,
    pub text: String,
    pub background: bool,
    pub run_if: RunIf,
}

/// Parse the entire command list before launching any jobs. Recognize operators
/// directly in the unquoted input so a literal argument like '&&' stays a word.
pub fn parse_shell_line(line: &str) -> Result<Vec<Pipeline>, &'static str> {
    let mut pipelines = Vec::new();
    let mut stages = Vec::new();
    let mut cmd = SimpleCmd::default();
    let mut start = 0;
    let mut run_if = RunIf::Always;
    let mut redirect = None;
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut chars = line.char_indices().peekable();
    loop {
        let (idx, ch) = chars.next().unwrap_or((line.len(), '\0'));
        if ch == '\0' {
            if idx < line.len() || quote.is_some() {
                return Err("invalid character or unclosed quote");
            }
        } else if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                word.get_or_insert_default().push(ch);
            }
            continue;
        } else if matches!(ch, '\'' | '"') {
            quote = Some(ch);
            word.get_or_insert_default();
            continue;
        } else if !matches!(ch, ' ' | '\t' | '\n' | '\r' | '|' | '>' | '<' | ';' | '&') {
            word.get_or_insert_default().push(ch);
            continue;
        }

        if let Some(arg) = word.take() {
            match redirect.take() {
                Some("<") => cmd.redir_in = Some(arg),
                Some(op) => cmd.redir_out = Some((arg, op == ">>")),
                None => cmd.argv.push(arg),
            }
        }
        if matches!(ch, ' ' | '\t' | '\r') {
            continue;
        }
        if redirect.is_some() {
            return Err("missing redirection target");
        }
        let mut end = (idx + 1).min(line.len());
        if matches!(ch, '&' | '|' | '>') && chars.next_if(|&(_, c)| c == ch).is_some() {
            end += 1;
        }
        let op = &line[idx..end];
        if matches!(op, "<" | ">" | ">>") {
            redirect = Some(op);
            continue;
        }
        if cmd.argv.is_empty() {
            if stages.is_empty() && run_if == RunIf::Always
                && cmd.redir_in.is_none() && cmd.redir_out.is_none()
            {
                if op.is_empty() {
                    break;
                }
                if ch == '\n' {
                    start = end;
                    continue;
                }
            }
            return Err("missing command");
        }
        stages.push(core::mem::take(&mut cmd));
        if op == "|" {
            continue;
        }
        // A background conditional list needs a subshell owning the whole
        // list. Never silently background just its final command.
        if op == "&" && run_if != RunIf::Always {
            return Err("background conditional lists are unsupported");
        }
        pipelines.push(Pipeline {
            stages: core::mem::take(&mut stages),
            text: String::from(line[start..idx].trim()),
            background: op == "&",
            run_if,
        });
        start = end;
        run_if = match op {
            "&&" => RunIf::Success,
            "||" => RunIf::Failure,
            "" => break,
            _ => RunIf::Always,
        };
    }
    Ok(pipelines)
}

pub fn shell_status(status: i32) -> i32 {
    let sig = status & 0x7f;
    if sig == 0 { (status >> 8) & 0xff } else { 128 + sig }
}

/// POSIX job table with `+` (current) and `-` (previous) job tracking.
#[derive(Debug, Default)]
pub struct JobTable {
    jobs: Vec<JobEntry>,
    /// Most-recently touched job IDs in stack order (last = `+`, second-last = `-`).
    order: Vec<u32>,
}

impl JobTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }

    pub fn jobs(&self) -> &[JobEntry] {
        &self.jobs
    }

    fn alloc_id(&self) -> u32 {
        let mut cand = 1u32;
        while self.jobs.iter().any(|j| j.id == cand) {
            cand += 1;
        }
        cand
    }

    fn touch_order(&mut self, id: u32) {
        self.order.retain(|&x| x != id);
        self.order.push(id);
    }

    pub fn current_job_id(&self) -> Option<u32> {
        self.order
            .iter()
            .rev()
            .copied()
            .find(|&id| self.jobs.iter().any(|j| j.id == id && matches!(j.state, JobState::Stopped(_))))
            .or_else(|| {
                self.order
                    .iter()
                    .rev()
                    .copied()
                    .find(|&id| self.jobs.iter().any(|j| j.id == id))
            })
            .or_else(|| self.jobs.last().map(|j| j.id))
    }

    pub fn previous_job_id(&self) -> Option<u32> {
        let cur = self.current_job_id()?;
        self.order
            .iter()
            .rev()
            .copied()
            .find(|&id| id != cur && self.jobs.iter().any(|j| j.id == id))
            .or_else(|| self.jobs.iter().rev().find(|j| j.id != cur).map(|j| j.id))
    }

    pub fn marker(&self, id: u32) -> char {
        if self.current_job_id() == Some(id) {
            '+'
        } else if self.previous_job_id() == Some(id) {
            '-'
        } else {
            ' '
        }
    }

    pub fn add_job(&mut self, pids: Vec<u32>, cmd: String, state: JobState) -> u32 {
        let id = self.alloc_id();
        let exited = alloc::vec![false; pids.len()];
        self.jobs.push(JobEntry {
            id,
            pids,
            exited,
            state,
            cmd,
            notified: false,
        });
        self.touch_order(id);
        id
    }

    pub fn get(&self, id: u32) -> Option<&JobEntry> {
        self.jobs.iter().find(|j| j.id == id)
    }

    pub fn get_mut(&mut self, id: u32) -> Option<&mut JobEntry> {
        self.jobs.iter_mut().find(|j| j.id == id)
    }

    pub fn set_state(&mut self, id: u32, state: JobState) {
        if let Some(j) = self.jobs.iter_mut().find(|j| j.id == id) {
            j.state = state;
            j.notified = false;
        }
        self.touch_order(id);
    }

    pub fn remove_job(&mut self, id: u32) -> Option<JobEntry> {
        self.order.retain(|&x| x != id);
        let pos = self.jobs.iter().position(|j| j.id == id)?;
        Some(self.jobs.remove(pos))
    }

    /// Resolve a job specifier (`None` / `"%+"` / `"%%"` -> current, `"%-"` -> previous,
    /// `"%n"` / `"n"` -> job ID `n`).
    pub fn resolve_spec(&self, spec: Option<&str>) -> Option<u32> {
        match spec {
            None | Some("%") | Some("%+") | Some("%%") => self.current_job_id(),
            Some("%-") => self.previous_job_id().or_else(|| self.current_job_id()),
            Some(s) => {
                let num_str = s.strip_prefix('%').unwrap_or(s);
                let id = num_str.parse::<u32>().ok()?;
                self.jobs.iter().find(|j| j.id == id).map(|j| j.id)
            }
        }
    }

    /// Apply a `waitpid` status change for `pid` to its owning job.
    /// Returns `Some(job_id)` when a job transitioned state.
    pub fn apply_wait_status(&mut self, pid: u32, status: i32) -> Option<u32> {
        let mut matched_id = None;
        for job in &mut self.jobs {
            if let Some(idx) = job.pids.iter().position(|&p| p == pid) {
                matched_id = Some(job.id);
                if wifstopped(status) {
                    job.state = JobState::Stopped(wstopsig(status));
                    job.notified = false;
                } else if wifcontinued(status) {
                    job.state = JobState::Running;
                    job.notified = false;
                } else {
                    job.exited[idx] = true;
                    if job.exited.iter().all(|&e| e) {
                        job.state = JobState::Done(status);
                        job.notified = false;
                    }
                }
                break;
            }
        }
        if let Some(id) = matched_id {
            self.touch_order(id);
        }
        matched_id
    }

    /// Collect and remove completed (`JobState::Done`) jobs, returning formatted status lines.
    pub fn drain_completed_notifications(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        let done_ids: Vec<u32> = self
            .jobs
            .iter()
            .filter(|j| matches!(j.state, JobState::Done(_)))
            .map(|j| j.id)
            .collect();
        for id in done_ids {
            let mark = self.marker(id);
            if let Some(j) = self.remove_job(id) {
                lines.push(format_job_line(&j, mark, false));
            }
        }
        lines
    }

    /// Format all active jobs for the `jobs [-l]` builtin.
    pub fn format_listing(&self, show_pids: bool) -> Vec<String> {
        self.jobs
            .iter()
            .map(|j| format_job_line(j, self.marker(j.id), show_pids))
            .collect()
    }
}

pub fn format_job_line(job: &JobEntry, mark: char, show_pids: bool) -> String {
    let state_str = match job.state {
        JobState::Running => String::from("Running"),
        JobState::Stopped(sig) => {
            let sname = signal_name(sig).unwrap_or("TSTP");
            format!("Stopped(SIG{sname})")
        }
        JobState::Done(status) => {
            let sig = status & 0x7F;
            if sig != 0 {
                let sname = signal_name(sig).unwrap_or("?");
                format!("Terminated(SIG{sname})")
            } else {
                let code = (status >> 8) & 0xFF;
                if code == 0 {
                    String::from("Done")
                } else {
                    format!("Done({code})")
                }
            }
        }
    };
    let suffix = if matches!(job.state, JobState::Running) {
        " &"
    } else {
        ""
    };
    if show_pids {
        let pids_str: Vec<String> = job.pids.iter().map(|p| format!("{p}")).collect();
        format!(
            "[{}]{} {:<10} {:<20} {}{}",
            job.id,
            mark,
            pids_str.join(","),
            state_str,
            job.cmd,
            suffix
        )
    } else {
        format!("[{}]{}  {:<20} {}{}", job.id, mark, state_str, job.cmd, suffix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use corgos_abi::posix::{make_stopped_status, SIGTSTP, WCONTINUED_STATUS};

    #[test]
    fn camera_requires_direct_stdio_and_a_live_console_chain_even_for_root() {
        for uid in [0, 1000] {
            let leader = CameraJob {
                job: ConsoleJob {
                    parent: 0, foreground: 7, session: 6, controlling_tty: Some(2),
                    stdin: Some(2), running: true, jailed: false, origin_uid: uid, euid: uid,
                    desktop: false,
                },
                uid, multiplexed: false, stdout: Some(2), stderr: Some(2),
            };
            let child = CameraJob { job: ConsoleJob { parent: 6, foreground: 0, ..leader.job }, ..leader };
            let allowed = |login, command| foreground_camera_job(6, 2, 7, 2, |pid| match pid {
                6 => Some(login),
                7 => Some(command),
                _ => None,
            }).is_some();
            assert!(allowed(leader, child));
            for is_login in [false, true] {
                let c = if is_login { leader } else { child };
                for changed in [
                    CameraJob { stdout: None, ..c },
                    CameraJob { stderr: Some(1), ..c },
                    CameraJob { multiplexed: true, ..c },
                    CameraJob { uid: 1001, ..c },
                    CameraJob { job: ConsoleJob { session: 0, ..c.job }, ..c },
                    CameraJob { job: ConsoleJob { stdin: None, ..c.job }, ..c },
                    CameraJob { job: ConsoleJob { controlling_tty: None, ..c.job }, ..c },
                    CameraJob { job: ConsoleJob { running: false, ..c.job }, ..c },
                    CameraJob { job: ConsoleJob { jailed: true, ..c.job }, ..c },
                    CameraJob { job: ConsoleJob { foreground: 8, ..c.job }, ..c },
                    CameraJob { job: ConsoleJob { euid: 1001, ..c.job }, uid: 1001, ..c },
                ] {
                    assert!(!if is_login { allowed(changed, child) } else { allowed(leader, changed) });
                }
            }
        }
    }

    #[test]
    fn conditional_lists_are_foreground_and_left_associative() {
        let commands = parse_shell_line("stresstest&&stresstest --disk16 2048 || recovery; next").unwrap();
        assert_eq!(commands.len(), 4);
        assert!(commands.iter().all(|p| !p.background));
        assert_eq!(commands[1].stages[0].argv, ["stresstest", "--disk16", "2048"]);
        assert!(commands[1].run_if.accepts(0));
        assert!(!commands[1].run_if.accepts(7));
        assert!(!commands[2].run_if.accepts(0));
        assert!(commands[2].run_if.accepts(7));
        assert!(commands[3].run_if.accepts(7));
        assert_eq!(shell_status(7 << 8), 7);
        assert_eq!(shell_status(9), 137);
        assert_eq!(shell_status(0x80 | 11), 139);
    }

    #[test]
    fn preserve_jobs_pipes_redirects_and_quoted_operators() {
        let jobs = parse_shell_line("sleep 10& echo '&&' \"||\" '&' ';' '|' '' | cat >> '>' && echo ok;").unwrap();
        assert_eq!(jobs.len(), 3);
        assert!(jobs[0].background);
        assert_eq!(jobs[0].text, "sleep 10");
        assert!(!jobs[1].background);
        assert_eq!(jobs[1].stages[0].argv, ["echo", "&&", "||", "&", ";", "|", ""]);
        assert_eq!(jobs[1].stages[1].redir_out, Some((String::from(">"), true)));
        assert_eq!(jobs[2].run_if, RunIf::Success);
    }

    #[test]
    fn malformed_lists_are_rejected_before_execution() {
        for line in ["&& a", "a ||", "a && ; b", "a & & b", "a && b &", "a | | b", "a |",
                     "a &&& b", "a ||| b", "a > > b", "a && b <", "a > && b", "a; b 'c"] {
            assert!(parse_shell_line(line).is_err(), "{line}");
        }
    }

    #[test]
    fn job_table_stop_continue_and_reap_lifecycle() {
        let mut jt = JobTable::new();
        let j1 = jt.add_job(alloc::vec![10], String::from("dd if=/dev/zero"), JobState::Running);
        let j2 = jt.add_job(alloc::vec![20, 21], String::from("cat | grep x"), JobState::Running);
        assert_eq!(j1, 1);
        assert_eq!(j2, 2);
        assert_eq!(jt.resolve_spec(None), Some(2));
        assert_eq!(jt.resolve_spec(Some("%-")), Some(1));
        assert_eq!(jt.resolve_spec(Some("%1")), Some(1));

        // Stop job 1 via SIGTSTP: becomes current `+` job because stopped jobs take precedence.
        assert_eq!(jt.apply_wait_status(10, make_stopped_status(SIGTSTP)), Some(1));
        assert_eq!(jt.current_job_id(), Some(1));
        assert_eq!(jt.get(1).unwrap().state, JobState::Stopped(SIGTSTP));

        // Continue job 1 via SIGCONT.
        assert_eq!(jt.apply_wait_status(10, WCONTINUED_STATUS), Some(1));
        assert_eq!(jt.get(1).unwrap().state, JobState::Running);

        // Multi-stage pipeline job 2 only completes when BOTH PIDs exit.
        assert_eq!(jt.apply_wait_status(20, 0), Some(2));
        assert_eq!(jt.get(2).unwrap().state, JobState::Running);
        assert_eq!(jt.apply_wait_status(21, 0), Some(2));
        assert_eq!(jt.get(2).unwrap().state, JobState::Done(0));

        let notes = jt.drain_completed_notifications();
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("Done") && notes[0].contains("cat | grep x"));
        assert_eq!(jt.jobs().len(), 1);
    }
}
