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

/// Tokenize a shell command line, treating `|`, `>`, `>>`, `<`, `;`, and `&` as operators
/// outside single/double quotes.
pub fn tokenize_shell_line(line: &str) -> Vec<String> {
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
            (None, '|' | '>' | '<' | ';' | '&') => {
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
    // Merge adjacent `>` `>` into `>>`.
    let mut merged = Vec::with_capacity(out.len());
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

/// Split a token sequence into `(command_tokens, run_in_background)` segments separated by `;` and `&`.
pub fn split_command_segments(tokens: &[String]) -> Vec<(Vec<String>, bool)> {
    let mut out = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    for tok in tokens {
        match tok.as_str() {
            ";" => {
                if !cur.is_empty() {
                    out.push((core::mem::take(&mut cur), false));
                }
            }
            "&" => {
                if !cur.is_empty() {
                    out.push((core::mem::take(&mut cur), true));
                }
            }
            _ => cur.push(tok.clone()),
        }
    }
    if !cur.is_empty() {
        out.push((cur, false));
    }
    out
}

/// Format tokens back into a concise display string for job table listings.
pub fn format_job_cmd(tokens: &[String]) -> String {
    tokens.join(" ")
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
    fn tokenize_and_split_background_commands() {
        let toks = tokenize_shell_line("sleep 10& echo hi; ping 1.1.1.1 & ls -la");
        let segs = split_command_segments(&toks);
        assert_eq!(segs.len(), 4);
        assert_eq!(segs[0], (alloc::vec![String::from("sleep"), String::from("10")], true));
        assert_eq!(segs[1], (alloc::vec![String::from("echo"), String::from("hi")], false));
        assert_eq!(segs[2], (alloc::vec![String::from("ping"), String::from("1.1.1.1")], true));
        assert_eq!(segs[3], (alloc::vec![String::from("ls"), String::from("-la")], false));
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
