//! Concurrent model: microkernel synchronous endpoint IPC (`Call`/`Recv`/`Reply`)
//! with one-shot `Reply` capabilities.
//!
//! Checks all reachable interleavings of 2 concurrent clients and 1 server:
//! - `ReplyCapUniqueness`: Each active Reply token binds uniquely to 1 caller and is consumed once.
//! - `NoDoubleWakeup`: No client receives two replies for one Call.
//! - `NoLostMessage`: Each call gets its own reply or an explicit failure on transfer errors.
//! - `DeadlockFreedom`: All calls complete without deadlock.

use crate::model_checker::FormalModel;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientPc {
    Ready,
    BlockedOnCall,
    GotReply(u8),
    Aborted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServerPc {
    Idle,
    BlockedOnRecv,
    Processing { client_id: u8, reply_token: u8 },
    Done,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IpcState {
    pub clients: [ClientPc; 2],
    pub server: ServerPc,
    pub sender_q: Vec<(u8, u8)>, // (client_id, reply_token)
    pub reply_active: [bool; 2],
    pub reply_owner: [u8; 2],
    pub completed: u8,
}

pub struct MicrokernelIpcModel {
    transfer_failures: bool,
}

impl IpcState {
    fn abort(mut self, client: usize) -> Self {
        self.reply_active[client] = false;
        self.clients[client] = ClientPc::Aborted;
        self.completed += 1;
        self.server = ServerPc::Idle;
        self
    }
}

impl FormalModel for MicrokernelIpcModel {
    type State = IpcState;

    fn name(&self) -> &'static str {
        "MicrokernelIpc(RendezvousAndOneShotReply)"
    }

    fn initial_states(&self) -> Vec<Self::State> {
        vec![IpcState {
            clients: [ClientPc::Ready, ClientPc::Ready],
            server: ServerPc::Idle,
            sender_q: Vec::new(),
            reply_active: [false, false],
            reply_owner: [0, 0],
            completed: 0,
        }]
    }

    fn next_states(&self, s: &Self::State) -> Vec<(&'static str, Self::State)> {
        let mut out = Vec::new();

        // Client i executes SYS_IPC_CALL:
        for cid in 0..2usize {
            if s.clients[cid] == ClientPc::Ready {
                let mut n = s.clone();
                let tok = cid as u8;
                n.reply_active[cid] = true;
                n.reply_owner[cid] = cid as u8;
                n.clients[cid] = ClientPc::BlockedOnCall;
                if n.server == ServerPc::BlockedOnRecv {
                    // Direct rendezvous handoff
                    n.server = ServerPc::Processing {
                        client_id: cid as u8,
                        reply_token: tok,
                    };
                    if self.transfer_failures {
                        out.push(("kernel:reject_full_cspace", n.clone().abort(cid)));
                    }
                    out.push(("client:call_direct_handoff", n));
                } else {
                    n.sender_q.push((cid as u8, tok));
                    out.push(("client:call_enqueue", n));
                }
            }
        }

        // Server transitions:
        match s.server {
            ServerPc::Idle => {
                if s.completed == 2 {
                    let mut n = s.clone();
                    n.server = ServerPc::Done;
                    out.push(("server:finish", n));
                } else if !s.sender_q.is_empty() {
                    let mut n = s.clone();
                    let (cid, tok) = n.sender_q.remove(0);
                    n.server = ServerPc::Processing {
                        client_id: cid,
                        reply_token: tok,
                    };
                    if self.transfer_failures {
                        out.push(("kernel:reject_full_cspace", n.clone().abort(cid as usize)));
                    }
                    out.push(("server:recv_dequeue", n));
                } else {
                    let mut n = s.clone();
                    n.server = ServerPc::BlockedOnRecv;
                    out.push(("server:recv_block", n));
                }
            }
            ServerPc::BlockedOnRecv => {}
            ServerPc::Processing {
                client_id,
                reply_token,
            } => {
                let mut n = s.clone();
                let tidx = reply_token as usize;
                assert!(n.reply_active[tidx], "double consume of one-shot reply cap");
                n.reply_active[tidx] = false;
                let owner = n.reply_owner[tidx] as usize;
                if self.transfer_failures {
                    out.push(("kernel:reject_bad_reply", n.clone().abort(owner)));
                }
                n.clients[owner] = ClientPc::GotReply(client_id + 10);
                n.completed += 1;
                n.server = ServerPc::Idle;
                out.push(("server:reply_consume_oneshot", n));
            }
            ServerPc::Done => {}
        }

        out
    }

    fn check_invariants(&self, s: &Self::State) -> Result<(), String> {
        let mut completed = 0;
        for cid in 0..2usize {
            let waiting = s.clients[cid] == ClientPc::BlockedOnCall;
            let queued = s.sender_q.iter().filter(|&&(id, _)| id as usize == cid).count();
            let processing = matches!(s.server, ServerPc::Processing { client_id, .. } if client_id as usize == cid);
            if s.reply_active[cid] != waiting || queued + usize::from(processing) != usize::from(waiting) {
                return Err(format!("Unbalanced token or handoff for client {cid}"));
            }
            if matches!(s.clients[cid], ClientPc::GotReply(_) | ClientPc::Aborted) {
                completed += 1;
            }
            if let ClientPc::GotReply(tag) = s.clients[cid] {
                if tag != (cid as u8 + 10) {
                    return Err(format!("Client {cid} received wrong reply tag {tag}"));
                }
            }
        }
        if completed != s.completed {
            return Err("Incorrect completion count".into());
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &Self::State) -> bool {
        s.server == ServerPc::Done && s.completed == 2
            && (self.transfer_failures || !s.clients.contains(&ClientPc::Aborted))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AbaClientPc {
    Ready,
    BlockedOnCall,
    GotReply(u8),
    Killed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AbaServerPc {
    Idle,
    Processing { client_id: u8, slot: u8, gen: u8 },
    Done,
}

/// Models generation-tagged `ReplySlot` reuse under `SYS_ASPACE_KILL` (`cancel_thread_waiters`):
/// 1 shared reply slot (`MAX_REPLIES = 1`) forces immediate slot reuse when client 0 is killed
/// while the server still holds client 0's `(slot, gen)` capability.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReplyAbaState {
    pub clients: [AbaClientPc; 2],
    pub server: AbaServerPc,
    pub sender_q: Vec<(u8, u8, u8)>, // (client_id, slot, gen)
    pub slot_active: bool,
    pub slot_owner: u8,
    pub slot_gen: u8,
    pub next_gen: u8,
}

pub struct ReplyTokenAbaModel;

impl FormalModel for ReplyTokenAbaModel {
    type State = ReplyAbaState;

    fn name(&self) -> &'static str {
        "MicrokernelIpc(GenerationTaggedReplySlotAbaImmunity)"
    }

    fn initial_states(&self) -> Vec<Self::State> {
        vec![ReplyAbaState {
            clients: [AbaClientPc::Ready, AbaClientPc::Ready],
            server: AbaServerPc::Idle,
            sender_q: Vec::new(),
            slot_active: false,
            slot_owner: 0,
            slot_gen: 0,
            next_gen: 1,
        }]
    }

    fn next_states(&self, s: &Self::State) -> Vec<(&'static str, Self::State)> {
        let mut out = Vec::new();

        // Client i executes SYS_IPC_CALL whenever the shared reply slot is free.
        for cid in 0..2usize {
            if s.clients[cid] == AbaClientPc::Ready && !s.slot_active {
                let mut n = s.clone();
                let gen = n.next_gen;
                n.next_gen = n.next_gen.saturating_add(1);
                n.slot_active = true;
                n.slot_owner = cid as u8;
                n.slot_gen = gen;
                n.clients[cid] = AbaClientPc::BlockedOnCall;
                n.sender_q.push((cid as u8, 0, gen));
                out.push(("client:call_alloc_slot", n));
            }
        }

        // Asynchronous `SYS_ASPACE_KILL` (`cancel_thread_waiters`) on client 0 while blocked.
        if s.clients[0] == AbaClientPc::BlockedOnCall {
            let mut n = s.clone();
            n.clients[0] = AbaClientPc::Killed;
            n.sender_q.retain(|&(cid, _, _)| cid != 0);
            if n.slot_active && n.slot_owner == 0 {
                n.slot_active = false;
                n.slot_owner = 0;
            }
            out.push(("kill:cancel_client0_waiters", n));
        }

        // Server transitions:
        match s.server {
            AbaServerPc::Idle => {
                if !s.sender_q.is_empty() {
                    let mut n = s.clone();
                    let (cid, slot, gen) = n.sender_q.remove(0);
                    n.server = AbaServerPc::Processing {
                        client_id: cid,
                        slot,
                        gen,
                    };
                    out.push(("server:recv", n));
                } else if matches!(s.clients[0], AbaClientPc::GotReply(_) | AbaClientPc::Killed)
                    && matches!(s.clients[1], AbaClientPc::GotReply(_))
                {
                    let mut n = s.clone();
                    n.server = AbaServerPc::Done;
                    out.push(("server:finish", n));
                }
            }
            AbaServerPc::Processing {
                client_id,
                slot: _,
                gen,
            } => {
                let mut n = s.clone();
                if n.slot_active && n.slot_gen == gen {
                    // Valid generation: consume slot and deliver reply to exact owner.
                    n.slot_active = false;
                    let owner = n.slot_owner as usize;
                    n.clients[owner] = AbaClientPc::GotReply(client_id + 10);
                    n.server = AbaServerPc::Idle;
                    out.push(("server:reply_valid_gen", n));
                } else {
                    // Stale/revoked generation (e.g. client 0 killed & client 1 reused slot 0):
                    // reject without disturbing any live slot holder.
                    n.server = AbaServerPc::Idle;
                    out.push(("server:reply_reject_stale_gen", n));
                }
            }
            AbaServerPc::Done => {}
        }

        out
    }

    fn check_invariants(&self, s: &Self::State) -> Result<(), String> {
        for (cid, &pc) in s.clients.iter().enumerate() {
            if let AbaClientPc::GotReply(tag) = pc {
                if tag != (cid as u8 + 10) {
                    return Err(format!(
                        "ABA cross-talk: client {cid} received reply tag {tag} meant for another caller"
                    ));
                }
            }
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &Self::State) -> bool {
        s.server == AbaServerPc::Done
            && !s.slot_active
            && matches!(s.clients[0], AbaClientPc::GotReply(10) | AbaClientPc::Killed)
            && s.clients[1] == AbaClientPc::GotReply(11)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AbortClientPc {
    Ready,
    BlockedOnCall,
    GotReply,
    GotRevokedRetry,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AbortServerPc {
    Idle,
    Processing { client_id: u8, gen: u8 },
    Dead,
    Done,
}

/// Models server death mid-IPC while holding a `CapKind::Reply` capability, followed by
/// kernel `abort_reply_token` wakeup (`Err(SysError::Revoked)`) and daemon restart on the
/// same persistent endpoint. Verifies zero caller deadlock and zero stale-generation cross-talk.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReplyAbortState {
    pub clients: [AbortClientPc; 2],
    pub server: AbortServerPc,
    pub sender_q: Vec<(u8, u8)>, // (client_id, gen)
    pub slot_active: bool,
    pub slot_owner: u8,
    pub slot_gen: u8,
    pub next_gen: u8,
    pub server_crashes_left: u8,
}

pub struct ReplyAbortOnServerDeathModel;

impl FormalModel for ReplyAbortOnServerDeathModel {
    type State = ReplyAbortState;

    fn name(&self) -> &'static str {
        "MicrokernelIpc(ServerDeathReplyAbortAndRestart)"
    }

    fn initial_states(&self) -> Vec<Self::State> {
        vec![ReplyAbortState {
            clients: [AbortClientPc::Ready, AbortClientPc::Ready],
            server: AbortServerPc::Idle,
            sender_q: Vec::new(),
            slot_active: false,
            slot_owner: 0,
            slot_gen: 0,
            next_gen: 1,
            server_crashes_left: 2,
        }]
    }

    fn next_states(&self, s: &Self::State) -> Vec<(&'static str, Self::State)> {
        let mut out = Vec::new();

        // Client i executes Call (or retries after Revoked) when the reply slot is free.
        for cid in 0..2usize {
            if matches!(s.clients[cid], AbortClientPc::Ready | AbortClientPc::GotRevokedRetry)
                && !s.slot_active
            {
                let mut n = s.clone();
                let gen = n.next_gen;
                n.next_gen = n.next_gen.saturating_add(1);
                n.slot_active = true;
                n.slot_owner = cid as u8;
                n.slot_gen = gen;
                n.clients[cid] = AbortClientPc::BlockedOnCall;
                n.sender_q.push((cid as u8, gen));
                out.push(("client:call_or_retry", n));
            }
            if s.clients[cid] == AbortClientPc::GotReply {
                let mut n = s.clone();
                n.clients[cid] = AbortClientPc::Done;
                out.push(("client:finish", n));
            }
        }

        match s.server {
            AbortServerPc::Idle => {
                if !s.sender_q.is_empty() {
                    let mut n = s.clone();
                    let (cid, gen) = n.sender_q.remove(0);
                    n.server = AbortServerPc::Processing { client_id: cid, gen };
                    out.push(("server:recv", n));
                } else if s.clients.iter().all(|&c| c == AbortClientPc::Done) {
                    let mut n = s.clone();
                    n.server = AbortServerPc::Done;
                    out.push(("server:done", n));
                }
                if s.server_crashes_left > 0 {
                    let mut n = s.clone();
                    n.server_crashes_left -= 1;
                    n.server = AbortServerPc::Dead;
                    out.push(("server:crash_idle", n));
                }
            }
            AbortServerPc::Processing { client_id: _, gen } => {
                // Normal reply completion.
                {
                    let mut n = s.clone();
                    if n.slot_active && n.slot_gen == gen {
                        n.slot_active = false;
                        let owner = n.slot_owner as usize;
                        n.clients[owner] = AbortClientPc::GotReply;
                    }
                    n.server = AbortServerPc::Idle;
                    out.push(("server:reply", n));
                }
                // Crash while holding the one-shot Reply cap -> kernel aborts reply token!
                if s.server_crashes_left > 0 {
                    let mut n = s.clone();
                    n.server_crashes_left -= 1;
                    if n.slot_active && n.slot_gen == gen {
                        n.slot_active = false;
                        let owner = n.slot_owner as usize;
                        n.clients[owner] = AbortClientPc::GotRevokedRetry;
                    }
                    n.server = AbortServerPc::Dead;
                    out.push(("server:crash_abort_reply", n));
                }
            }
            AbortServerPc::Dead => {
                // Supervisor restarts daemon on the same persistent Endpoint.
                let mut n = s.clone();
                n.server = AbortServerPc::Idle;
                out.push(("sup:restart_server", n));
            }
            AbortServerPc::Done => {}
        }

        out
    }

    fn check_invariants(&self, s: &Self::State) -> Result<(), String> {
        // If server is dead, no client may hold an active Reply token owned by the dead server
        // unless that client is still queued in `sender_q` (not yet received by the dead server).
        if s.server == AbortServerPc::Dead && s.slot_active {
            let owner = s.slot_owner;
            let queued = s.sender_q.iter().any(|&(cid, _)| cid == owner);
            if !queued {
                return Err(format!(
                    "Deadlock: client {owner} stuck waiting on Reply cap of dead server"
                ));
            }
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &Self::State) -> bool {
        s.server == AbortServerPc::Done
            && !s.slot_active
            && s.clients == [AbortClientPc::Done, AbortClientPc::Done]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model_checker::check_progress;

    #[test]
    fn formal_model_microkernel_ipc_safety_and_liveness() {
        let stats = check_progress(&MicrokernelIpcModel { transfer_failures: false }, 50_000)
            .expect("MicrokernelIpc formal model check failed");
        assert!(stats.states_explored >= 15);
        let with_failures = check_progress(&MicrokernelIpcModel { transfer_failures: true }, 50_000)
            .expect("A failed transfer stranded a client");
        assert!(with_failures.states_explored > stats.states_explored);
    }

    #[test]
    fn formal_model_reply_token_aba_immunity() {
        let stats = check_progress(&ReplyTokenAbaModel, 50_000)
            .expect("ReplyTokenAbaModel formal model check failed");
        assert!(stats.states_explored >= 20);
    }

    #[test]
    fn formal_model_reply_abort_on_server_death_no_deadlock() {
        let stats = check_progress(&ReplyAbortOnServerDeathModel, 50_000)
            .expect("ReplyAbortOnServerDeathModel formal model check failed");
        assert!(stats.states_explored >= 40);
    }
}
