//! Concurrent model: microkernel synchronous endpoint IPC (`Call`/`Recv`/`Reply`)
//! with one-shot `Reply` capabilities.
//!
//! Checks all reachable interleavings of 2 concurrent clients and 1 server:
//! - `ReplyCapUniqueness`: Each active Reply token binds uniquely to 1 caller and is consumed once.
//! - `NoDoubleWakeup`: No client receives two replies for one Call.
//! - `NoLostMessage`: Every Call receives the reply tag produced for that client.
//! - `DeadlockFreedom`: All calls complete without deadlock.

use crate::model_checker::FormalModel;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientPc {
    Ready,
    BlockedOnCall,
    GotReply(u8),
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

pub struct MicrokernelIpcModel;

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
        // Invariant 1: Every client that received a reply got its own response tag (`cid + 10`).
        for cid in 0..2usize {
            if let ClientPc::GotReply(tag) = s.clients[cid] {
                if tag != (cid as u8 + 10) {
                    return Err(format!("Client {cid} received wrong reply tag {tag}"));
                }
                if s.reply_active[cid] {
                    return Err(format!("Reply token still active after client {cid} unblocked"));
                }
            }
        }
        // Invariant 2: No sender appears twice in sender_q.
        if s.sender_q.len() == 2 && s.sender_q[0].0 == s.sender_q[1].0 {
            return Err("Duplicate sender in endpoint queue".into());
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &Self::State) -> bool {
        s.server == ServerPc::Done
            && s.clients[0] == ClientPc::GotReply(10)
            && s.clients[1] == ClientPc::GotReply(11)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model_checker::check_model;

    #[test]
    fn formal_model_microkernel_ipc_safety_and_liveness() {
        let stats = check_model(&MicrokernelIpcModel, 50_000)
            .expect("MicrokernelIpc formal model check failed");
        assert!(stats.states_explored >= 15);
    }
}
