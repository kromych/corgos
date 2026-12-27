//! Real association, WPA2 handshake, firmware command and RX ring parsers
//! with synthetic single-queue Intel completions and deterministic time.
use super::*;

struct Link {
    bus: MockBus,
    session: Session,
    station: Station,
    tk: [u8; 16],
}

fn request(tid: u8, sn: u16) -> Vec<u8> {
    let mut req = wlan::build_addba_req(AP, LOCAL, 1, 7, tid, 64, sn);
    req[16..22].copy_from_slice(&AP);
    req[27] |= 1; // Peer supports A-MSDU. This receiver does not.
    req
}

fn delba(tid: u8, originator: bool) -> Vec<u8> {
    let mut frame = from_ap(0xd0, 0);
    frame.extend([3, 2, 0, (tid << 4) | (u8::from(originator) << 3), 37, 0]);
    frame
}

impl Link {
    fn new(ht: bool) -> Self {
        let (bus, mut session, mut station, peer, tk) = exchange(ht);
        session.associate(&bus, &peer).unwrap();
        station.authorize(&mut session, &bus, &peer).unwrap();
        assert_eq!(session.active().unwrap().rate.ht_enabled(), ht);
        assert_eq!(bus.sent.borrow()[17][8 + 56], if ht { 3 } else { 0 });
        Self {
            bus,
            session,
            station,
            tk,
        }
    }

    fn page(&mut self, page: Vec<u8>) {
        self.bus.replies.push(page);
        self.bus.completed.set(Some(self.bus.replies.len() as u16));
    }

    fn incoming(&mut self, frame: &[u8]) {
        self.page(mpdu(frame));
        self.session.pump(&self.bus).unwrap();
    }

    fn drain(&mut self) -> Result8265<Vec<u8>> {
        let mut markers = Vec::new();
        let pushed = self.station.drain_rx(&self.bus, &mut self.session, |eth| {
            markers.push(*eth.last().unwrap());
            true
        })?;
        assert_eq!(pushed, !markers.is_empty());
        Ok(markers)
    }

    fn reply(&mut self, status: &[u8]) {
        self.page(packet(fw::MVM_ADD_STA, self.session.issued as u16, status));
    }

    fn start(&mut self, tid: u8, sn: u16) {
        self.incoming(&request(tid, sn));
        self.reply(&[1, 0, 8, 255]); // upper status bytes are not errors
        assert!(self.drain().unwrap().is_empty());
        assert_eq!(self.response().status, 0);
    }

    fn response(&self) -> wlan::AddbaResp {
        let sent = self.bus.transmitted.borrow();
        let resp = sent.last().unwrap();
        assert_eq!(&resp[10..16], &LOCAL);
        assert_eq!(resp[29] & 1, 0);
        wlan::parse_addba_resp(resp, AP, AP).unwrap()
    }

    fn qos(&self, tid: u8, sn: u16, pn: u64, marker: u8) -> Vec<u8> {
        let mut frame = from_ap(0x88, 0x42);
        frame[22..24].copy_from_slice(&(sn << 4).to_le_bytes());
        frame.extend([tid, 0]);
        let llc = [0xaa, 0xaa, 3, 0, 0, 0, 8, 6, marker];
        let body = crypto::ccmp_encrypt(&self.tk, &frame, 0, pn, &llc).unwrap();
        frame.extend(body);
        frame
    }

    fn data(&mut self, tid: u8, sn: u16, pn: u64, marker: u8) {
        self.incoming(&self.qos(tid, sn, pn, marker));
    }
}

#[test]
fn action_sets_up_v10_ba_and_retries_without_resetting_a_live_window() {
    let mut l = Link::new(true);
    l.bus.time.set(25_000 * MS); // well past the original station setup budget
    l.start(3, 4094);
    let resp = l.response();
    assert_eq!((resp.tid, resp.dialog_token, resp.buf_size), (3, 7, 64));
    assert!(resp.policy_immediate);
    let mut add = [0u8; 48];
    add[0] = 1;
    add[16] = fw::STATION_ID;
    add[17] = 8;
    add[28] = 3;
    add[30..32].copy_from_slice(&4094u16.to_le_bytes());
    assert_eq!(&l.bus.sent.borrow()[20][8..], &add);
    assert_eq!(
        l.session
            .active()
            .unwrap()
            .queue(live::MGMT)
            .unwrap()
            .pending(),
        1
    );

    // Lost response, then a repeated request in the same page as the failure.
    l.data(3, 4095, 2, 2);
    assert_eq!(l.drain(), Ok(vec![]));
    let mut failed = completion(live::MGMT, 2);
    failed[8 + 36] = 0;
    let mut retry = request(3, 4094);
    retry[1] |= 8;
    l.page([failed, mpdu(&retry)].concat());
    l.session.pump(&l.bus).unwrap();
    assert_eq!(l.drain(), Ok(vec![]));
    assert_eq!(l.session.issued, 21);
    assert_eq!(l.station.ba.started, 1);
    l.page(completion(live::MGMT, 3));
    l.session.pump(&l.bus).unwrap();
    let q = l.session.active().unwrap().queue(live::MGMT).unwrap();
    assert_eq!((q.pending(), q.acked, q.failed), (0, 3, 1));
    l.data(3, 4094, 1, 1);
    assert_eq!(l.drain(), Ok(vec![1, 2]));

    // A stale completion cannot free another credit.
    l.page(completion(live::MGMT, 3));
    assert_eq!(l.session.pump(&l.bus), Err("invalid station TX completion"));
}

#[test]
fn protected_subframes_authenticate_before_reordering_and_recheck_pn_on_release() {
    let mut l = Link::new(true);
    l.start(5, 4094);
    let mut bad = l.qos(5, 128, 500, 99);
    *bad.last_mut().unwrap() ^= 1;
    l.incoming(&bad); // would shift the receive window if accepted
    l.data(5, 0, 3, 3);
    l.data(5, 0, 4, 99); // same SN must not overwrite first copy
    l.data(5, 4094, 1, 1);
    l.data(2, 123, 3, 22); // unrelated TID remains immediate
    assert_eq!(l.drain(), Ok(vec![1, 22]));
    l.data(5, 4095, 2, 2);
    assert_eq!(l.drain(), Ok(vec![2, 3]));
    l.data(5, 4094, 30, 99); // behind the head, no PN change
    l.data(5, 1, 3, 99); // replay
    l.data(5, 2, 4, 99);
    l.data(5, 1, 4, 4); // only one delivery of PN 4
    l.data(5, 3, 5, 5);
    assert_eq!(l.drain(), Ok(vec![4, 5]));
    l.data(5, 4, 6, 6);
    assert_eq!(
        l.station.drain_rx(&l.bus, &mut l.session, |_| false),
        Ok(false)
    );
    assert_eq!(l.session.active().unwrap().dropped, 1);
    l.data(5, 5, 6, 99); // ring drop consumed its PN
    assert_eq!(l.drain(), Ok(vec![]));
}

#[test]
fn idle_deadline_bar_and_delba_release_only_authenticated_pending_data() {
    let mut l = Link::new(true);
    l.start(0, 100);
    l.data(0, 101, 2, 2);
    l.data(0, 103, 4, 4);
    assert_eq!(l.drain(), Ok(vec![]));
    let start = l.bus.now();
    assert_eq!(l.station.ba.wait_ns(start), 40 * MS);
    l.bus.time.set(start + 40 * MS - 1);
    assert_eq!(l.drain(), Ok(vec![]));
    assert_eq!(l.station.ba.wait_ns(l.bus.now()), 1);
    l.bus.time.set(start + 40 * MS);
    assert_eq!(l.station.ba.wait_ns(l.bus.now()), 0);
    assert_eq!(l.drain(), Ok(vec![2, 4]));
    assert_eq!(l.station.ba.timeouts, 1);
    assert_eq!(l.station.ba.wait_ns(l.bus.now()), 50 * MS);

    l.data(0, 105, 6, 6);
    let bar = wlan::build_compressed_bar(AP, LOCAL, 0, 105);
    let mut multi = bar;
    multi[16] |= 2;
    l.incoming(&multi);
    l.incoming(&bar[..19]);
    let mut bad_crc = mpdu(&bar);
    bad_crc[8 + 4 + 20] = 2;
    l.page(bad_crc);
    l.incoming(&wlan::build_compressed_bar(AP, LOCAL, 0, 100));
    assert_eq!(l.drain(), Ok(vec![]));
    l.incoming(&bar);
    assert_eq!(l.drain(), Ok(vec![6]));
    l.data(0, 107, 8, 8);
    l.incoming(&delba(0, false));
    assert_eq!(l.drain(), Ok(vec![]));
    l.incoming(&delba(0, true));
    l.reply(&[1, 0, 0, 0]);
    assert_eq!(l.drain(), Ok(vec![8]));
    assert_eq!(l.bus.sent.borrow()[21][8 + 17], 16);
    l.data(0, 111, 8, 99);
    l.data(0, 112, 9, 9);
    assert_eq!(l.drain(), Ok(vec![9]));
}

#[test]
fn addba_ignores_invalid_peers_and_declines_unavailable_agreements() {
    let mut l = Link::new(false);
    l.incoming(&request(0, 20));
    assert_eq!(l.drain(), Ok(vec![]));
    assert_eq!(l.bus.transmitted.borrow().len(), 4);
    let mut l = Link::new(true);
    for i in [4, 10, 16, 22, 31] {
        let mut bad = request(0, 20);
        bad[i] ^= 1;
        l.incoming(&bad);
        assert_eq!(l.drain(), Ok(vec![]));
    }
    l.incoming(&request(8, 20));
    assert_eq!(l.drain(), Ok(vec![]));
    assert_eq!(l.bus.transmitted.borrow().len(), 4);
    let mut delayed = request(0, 20);
    delayed[27] &= !2;
    l.incoming(&delayed);
    assert_eq!(l.drain(), Ok(vec![]));
    assert_eq!(l.response().status, 37);
    assert_eq!(l.session.issued, 20);
    l.incoming(&request(0, 20));
    l.reply(&[4, 0, 0, 0]);
    assert_eq!(l.drain(), Ok(vec![]));
    assert_eq!(l.response().status, 37);
    assert_eq!((l.station.ba.started, l.station.ba.refused), (0, 2));
    l.data(0, 21, 2, 2);
    assert_eq!(l.drain(), Ok(vec![2]));
    assert_eq!(l.station.ba.frames, 0);
}

#[test]
fn ba_command_completion_is_matched_and_timeout_is_bounded() {
    for mode in 0..3 {
        let mut l = Link::new(true);
        l.incoming(&request(3, 200));
        let before = l.bus.now();
        let err = match mode {
            0 => "command timeout",
            1 => {
                l.reply(&[1]);
                "invalid station RX BA response"
            }
            _ => {
                l.page(packet(fw::MVM_ADD_STA, 19, &[1, 0, 0, 0]));
                "unexpected command response"
            }
        };
        assert_eq!(l.drain(), Err(err));
        assert_eq!(l.bus.now() - before, if mode == 0 { 40 * MS } else { 0 });
        assert_eq!(l.station.ba.started, 0);
        assert_eq!(l.bus.transmitted.borrow().len(), 4);
    }
}

#[test]
fn replacing_agreement_preserves_replay_state_and_queued_data_across_command_replies() {
    let mut l = Link::new(true);
    l.start(4, 100);
    let pending = l.qos(4, 101, 2, 2);
    let mut next = request(4, 450);
    next[26] += 1;
    l.session.active().unwrap().incoming.extend([pending, next]);
    // Publish one page per command. Ordinary RX and a management TX
    // completion can share the pages that remove and replace the window.
    let ok = |seq| packet(fw::MVM_ADD_STA, seq, &[1, 0, 0, 0]);
    l.bus
        .replies
        .push([ok(21), completion(live::MGMT, 2)].concat());
    let repeated = l.qos(4, 450, 2, 99);
    let fresh = l.qos(4, 450, 3, 3);
    l.bus
        .replies
        .push([mpdu(&repeated), ok(22), mpdu(&fresh)].concat());
    l.bus.completed.set(None);
    assert_eq!(l.drain(), Ok(vec![2]));
    assert_eq!(l.station.ba.started, 2);
    assert_eq!(l.drain(), Ok(vec![3]));
    let sent = l.bus.sent.borrow();
    assert_eq!(sent[21][8 + 17], 16);
    assert_eq!(sent[21][8 + 29], 4);
    assert_eq!(sent[22][8 + 17], 8);
    assert_eq!(sent[22][8 + 28], 4);
    assert_eq!(&sent[22][8 + 30..8 + 32], &450u16.to_le_bytes());
}

#[test]
fn unauthorized_or_full_management_queue_cannot_program_a_ba_session() {
    let (bus, mut session, mut station, _, _) = exchange(true);
    session.active().unwrap().incoming.push_back(request(0, 42));
    assert_eq!(
        station.drain_rx(&bus, &mut session, |_| false),
        Err("station not authorized")
    );
    assert!(bus.transmitted.borrow().is_empty());

    let mut l = Link::new(true);
    let live = l.session.active().unwrap();
    let auth = wlan::build_auth_req(LOCAL, AP, 7);
    for _ in 0..live::SLOTS {
        live.transmit(&l.bus, live::MGMT, &auth).unwrap();
    }
    l.incoming(&request(0, 42));
    assert_eq!(l.drain(), Ok(vec![]));
    assert_eq!(l.session.issued, 20);
    assert_eq!(l.station.ba.started, 0);
}
