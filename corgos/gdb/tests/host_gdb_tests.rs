//! Host integration tests exercising `gdbstub 0.7.10` RSP sessions for:
//! 1. `x86-64-v3` (`X86_64_SSE`) over a serial byte stream
//! 2. `ARMv8.4-A` (`AArch64`) over a serial byte stream
//! 3. xHCI USB3 Debug Capability (`XhciDbcTransport`) over TRB rings

use corgos_gdb::target::{
    CorgosArm64Target, CorgosX64Target, DebugMemory, ResumeAction, ARM64_BRK0_INSN,
    X64_INT3_OPCODE,
};
use corgos_gdb::transport::{DebugByteTransport, TransportError, XhciDbcTransport};
use corgos_gdb::{GdbSessionOutcome, PersistentGdbSession};
use corgos_usb::dbc::{
    DbcDmaArena, Trb, XhciDbc, DBC_DCCTRL, DBC_DCDB, DBC_DCERDP, DBC_DCPORTSC, DMA_BYTES,
    TRB_TYPE_TRANSFER_EVENT,
};
use corgos_usb::xhci::MmioSpace;
use gdbstub::stub::{DisconnectReason, SingleThreadStopReason};
use gdbstub_arch::aarch64::reg::AArch64CoreRegs;
use gdbstub_arch::x86::reg::X86_64CoreRegs;
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};

struct MockMem {
    bytes: BTreeMap<u64, u8>,
}

impl MockMem {
    fn from_slice(base: u64, data: &[u8]) -> Self {
        let mut bytes = BTreeMap::new();
        for (i, &b) in data.iter().enumerate() {
            bytes.insert(base + i as u64, b);
        }
        Self { bytes }
    }
}

impl DebugMemory for MockMem {
    fn image_slide(&self) -> u64 {
        // A kernel linked near the top of the address space can move down.
        0u64.wrapping_sub(0x20_0000)
    }

    fn read_byte(&self, addr: u64) -> Option<u8> {
        self.bytes.get(&addr).copied()
    }
    fn write_byte(&mut self, addr: u64, val: u8) -> bool {
        self.bytes.insert(addr, val);
        true
    }
}

struct MockSerialPipe {
    host_to_target: VecDeque<u8>,
    target_to_host: Vec<u8>,
}

impl MockSerialPipe {
    fn new(rx: &[u8]) -> Self {
        Self {
            host_to_target: rx.iter().copied().collect(),
            target_to_host: Vec::new(),
        }
    }

    fn feed(&mut self, pkt: &[u8]) {
        self.host_to_target.extend(pkt.iter().copied());
    }
}

impl DebugByteTransport for MockSerialPipe {
    fn write_byte(&mut self, byte: u8) -> Result<(), TransportError> {
        self.target_to_host.push(byte);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), TransportError> {
        Ok(())
    }
    fn try_read_byte(&mut self) -> Option<u8> {
        self.host_to_target.pop_front()
    }
}

/// Encode a standard GDB Remote Serial Protocol packet `$<payload>#<cc>` with valid checksum.
fn rsp_packet(payload: &str) -> Vec<u8> {
    let cksum: u8 = payload.bytes().fold(0u8, |a, b| a.wrapping_add(b));
    format!("+{}${payload}#{cksum:02x}", "").into_bytes()
}

/// Parse all `$<payload>#<cc>` packets emitted by `gdbstub` and verify checksums.
fn parse_rsp_replies(wire: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < wire.len() {
        if wire[i] == b'$' {
            let start = i + 1;
            let mut end = start;
            while end < wire.len() && wire[end] != b'#' {
                end += 1;
            }
            assert!(end + 2 < wire.len(), "truncated RSP packet");
            let body = &wire[start..end];
            let got_ck = u8::from_str_radix(
                core::str::from_utf8(&wire[end + 1..end + 3]).unwrap(),
                16,
            )
            .unwrap();
            let exp_ck = body.iter().fold(0u8, |a, &b| a.wrapping_add(b));
            assert_eq!(got_ck, exp_ck, "bad RSP checksum on {:?}", String::from_utf8_lossy(body));
            // gdbstub compresses repeated hex digits in register and offset replies.
            let mut decoded = Vec::new();
            let mut encoded = body.iter().copied();
            while let Some(byte) = encoded.next() {
                if byte == b'*' {
                    let repeat = encoded.next().unwrap() - 29;
                    decoded.resize(decoded.len() + repeat as usize, *decoded.last().unwrap());
                } else {
                    decoded.push(byte);
                }
            }
            out.push(String::from_utf8_lossy(&decoded).into_owned());
            i = end + 3;
        } else {
            i += 1;
        }
    }
    out
}

#[test]
fn test_x86_64_gdbstub_full_rsp_session() {
    let mut regs = X86_64CoreRegs::default();
    regs.regs[0] = 0x1122_3344_5566_7788; // RAX
    regs.rip = 0xFFFF_FFFF_8000_1000;
    regs.eflags = 0x202;

    let mem = MockMem::from_slice(0xFFFF_FFFF_8000_1000, &[0x90, 0x48, 0x89, 0xE5, 0xC3]);
    let mut target = CorgosX64Target::new(regs, mem);

    // Script a GDB client session up to the first `s` (single-step).
    let mut script = Vec::new();
    script.extend(rsp_packet("qSupported:swbreak+"));
    script.extend(rsp_packet("qOffsets"));
    script.extend(rsp_packet("?"));
    script.extend(rsp_packet("g"));
    script.extend(rsp_packet("mffffffff80001000,5"));
    script.extend(rsp_packet("Mffffffff80001004,1:cc"));
    script.extend(rsp_packet("Z0,ffffffff80001000,1")); // SW breakpoint -> patches 0xCC
    script.extend(rsp_packet("s")); // Single-step.

    let pipe = MockSerialPipe::new(&script);
    let mut pkt_buf = [0u8; 4096];
    let mut sess = PersistentGdbSession::start(&mut target, pipe, &mut pkt_buf).unwrap();

    let out1 = sess.handle_stop(&mut target, None);
    assert_eq!(out1, GdbSessionOutcome::Resume(ResumeAction::SingleStep));
    // Verify breakpoint patched 0xCC into memory and `M` wrote 0xCC at +4.
    assert_eq!(target.mem.read_byte(0xFFFF_FFFF_8000_1000), Some(X64_INT3_OPCODE));
    assert_eq!(target.mem.read_byte(0xFFFF_FFFF_8000_1004), Some(0xCC));
    assert_eq!(target.active_breakpoint_count(), 1);

    // Simulate hitting the SW breakpoint on next stop, removing it (`z0`), continuing (`c`), and detaching (`D`).
    let mut script2 = Vec::new();
    script2.extend(rsp_packet("z0,ffffffff80001000,1")); // Remove SW breakpoint -> restores 0x90.
    script2.extend(rsp_packet("c"));
    sess.borrow_transport_mut().unwrap().feed(&script2);

    let out2 = sess.handle_stop(&mut target, Some(SingleThreadStopReason::SwBreak(())));
    assert_eq!(out2, GdbSessionOutcome::Resume(ResumeAction::Continue));
    assert_eq!(target.mem.read_byte(0xFFFF_FFFF_8000_1000), Some(0x90)); // Original `nop` restored.
    assert_eq!(target.active_breakpoint_count(), 0);

    // Detach
    let detach = rsp_packet("D");
    sess.borrow_transport_mut().unwrap().feed(&detach);
    let replies = parse_rsp_replies(&sess.borrow_transport_mut().unwrap().target_to_host);
    assert!(replies.iter().any(|r| r == "Text=ffffffffffe00000;Data=ffffffffffe00000;Bss=ffffffffffe00000"));
    assert!(replies.iter().any(|r| r.contains("904889e5c3")), "memory read missing: {replies:?}");
    assert!(replies.iter().any(|r| r.contains("8877665544332211")), "RAX register hex missing: {replies:?}");
    assert!(replies.iter().any(|r| r == "T05swbreak:;" || r.starts_with("T05")));

    let out3 = sess.handle_stop(&mut target, Some(SingleThreadStopReason::DoneStep));
    assert_eq!(out3, GdbSessionOutcome::Disconnected(DisconnectReason::Disconnect));
}

#[test]
fn test_aarch64_gdbstub_full_rsp_session() {
    let mut regs = AArch64CoreRegs::default();
    regs.x[0] = 0xDEAD_BEEF_CAFE_BABE;
    regs.sp = 0xFFFF_C000_0001_9000;
    regs.pc = 0xFFFF_FFFF_8000_2000;
    regs.cpsr = 0x3C5;

    let orig_insn: [u8; 4] = 0xD503_201Fu32.to_le_bytes(); // ARM64 `nop`
    let mem = MockMem::from_slice(0xFFFF_FFFF_8000_2000, &orig_insn);
    let mut target = CorgosArm64Target::new(regs, mem);

    let mut script = Vec::new();
    script.extend(rsp_packet("qSupported:swbreak+"));
    script.extend(rsp_packet("qOffsets"));
    script.extend(rsp_packet("?"));
    script.extend(rsp_packet("g"));
    script.extend(rsp_packet("Z0,ffffffff80002000,4")); // ARM64 4-byte `brk #0` breakpoint.
    script.extend(rsp_packet("s"));

    let pipe = MockSerialPipe::new(&script);
    let mut pkt_buf = [0u8; 4096];
    let mut sess = PersistentGdbSession::start(&mut target, pipe, &mut pkt_buf).unwrap();

    assert_eq!(sess.handle_stop(&mut target, None), GdbSessionOutcome::Resume(ResumeAction::SingleStep));
    let replies = parse_rsp_replies(&sess.borrow_transport_mut().unwrap().target_to_host);
    assert!(replies.iter().any(|r| r == "Text=ffffffffffe00000;Data=ffffffffffe00000;Bss=ffffffffffe00000"));
    // Verify 4-byte `brk #0` (0xD420_0000) was written.
    for (i, &b) in ARM64_BRK0_INSN.iter().enumerate() {
        assert_eq!(target.mem.read_byte(0xFFFF_FFFF_8000_2000 + i as u64), Some(b));
    }

    // Remove breakpoint and verify ARM64 `nop` is restored.
    let mut script2 = Vec::new();
    script2.extend(rsp_packet("z0,ffffffff80002000,4"));
    script2.extend(rsp_packet("D"));
    sess.borrow_transport_mut().unwrap().feed(&script2);

    let out2 = sess.handle_stop(&mut target, Some(SingleThreadStopReason::SwBreak(())));
    assert_eq!(out2, GdbSessionOutcome::Disconnected(DisconnectReason::Disconnect));
    for (i, &b) in orig_insn.iter().enumerate() {
        assert_eq!(target.mem.read_byte(0xFFFF_FFFF_8000_2000 + i as u64), Some(b));
    }
}

/// Simulated xHCI DbC hardware controller bridging GDB client bytes
/// across `Bulk-OUT` and `Bulk-IN` USB3 TRB rings.
struct SimXps8970DbcHw {
    regs: RefCell<[u32; 1024]>,
    dbc_off: usize,
    arena_va: usize,
    host_rx_captured: RefCell<Vec<u8>>,
    host_tx_pending: RefCell<VecDeque<Vec<u8>>>,
    ev_idx: RefCell<usize>,
    in_seen: RefCell<usize>,
}

impl SimXps8970DbcHw {
    fn new(dbc_off: usize, arena_va: usize) -> Self {
        Self {
            regs: RefCell::new([0u32; 1024]),
            dbc_off,
            arena_va,
            host_rx_captured: RefCell::new(Vec::new()),
            host_tx_pending: RefCell::new(VecDeque::new()),
            ev_idx: RefCell::new(0),
            in_seen: RefCell::new(0),
        }
    }

    fn push_host_usb_packet(&self, data: Vec<u8>) {
        self.host_tx_pending.borrow_mut().push_back(data);
    }

    fn emit_event(&self, trb_ptr: u64, ep_id: u32, residual: u32) {
        let mut idx = self.ev_idx.borrow_mut();
        // SAFETY: Single-threaded host test owns the 4 KiB-aligned `DbcDmaArena` backing `arena_va`
        // for the lifetime of `SimXps8970DbcHw`, and no other mutable reference to `event_ring` is live.
        let arena = unsafe { &mut *(self.arena_va as *mut DbcDmaArena) };
        arena.event_ring[*idx] = Trb {
            param: trb_ptr,
            status: (1u32 << 24) | (residual & 0x00FF_FFFF),
            control: (TRB_TYPE_TRANSFER_EVENT << 10) | (ep_id << 16) | 1,
        };
        *idx = (*idx + 1) % 64;
    }
}

impl MmioSpace for SimXps8970DbcHw {
    fn read32(&self, offset: usize) -> u32 {
        self.regs.borrow()[offset / 4]
    }

    fn write32(&self, offset: usize, val: u32) {
        self.regs.borrow_mut()[offset / 4] = val;
        if offset == self.dbc_off + DBC_DCCTRL && (val & (1 << 31)) != 0 {
            self.regs.borrow_mut()[(self.dbc_off + DBC_DCCTRL) / 4] |= 1 << 0; // `DCR = 1`
            self.regs.borrow_mut()[(self.dbc_off + DBC_DCPORTSC) / 4] = 0x1 | (4 << 10);
        }
        if offset == self.dbc_off + DBC_DCDB {
            let target = (val >> 8) & 0xFF;
            // SAFETY: Single-threaded host test owns the aligned `DbcDmaArena` backing `arena_va`.
            let arena = unsafe { &mut *(self.arena_va as *mut DbcDmaArena) };
            if target == 1 {
                // `Bulk-IN` doorbell: target wrote GDB RSP bytes to host.
                let mut seen = self.in_seen.borrow_mut();
                while *seen < 63 {
                    let trb = arena.in_ring[*seen];
                    if (trb.control & 1) == 0 {
                        break;
                    }
                    let len = (trb.status & 0x1FFFF) as usize;
                    let src = trb.param as *const u8;
                    // SAFETY: `trb.param` points into `arena.tx_buf` with `len <= 1024` populated by `XhciDbc`.
                    let slice = unsafe { core::slice::from_raw_parts(src, len) };
                    self.host_rx_captured.borrow_mut().extend_from_slice(slice);
                    *seen = (*seen + 1) % 63;
                }
            } else if target == 0 {
                // `Bulk-OUT` doorbell: host delivers queued USB3 GDB RSP packet into `arena.rx_buf`.
                if let Some(pkt) = self.host_tx_pending.borrow_mut().pop_front() {
                    let capacity = (arena.out_ring[0].status & 0x1FFFF) as usize;
                    let len = pkt.len().min(capacity);
                    arena.rx_buf[..len].copy_from_slice(&pkt[..len]);
                    let trb_ptr = &arena.out_ring[0] as *const Trb as u64;
                    let residual = (capacity - len) as u32;
                    self.emit_event(trb_ptr, 2, residual);
                }
            }
        }
        let _ = DBC_DCERDP;
    }
}

#[test]
fn dbc_flush_retains_unsent_bytes_and_rearms_short_receives() {
    let mut dma = vec![0u8; DMA_BYTES + 4096];
    let aligned = (dma.as_mut_ptr() as usize + 4095) & !4095;
    let hw = SimXps8970DbcHw::new(0x400, aligned);
    // SAFETY: The zeroed allocation keeps DMA_BYTES alive at this aligned address until drop.
    let mut dbc = unsafe { XhciDbc::init(&hw, hw.dbc_off, aligned, aligned as u64) };
    hw.push_host_usb_packet(vec![42]);
    hw.push_host_usb_packet(vec![17, 23]);
    let mut transport = XhciDbcTransport::new(&mut dbc, &hw);
    transport.write_byte(37).unwrap();
    let ctrl = (hw.dbc_off + DBC_DCCTRL) / 4;
    hw.regs.borrow_mut()[ctrl] &= !1;
    assert_eq!(transport.flush(), Err(TransportError));
    assert!(hw.host_rx_captured.borrow().is_empty());
    hw.regs.borrow_mut()[ctrl] |= 1;
    transport.flush().unwrap();
    assert_eq!(*hw.host_rx_captured.borrow(), [37]);
    for byte in [42, 17, 23] {
        assert_eq!(transport.try_read_byte(), Some(byte));
    }
    assert_eq!(transport.try_read_byte(), None);
}

#[test]
fn dbc_partial_flush_retries_only_the_unsubmitted_suffix() {
    let mut dma = vec![0u8; DMA_BYTES + 4096];
    let aligned = (dma.as_mut_ptr() as usize + 4095) & !4095;
    let hw = SimXps8970DbcHw::new(0x400, aligned);
    // SAFETY: The zeroed allocation keeps DMA_BYTES alive at this aligned address until drop.
    let mut dbc = unsafe { XhciDbc::init(&hw, hw.dbc_off, aligned, aligned as u64) };
    assert_eq!(dbc.write_bytes(&hw, &[0; 4090]), 4090);
    let mut transport = XhciDbcTransport::new(&mut dbc, &hw);
    for &b in b"hello world" {
        transport.write_byte(b).unwrap();
    }
    assert_eq!(transport.flush(), Err(TransportError));
    assert_eq!(&hw.host_rx_captured.borrow()[4090..], b"hello ");
    let first = aligned + core::mem::offset_of!(DbcDmaArena, in_ring);
    hw.emit_event(first as u64, 3, 0);
    transport.flush().unwrap();
    assert_eq!(&hw.host_rx_captured.borrow()[4090..], b"hello world");
}

#[test]
fn test_xps8970_xhci_dbc_gdbstub_rsp_session() {
    let mut dma_box = vec![0u8; DMA_BYTES + 4096];
    let base_ptr = dma_box.as_mut_ptr() as usize;
    let aligned_va = (base_ptr + 4095) & !4095;
    let dbc_off = 0x400;

    let hw = SimXps8970DbcHw::new(dbc_off, aligned_va);
    // SAFETY: `aligned_va` is 4 KiB-aligned, zeroed, >= `DMA_BYTES` bytes inside `dma_box` which outlives `dbc`.
    let mut dbc = unsafe { XhciDbc::init(&hw, dbc_off, aligned_va, aligned_va as u64) };
    assert!(dbc.is_connected(&hw));

    // Host GDB client queues RSP packets over USB3 `Bulk-OUT` to DbC.
    let mut wire_in = Vec::new();
    wire_in.extend(rsp_packet("?"));
    wire_in.extend(rsp_packet("g"));
    wire_in.extend(rsp_packet("Z0,401000,1"));
    wire_in.extend(rsp_packet("c"));
    hw.push_host_usb_packet(wire_in);

    let mut regs = X86_64CoreRegs::default();
    regs.regs[0] = 0x8970_D0BC_CAFE_0001;
    regs.rip = 0x401000;
    let mem = MockMem::from_slice(0x401000, &[0x55, 0x48, 0x89, 0xE5]);
    let mut target = CorgosX64Target::new(regs, mem);

    let transport = XhciDbcTransport::new(&mut dbc, &hw);
    let mut pkt_buf = [0u8; 4096];
    let mut sess = PersistentGdbSession::start(&mut target, transport, &mut pkt_buf).unwrap();

    let outcome = sess.handle_stop(&mut target, None);
    assert_eq!(outcome, GdbSessionOutcome::Resume(ResumeAction::Continue));
    assert_eq!(target.mem.read_byte(0x401000), Some(X64_INT3_OPCODE));

    let host_received = hw.host_rx_captured.borrow();
    let replies = parse_rsp_replies(&host_received);
    assert!(replies.iter().any(|r| r == "S05" || r.starts_with("T05")), "missing SIGTRAP reply: {replies:?}");
    assert!(
        replies.iter().any(|r| r.contains("0100feca") || r.contains("0100fecabcd07089")),
        "missing RAX over USB3 DbC: {replies:?}"
    );
    assert!(replies.iter().any(|r| r == "OK"), "missing Z0 OK over USB3 DbC: {replies:?}");
}
