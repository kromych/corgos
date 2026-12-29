//! LE controller service. The process server forwards host-root requests.
//! USB remains untouched until an explicit VID/PID attach.
#![no_std]
#![no_main]

extern crate alloc;
#[path = "bluetoothd/input.rs"]
mod input;
use alloc::rc::Rc;
use core::cell::RefCell;

use alloc::{string::String, vec, vec::Vec};
use corgos_abi::{
    bt_usb as usb,
    cap::{CapId, CAP_SELF_ASPACE},
    ipc::{EventWaitItem, IpcMsg},
    posix::{EAGAIN, EBUSY, EIO, ENODEV, ENOMEM, ETIMEDOUT},
    vm::{VmPerms, PAGE_SIZE},
};
use corgos_bluetooth::{
    control::{Radios, Rx, Transport},
    Tx,
};
use corgos_servers::{read_boot_config, signal_daemon_ready, SLOT_SVC_EP};
use libcorgo::{heap, sys};

const _: () = assert!(usb::MAX_ACL <= PAGE_SIZE && usb::MAX_FRAGMENT <= PAGE_SIZE);
const IPC_TIMEOUT: u64 = 250_000_000;

struct Page {
    cap: CapId,
    va: u64,
}

impl Page {
    fn new() -> Result<Self, i32> {
        let (cap, _) = sys::frame_alloc(1).map_err(|_| -ENOMEM)?;
        let va = heap::reserve_va_range(PAGE_SIZE as u64);
        if sys::vm_map(CAP_SELF_ASPACE, cap, va, VmPerms::READ | VmPerms::WRITE, 1).is_err() {
            let _ = sys::cap_delete(cap);
            heap::release_va_range(va, PAGE_SIZE as u64);
            return Err(-ENOMEM);
        }
        Ok(Self { cap, va })
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        if sys::vm_unmap(CAP_SELF_ASPACE, self.va, 1).is_ok() {
            heap::release_va_range(self.va, PAGE_SIZE as u64);
        }
        let _ = sys::cap_delete(self.cap);
    }
}

fn release_caps(msg: &IpcMsg) {
    for &cap in msg.caps.iter().take(msg.cap_count as usize) {
        let _ = sys::cap_delete(cap);
    }
}

fn call(msg: IpcMsg) -> Result<IpcMsg, i32> {
    usb::validate(&msg)?;
    let reply = sys::ipc_call_timeout(usb::SLOT, &msg, IPC_TIMEOUT).map_err(|_| -ETIMEDOUT)?;
    if reply.cap_count != 0 {
        release_caps(&reply);
        return Err(-EIO);
    }
    let status = reply.words[0] as i64;
    if status != 0 {
        return Err(if (-4095..0).contains(&status) {
            status as i32
        } else {
            -EIO
        });
    }
    if msg.tag != usb::CONTROLLERS
        && (reply.words[1] == 0
            || (!matches!(msg.tag, usb::ATTACH | usb::PROBE | usb::INITIALIZE)
                && reply.words[1] != msg.words[0]))
    {
        return Err(-EIO);
    }
    Ok(reply)
}

struct Usb {
    radio: usize,
    desktop: Rc<RefCell<input::Input>>,
    present: bool,
    lease: Option<(u64, Page)>,
    static_address: Option<[u8; 6]>,
}

impl Usb {
    fn open(&mut self, request: IpcMsg) -> Result<u64, i32> {
        if !self.present {
            return Err(-ENODEV);
        }
        let [_, vid, pid, id, _, _] = request.words;
        let page = Page::new()?;
        let reply = call(request)?;
        let selected = reply.words[4];
        if reply.words[2] != vid
            || reply.words[3] != pid
            || selected == 0
            || (id != 0 && selected != id)
            || if usb::needs_static(vid as u16, pid as u16) {
                !usb::valid_static(reply.words[5])
            } else {
                reply.words[5] != 0
            }
        {
            let _ = call(usb::detach(reply.words[1]));
            return Err(-EIO);
        }
        self.static_address = (reply.words[5] != 0).then(|| {
            let mut bytes = [0; 6];
            bytes.copy_from_slice(&reply.words[5].to_le_bytes()[..6]);
            bytes
        });
        self.lease = Some((reply.words[1], page));
        Ok(selected)
    }
}

impl Transport for Usb {
    fn static_address(&self) -> Option<[u8; 6]> {
        self.static_address
    }

    fn bind_input(&mut self, source: corgos_bluetooth::ConnectionId) -> Result<(), i32> {
        self.desktop.borrow_mut().bind(self.radio, source)
    }
    fn input(&mut self, update: &corgos_bluetooth::hid::WirelessInput) -> Result<(), i32> {
        self.desktop.borrow_mut().feed(self.radio, update)
    }
    fn unbind_input(&mut self) {
        self.desktop.borrow_mut().revoke(self.radio)
    }

    fn entropy(&mut self, bytes: &mut [u8; 48]) -> Result<(), i32> {
        sys::random_bytes(bytes);
        Ok(())
    }

    fn controllers(&self) -> Result<(Vec<usb::Controller>, bool), i32> {
        if !self.present {
            return Ok((Vec::new(), false));
        }
        // The inventory must not touch the active lease's transfer page.
        let page = Page::new()?;
        let reply = call(usb::controllers(page.cap))?;
        let [_, count, truncated, a, b, c] = reply.words;
        let count = count as usize;
        if count > usb::MAX_CONTROLLERS
            || truncated > 1
            || (truncated != 0 && count != usb::MAX_CONTROLLERS)
            || [a, b, c] != [0; 3]
        {
            return Err(-EIO);
        }
        let mut bytes = vec![0; count * usb::RECORD_BYTES];
        // SAFETY: the synchronous inventory request completed. The count
        // is bounded by a single mapped page and the Vec has exactly len bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(page.va as *const u8, bytes.as_mut_ptr(), bytes.len())
        }
        let mut rows = Vec::with_capacity(count);
        for record in bytes.as_chunks::<{ usb::RECORD_BYTES }>().0 {
            let row = usb::Controller::decode(record).ok_or(-EIO)?;
            rows.push(row);
        }
        Ok((rows, truncated != 0))
    }

    fn attach(&mut self, vid: u16, pid: u16, id: u64) -> Result<u64, i32> {
        self.open(usb::attach_at(vid, pid, id))
    }

    fn boot(&mut self, vid: u16, pid: u16, id: u64, program: bool) -> Result<u64, i32> {
        self.open(usb::boot(vid, pid, id, program))
    }

    fn boot_status(&mut self) -> Result<(u64, String), i32> {
        let (id, page) = self.lease.as_ref().ok_or(-ENODEV)?;
        let [_, _, state, len, a, b] = call(usb::boot_status(*id, page.cap))?.words;
        if !matches!(state, usb::PENDING | usb::COMPLETE | usb::FAILED)
            || !(1..=usb::MAX_REPORT as u64).contains(&len)
            || [a, b] != [0, 0]
        {
            return Err(-EIO);
        }
        // SAFETY: Synchronous IPC has returned and the report length was
        // checked against MAX_REPORT, which fits the writable lease page.
        let bytes =
            unsafe { core::slice::from_raw_parts(page.va as *const u8, len as usize) }.to_vec();
        if !bytes.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
            return Err(-EIO);
        }
        Ok((state, String::from_utf8(bytes).map_err(|_| -EIO)?))
    }

    fn detach(&mut self) -> Result<(), i32> {
        let (id, _) = self.lease.as_ref().ok_or(-ENODEV)?;
        let result = call(usb::detach(*id)).map(|_| ());
        if result != Err(-EBUSY) {
            self.lease = None;
        }
        result
    }

    fn send(&mut self, packet: &Tx) -> Result<(), i32> {
        let (id, page) = self.lease.as_ref().ok_or(-ENODEV)?;
        let (msg, data) = match packet {
            Tx::Command(data) => (usb::send_command(*id, page.cap, data.len()), data),
            Tx::Acl(data) => (usb::send_acl(*id, page.cap, data.len()), data),
        };
        usb::validate(&msg)?;
        // SAFETY: the owning daemon serializes transfers on a private RW
        // page. The ABI bounds the packet, and xhcid uses separate DMA.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), page.va as *mut u8, data.len()) }
        call(msg).map(|_| ())
    }

    fn recv(&mut self) -> Result<Option<Rx>, i32> {
        let (id, page) = self.lease.as_ref().ok_or(-ENODEV)?;
        let reply = match call(usb::recv(*id, page.cap)) {
            Err(e) if e == -EAGAIN => return Ok(None),
            reply => reply?,
        };
        let len = reply.words[3] as usize;
        if !(1..=usb::MAX_FRAGMENT).contains(&len) {
            return Err(-EIO);
        }
        let mut bytes = vec![0; len];
        // SAFETY: synchronous IPC completed. The checked prefix fits in
        // both this lease's mapped page and the newly allocated vector.
        unsafe { core::ptr::copy_nonoverlapping(page.va as *const u8, bytes.as_mut_ptr(), len) }
        match reply.words[2] {
            usb::EVENT => Ok(Some(Rx::Event(bytes))),
            usb::ACL => Ok(Some(Rx::Acl(bytes))),
            _ => Err(-EIO),
        }
    }
}

fn ms() -> u64 {
    sys::clock_ns() / 1_000_000
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let cfg = read_boot_config(arg0);
    let _ = sys::thread_set_affinity(cfg.target_cpu);
    let desktop = Rc::new(RefCell::new(input::Input::new()));
    let mut next = 0;
    let mut service = Radios::new(|| {
        let radio = next;
        next += 1;
        Usb {
            radio,
            desktop: desktop.clone(),
            present: cfg.hw_present & usb::PRESENT != 0,
            lease: None,
            static_address: None,
        }
    });
    signal_daemon_ready();
    loop {
        let revoked = desktop.borrow_mut().poll();
        if let Some(index) = revoked {
            service.revoke_input(index, ms());
        }
        service.pump(ms);
        let mut items = [EventWaitItem {
            cap: SLOT_SVC_EP,
            kind: 1,
            user_data: 0,
            triggered_badge: 0,
        }];
        let radio_wait = service.wait_ms(ms());
        let desktop_wait = desktop.borrow().wait_ms();
        let wait = match (radio_wait, desktop_wait) {
            (0, u64::MAX) => 0,
            (0, t) => t,
            (t, u) => t.min(u),
        };
        let _ = sys::event_wait(&mut items, wait.saturating_mul(1_000_000));
        if items[0].triggered_badge != 0 {
            let Ok((msg, reply_cap)) = sys::ipc_try_recv(SLOT_SVC_EP) else {
                continue;
            };
            let reply = service.handle(&msg, ms()).unwrap_or_else(|e| IpcMsg {
                words: [e as u64, 0, 0, 0, 0, 0],
                ..IpcMsg::default()
            });
            release_caps(&msg);
            let _ = sys::ipc_reply(reply_cap, &reply);
        }
    }
}
