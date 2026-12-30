//! ATT client on the LE fixed bearer. See Bluetooth Core Vol 3, Parts F and G.
//! One outstanding request per connection. Discovery returns one bounded page
//! at a time. Pass next as the start handle to continue within the same range.
use super::*;
use alloc::vec;

pub const MAX_MTU: u16 = 247;
const DEFAULT_MTU: u16 = 23;
const MAX_SUBSCRIPTIONS: usize = 16;
const TRANSACTION_MS: u64 = 30_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Uuid {
    Short(u16),
    /// A 128-bit UUID in ATT wire order.
    Long([u8; 16]),
}

impl Uuid {
    fn parse(bytes: &[u8]) -> Result<Self, Error> {
        match bytes.len() {
            2 => Ok(Self::Short(word(bytes))),
            16 => Ok(Self::Long(bytes.try_into().map_err(|_| Error::Malformed)?)),
            _ => Err(Error::Malformed),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Attribute {
    Service {
        start: u16,
        end: u16,
        uuid: Uuid,
    },
    Characteristic {
        declaration: u16,
        properties: u8,
        value: u16,
        uuid: Uuid,
    },
    Descriptor {
        handle: u16,
        uuid: Uuid,
    },
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Subscription {
    Off = 0,
    Notify = 1,
    Indicate = 2,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GattEvent {
    Mtu(u16),
    Attributes {
        entries: Vec<Attribute>,
        next: Option<u16>,
    },
    Read {
        handle: u16,
        value: Vec<u8>,
    },
    Blob {
        handle: u16,
        offset: u16,
        value: Vec<u8>,
    },
    Written(u16),
    Subscribed {
        handle: u16,
        mode: Subscription,
    },
    Notification {
        connection: ConnectionId,
        handle: u16,
        value: Vec<u8>,
    },
}

#[derive(Clone, Copy, Debug)]
enum Request {
    Mtu,
    Discover {
        op: u8,
        start: u16,
        end: u16,
    },
    Read(u16),
    ReadBlob(u16, u16),
    Write(u16),
    Subscribe {
        value: u16,
        cccd: u16,
        mode: Subscription,
    },
}

impl Request {
    fn opcode(self) -> u8 {
        match self {
            Self::Mtu => 0x02,
            Self::Discover { op, .. } => op,
            Self::Read(_) => 0x0a,
            Self::ReadBlob(_, _) => 0x0c,
            Self::Write(_) | Self::Subscribe { .. } => 0x12,
        }
    }
}

pub(super) struct Client {
    mtu: u16,
    offered: Option<u16>,
    request: Option<Request>,
    due: Option<u64>,
    sent: bool,
    subscriptions: Vec<(u16, u16, Subscription)>,
}

impl Default for Client {
    fn default() -> Self {
        Self {
            mtu: DEFAULT_MTU,
            offered: None,
            request: None,
            due: None,
            sent: false,
            subscriptions: Vec::new(),
        }
    }
}

impl Client {
    pub fn deadline(&self) -> Option<u64> {
        self.due
    }

    pub fn notifying(&self, value: u16, cccd: u16) -> bool {
        self.subscriptions
            .contains(&(value, cccd, Subscription::Notify))
    }

    pub fn sent(&mut self) {
        self.sent = true;
    }

    fn subscriptions_update(&mut self, value: u16, cccd: u16, mode: Subscription) {
        self.subscriptions.retain(|s| s.0 != value);
        if mode != Subscription::Off {
            self.subscriptions.push((value, cccd, mode));
        }
    }

    fn response(&mut self, opcode: u8, body: &[u8]) -> Result<Event, Error> {
        let request = self.request.take().ok_or(Error::Malformed)?;
        if !self.sent {
            return Err(Error::Malformed);
        }
        self.sent = false;
        self.due = None;
        if opcode == 1 {
            if body.len() != 4 || body[0] != request.opcode() || body[3] == 0 {
                return Err(Error::Malformed);
            }
            if body[3] == 0x0a && matches!(request, Request::Discover { .. }) {
                return Ok(Event::Gatt(GattEvent::Attributes {
                    entries: Vec::new(),
                    next: None,
                }));
            }
            let error = match body[3] {
                0x05 | 0x0c | 0x0f => Error::PairingRequired,
                code => Error::Att(code),
            };
            return Ok(Event::Error(error));
        }
        if opcode != request.opcode() + 1 {
            return Err(Error::Malformed);
        }
        let event = match request {
            Request::Mtu if body.len() == 2 && word(body) >= DEFAULT_MTU => {
                self.mtu = word(body).min(self.offered.ok_or(Error::Malformed)?);
                GattEvent::Mtu(self.mtu)
            }
            Request::Discover { op, start, end } => parse_page(op, start, end, body)?,
            Request::Read(handle) => GattEvent::Read {
                handle,
                value: body.to_vec(),
            },
            Request::ReadBlob(handle, offset) if body.len() + offset as usize <= 512 => {
                GattEvent::Blob {
                    handle,
                    offset,
                    value: body.to_vec(),
                }
            }
            Request::Write(handle) if body.is_empty() => GattEvent::Written(handle),
            Request::Subscribe { value, cccd, mode } if body.is_empty() => {
                self.subscriptions_update(value, cccd, mode);
                GattEvent::Subscribed {
                    handle: value,
                    mode,
                }
            }
            _ => return Err(Error::Malformed),
        };
        Ok(Event::Gatt(event))
    }
}

fn parse_page(op: u8, start: u16, end: u16, body: &[u8]) -> Result<GattEvent, Error> {
    let (&format, rows) = body.split_first().ok_or(Error::Malformed)?;
    let width = match (op, format) {
        (4, 1) => 4,
        (4, 2) => 18,
        (8, 7 | 21) | (16, 6 | 20) => format as usize,
        _ => return Err(Error::Malformed),
    };
    if rows.is_empty() || !rows.len().is_multiple_of(width) {
        return Err(Error::Malformed);
    }
    let mut entries = Vec::with_capacity(rows.len() / width);
    let mut last = start - 1;
    for row in rows.chunks_exact(width) {
        let handle = word(row);
        if handle <= last || handle > end {
            return Err(Error::Malformed);
        }
        last = handle;
        entries.push(match op {
            4 => Attribute::Descriptor {
                handle,
                uuid: Uuid::parse(&row[2..])?,
            },
            8 => {
                let value = word(&row[3..]);
                if value <= handle || value > end {
                    return Err(Error::Malformed);
                }
                last = value;
                Attribute::Characteristic {
                    declaration: handle,
                    properties: row[2],
                    value,
                    uuid: Uuid::parse(&row[5..])?,
                }
            }
            _ => {
                let group_end = word(&row[2..]);
                if group_end < handle {
                    return Err(Error::Malformed);
                }
                last = group_end;
                Attribute::Service {
                    start: handle,
                    end: group_end,
                    uuid: Uuid::parse(&row[4..])?,
                }
            }
        });
    }
    Ok(GattEvent::Attributes {
        entries,
        next: (last < end).then(|| last + 1),
    })
}

impl Host {
    pub fn mtu(&self) -> u16 {
        self.att.mtu
    }

    fn request(&mut self, now: u64, request: Request, pdu: &[u8]) -> Result<(), Error> {
        self.expect(State::Connected)?;
        if self.att.request.is_some() {
            return Err(Error::Busy);
        }
        self.link.request(now, pdu)?;
        self.att.request = Some(request);
        self.att.due = Some(now.saturating_add(TRANSACTION_MS));
        Ok(())
    }

    pub fn exchange_mtu(&mut self, now: u64, mtu: u16) -> Result<(), Error> {
        if !(DEFAULT_MTU..=MAX_MTU).contains(&mtu) || self.att.offered.is_some() {
            return Err(Error::Invalid);
        }
        let [lo, hi] = mtu.to_le_bytes();
        self.request(now, Request::Mtu, &[2, lo, hi])?;
        self.att.offered = Some(mtu);
        Ok(())
    }

    fn discover(&mut self, now: u64, start: u16, end: u16, op: u8, kind: u8) -> Result<(), Error> {
        if start == 0 || start > end {
            return Err(Error::Invalid);
        }
        let [sl, sh] = start.to_le_bytes();
        let [el, eh] = end.to_le_bytes();
        let pdu = [op, sl, sh, el, eh, kind, 0x28];
        self.request(
            now,
            Request::Discover { op, start, end },
            &pdu[..if op == 4 { 5 } else { 7 }],
        )
    }

    pub fn discover_services(&mut self, now: u64, start: u16, end: u16) -> Result<(), Error> {
        self.discover(now, start, end, 0x10, 0)
    }

    pub fn discover_characteristics(
        &mut self,
        now: u64,
        start: u16,
        end: u16,
    ) -> Result<(), Error> {
        self.discover(now, start, end, 8, 3)
    }

    pub fn discover_descriptors(&mut self, now: u64, start: u16, end: u16) -> Result<(), Error> {
        self.discover(now, start, end, 4, 0)
    }

    pub fn read(&mut self, now: u64, handle: u16) -> Result<(), Error> {
        if handle == 0 {
            return Err(Error::Invalid);
        }
        let [lo, hi] = handle.to_le_bytes();
        self.request(now, Request::Read(handle), &[0x0a, lo, hi])
    }

    /// Continue a long attribute (e.g. an HID Report Map) with the offset
    /// immediately following the previous chunk. ATT values have at most 512 bytes.
    pub fn read_blob(&mut self, now: u64, handle: u16, offset: u16) -> Result<(), Error> {
        if handle == 0 || offset >= 512 {
            return Err(Error::Invalid);
        }
        let [lo, hi] = handle.to_le_bytes();
        let [ol, oh] = offset.to_le_bytes();
        self.request(
            now,
            Request::ReadBlob(handle, offset),
            &[0x0c, lo, hi, ol, oh],
        )
    }

    pub fn write(&mut self, now: u64, handle: u16, value: &[u8]) -> Result<(), Error> {
        if handle == 0 || value.len() > self.att.mtu as usize - 3 {
            return Err(Error::Invalid);
        }
        let [lo, hi] = handle.to_le_bytes();
        let mut pdu = vec![0x12, lo, hi];
        pdu.extend_from_slice(value);
        self.request(now, Request::Write(handle), &pdu)
    }

    /// Install the local subscription only after a successful CCCD write.
    pub fn subscribe(
        &mut self,
        now: u64,
        value: u16,
        cccd: u16,
        mode: Subscription,
    ) -> Result<(), Error> {
        if value == 0 || cccd <= value {
            return Err(Error::Invalid);
        }
        let subscriptions = &self.att.subscriptions;
        if subscriptions
            .iter()
            .any(|s| (s.0 == value) != (s.1 == cccd))
        {
            return Err(Error::Invalid);
        }
        if mode != Subscription::Off
            && subscriptions.len() == MAX_SUBSCRIPTIONS
            && !subscriptions.iter().any(|s| s.0 == value)
        {
            return Err(Error::Overflow);
        }
        let [lo, hi] = cccd.to_le_bytes();
        self.request(
            now,
            Request::Subscribe { value, cccd, mode },
            &[0x12, lo, hi, mode as u8, 0],
        )
    }

    pub(super) fn attribute(&mut self, now: u64, pdu: &[u8]) -> Result<(), Error> {
        if pdu.len() > self.att.mtu as usize {
            return Err(Error::Malformed);
        }
        let (&op, body) = pdu.split_first().ok_or(Error::Malformed)?;
        match op {
            0x1b | 0x1d => {
                if body.len() < 2 || word(body) == 0 {
                    return Err(Error::Malformed);
                }
                let handle = word(body);
                let mode = if op == 0x1d {
                    self.confirm_indication(now)?;
                    Subscription::Indicate
                } else {
                    Subscription::Notify
                };
                if self
                    .att
                    .subscriptions
                    .iter()
                    .any(|s| s.0 == handle && s.2 == mode)
                {
                    self.emit(Event::Gatt(GattEvent::Notification {
                        connection: self.connection().ok_or(Error::Detached)?,
                        handle,
                        value: body[2..].to_vec(),
                    }))?;
                }
                Ok(())
            }
            // Commands have no response.
            op if op & 0x40 != 0 => Ok(()),
            0x08 | 0x0a | 0x10 => self.gap_request(now, op, body),
            0x02 | 0x04 | 0x06 | 0x0c | 0x0e | 0x12 | 0x16 | 0x18 | 0x20 => {
                self.reject_att(now, op, 0)
            }
            _ => {
                let event = self.att.response(op, body)?;
                self.emit(event)
            }
        }
    }
}
