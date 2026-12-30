//! Fixed-depth, big-endian SDP data elements. Only the requested attributes
//! of a single protocol stack are interpreted. See A2DP 1.4.1 Table 5.7
//! and HFP 1.10 Tables 6.3 and 6.5.

use super::{Endpoint, Error, Profile, Psm, Service};
use Error::Malformed;

const L2CAP: u16 = 0x0100;
const RFCOMM: u16 = 0x0003;
const AVDTP: u16 = 0x0019;
const A2DP: u16 = 0x110d;
const MAX_RECORDS: usize = 16;

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn read<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (bytes, rest) = self.0.split_first_chunk().ok_or(Malformed)?;
        self.0 = rest;
        Ok(*bytes)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.read::<1>()?[0])
    }

    fn end(self) -> Result<(), Error> {
        self.0.is_empty().then_some(()).ok_or(Malformed)
    }

    fn sequence(&mut self) -> Result<Self, Error> {
        let len = match self.byte()? {
            0x35 => usize::from(self.byte()?),
            0x36 => usize::from(u16::from_be_bytes(self.read()?)),
            0x37 => usize::try_from(u32::from_be_bytes(self.read()?)).map_err(|_| Malformed)?,
            _ => return Err(Malformed),
        };
        let (bytes, rest) = self.0.split_at_checked(len).ok_or(Malformed)?;
        self.0 = rest;
        Ok(Self(bytes))
    }

    fn uint16(&mut self) -> Result<u16, Error> {
        if self.byte()? != 0x09 {
            return Err(Malformed);
        }
        Ok(u16::from_be_bytes(self.read()?))
    }

    fn attribute(&mut self, id: u16) -> Result<(), Error> {
        (self.uint16()? == id).then_some(()).ok_or(Malformed)
    }

    /// Only reduce a UUID to a short assigned number when all other bits
    /// match the Bluetooth base UUID (Core Vol 3, Part B §2.5.1).
    fn uuid(&mut self) -> Result<Option<u16>, Error> {
        let id = match self.byte()? {
            0x19 => return Ok(Some(u16::from_be_bytes(self.read()?))),
            0x1a => u32::from_be_bytes(self.read()?),
            0x1c => {
                let id = u32::from_be_bytes(self.read()?);
                if self.read::<12>()? != [0, 0, 0x10, 0, 0x80, 0, 0, 0x80, 0x5f, 0x9b, 0x34, 0xfb] {
                    return Ok(None);
                }
                id
            }
            _ => return Err(Malformed),
        };
        Ok(u16::try_from(id).ok())
    }

    fn descriptor(&mut self, expected: u16) -> Result<Self, Error> {
        let mut descriptor = self.sequence()?;
        if descriptor.uuid()? != Some(expected) {
            return Err(Malformed);
        }
        Ok(descriptor)
    }

    fn version(mut self) -> Result<u16, Error> {
        let version = self.uint16()?;
        self.end()?;
        if version < 0x0100 {
            return Err(Malformed);
        }
        Ok(version)
    }

    fn endpoint(mut self, profile: Profile) -> Result<Endpoint, Error> {
        let mut l2cap = self.descriptor(L2CAP)?;
        let endpoint = match profile {
            Profile::AudioSink => {
                if l2cap.uint16()? != Psm::Avdtp as u16 {
                    return Err(Malformed);
                }
                Endpoint::AudioSink {
                    avdtp_version: self.descriptor(AVDTP)?.version()?,
                }
            }
            Profile::HandsFree => {
                // RFCOMM's assigned PSM is normally implicit.
                if !l2cap.0.is_empty() && l2cap.uint16()? != Psm::Rfcomm as u16 {
                    return Err(Malformed);
                }
                let mut rfcomm = self.descriptor(RFCOMM)?;
                if rfcomm.byte()? != 0x08 {
                    return Err(Malformed);
                }
                let channel = rfcomm.byte()?;
                if !(1..=30).contains(&channel) {
                    return Err(Malformed);
                }
                rfcomm.end()?;
                Endpoint::HandsFree { channel }
            }
        };
        l2cap.end()?;
        self.end()?;
        Ok(endpoint)
    }

    fn service(mut self, profile: Profile, handle: u32) -> Result<Option<Service>, Error> {
        // Searching for 0x111e can also match the *gateway* profile
        // descriptor. Only the service class identifies the role.
        self.attribute(1)?;
        let mut classes = self.sequence()?;
        if classes.uuid()? != Some(profile as u16) {
            return Ok(None);
        }
        while !classes.0.is_empty() {
            classes.uuid()?;
        }
        self.attribute(4)?;
        let endpoint = self.sequence()?.endpoint(profile)?;
        self.attribute(9)?;
        let mut profiles = self.sequence()?;
        let id = match profile {
            Profile::AudioSink => A2DP,
            Profile::HandsFree => Profile::HandsFree as u16,
        };
        let profile_version = profiles.descriptor(id)?.version()?;
        profiles.end()?;
        let features = if profile == Profile::AudioSink && self.0.is_empty() {
            None
        } else {
            self.attribute(0x0311)?;
            Some(self.uint16()?)
        };
        self.end()?;
        Ok(Some(Service {
            handle,
            profile_version,
            features,
            endpoint,
        }))
    }
}

pub(super) fn find(profile: Profile, bytes: &[u8]) -> Result<Option<Service>, Error> {
    let mut data = Reader(bytes);
    let mut records = data.sequence()?;
    data.end()?;
    let mut handles = [0u32; MAX_RECORDS];
    let mut found = None;
    for i in 0..MAX_RECORDS {
        if records.0.is_empty() {
            break;
        }
        let mut record = records.sequence()?;
        record.attribute(0)?;
        if record.byte()? != 0x0a {
            return Err(Malformed);
        }
        let handle = u32::from_be_bytes(record.read()?);
        if handle < 0x10000 || handles[..i].contains(&handle) {
            return Err(Malformed);
        }
        handles[i] = handle;
        // Preserve the first match but validate all matching records.
        found = found.or(record.service(profile, handle)?);
    }
    if !records.0.is_empty() {
        return Err(Error::Overflow);
    }
    Ok(found)
}
