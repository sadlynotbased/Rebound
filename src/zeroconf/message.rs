//! DNS messages and resource records: the wire codec shared by queries and
//! mDNS responses.

use super::name::{decode_name, encode_name, Name};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

/// DNS resource record type for an IPv4 address.
pub const TYPE_A: u16 = 1;

/// DNS resource record type for a service pointer.
pub const TYPE_PTR: u16 = 12;

/// DNS resource record type for service text.
pub const TYPE_TXT: u16 = 16;

/// DNS resource record type for an IPv6 address.
pub const TYPE_AAAA: u16 = 28;

/// DNS resource record type for a service location.
pub const TYPE_SRV: u16 = 33;

/// DNS resource record type matching anything.
pub const TYPE_ANY: u16 = 255;

/// The Internet class.
pub const CLASS_IN: u16 = 1;

/// The mDNS cache-flush bit, set on unique record classes.
pub const CLASS_FLUSH: u16 = 0x8000;

/// The mDNS unicast-response bit, set on question classes.
pub const CLASS_UNICAST: u16 = 0x8000;

/// Response flags: a response (QR) from an authoritative (AA) source.
pub(crate) const RESPONSE_FLAGS: u16 = 0x8400;

/// The QR bit distinguishing responses from queries.
const FLAG_RESPONSE: u16 = 0x8000;

/// Upper bound on the rdata written for one record.
const MAX_RDATA: usize = 8192;

/// Most questions plus records accepted in one message.
const MAX_ENTRIES: usize = 256;

/// A DNS question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The name being asked about.
    pub name: Name,
    /// The record type wanted.
    pub qtype: u16,
    /// The class, possibly with [`CLASS_UNICAST`] set.
    pub qclass: u16,
}

impl Question {
    /// A question for `name` of type `qtype` in the Internet class.
    pub fn new(name: Name, qtype: u16) -> Self {
        Self {
            name,
            qtype,
            qclass: CLASS_IN,
        }
    }
}

/// The parsed rdata of a resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    /// An IPv4 address (A).
    A(Ipv4Addr),
    /// An IPv6 address (AAAA).
    Aaaa(Ipv6Addr),
    /// A service pointer (PTR).
    Ptr(Name),
    /// Service text strings (TXT).
    Txt(Vec<Vec<u8>>),
    /// A service location (SRV).
    Srv {
        /// Priority; lower values are preferred.
        priority: u16,
        /// Relative weight among equal priorities.
        weight: u16,
        /// The TCP port the service listens on.
        port: u16,
        /// The host name serving the instance.
        target: Name,
    },
    /// Any record type we do not interpret.
    Unknown(Vec<u8>),
}

/// A DNS resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The owner name.
    pub name: Name,
    /// The record type.
    pub rtype: u16,
    /// The class, possibly with the mDNS cache-flush bit.
    pub class: u16,
    /// Time to live, in seconds.
    pub ttl: u32,
    /// The parsed rdata.
    pub data: RData,
}

impl Record {
    /// A PTR record pointing `name` at `target`.
    pub fn ptr(name: Name, target: Name, ttl: u32) -> Self {
        Self {
            name,
            rtype: TYPE_PTR,
            class: CLASS_IN,
            ttl,
            data: RData::Ptr(target),
        }
    }

    /// An SRV record for `name` at `port` served by `target`.
    pub fn srv(name: Name, port: u16, target: Name, ttl: u32) -> Self {
        Self {
            name,
            rtype: TYPE_SRV,
            class: CLASS_IN,
            ttl,
            data: RData::Srv {
                priority: 0,
                weight: 0,
                port,
                target,
            },
        }
    }

    /// A TXT record holding `strings`.
    pub fn txt(name: Name, strings: Vec<Vec<u8>>, ttl: u32) -> Self {
        Self {
            name,
            rtype: TYPE_TXT,
            class: CLASS_IN,
            ttl,
            data: RData::Txt(strings),
        }
    }

    /// An A record for `name`.
    pub fn a(name: Name, address: Ipv4Addr, ttl: u32) -> Self {
        Self {
            name,
            rtype: TYPE_A,
            class: CLASS_IN,
            ttl,
            data: RData::A(address),
        }
    }

    /// An AAAA record for `name`.
    pub fn aaaa(name: Name, address: Ipv6Addr, ttl: u32) -> Self {
        Self {
            name,
            rtype: TYPE_AAAA,
            class: CLASS_IN,
            ttl,
            data: RData::Aaaa(address),
        }
    }

    /// Mark this record as unique by setting the mDNS cache-flush bit.
    pub fn flushed(mut self) -> Self {
        self.class |= CLASS_FLUSH;
        self
    }

    /// Encode this record, using and extending the compression table.
    fn encode(&self, out: &mut Vec<u8>, names: &mut HashMap<Vec<String>, u16>) {
        encode_name(&self.name, out, names);
        out.extend_from_slice(&self.rtype.to_be_bytes());
        out.extend_from_slice(&self.class.to_be_bytes());
        out.extend_from_slice(&self.ttl.to_be_bytes());
        let length_at = out.len();
        out.extend_from_slice(&[0, 0]);
        let start = out.len();
        match &self.data {
            RData::A(address) => out.extend_from_slice(&address.octets()),
            RData::Aaaa(address) => out.extend_from_slice(&address.octets()),
            RData::Ptr(target) => encode_name(target, out, names),
            RData::Txt(strings) => {
                for string in strings {
                    let used = out.len() - start;
                    if used >= MAX_RDATA {
                        break;
                    }
                    let room = MAX_RDATA - used - 1;
                    let length = string.len().min(255).min(room);
                    out.push(length as u8);
                    out.extend_from_slice(&string[..length]);
                }
            }
            RData::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                out.extend_from_slice(&priority.to_be_bytes());
                out.extend_from_slice(&weight.to_be_bytes());
                out.extend_from_slice(&port.to_be_bytes());
                encode_name(target, out, names);
            }
            RData::Unknown(bytes) => {
                out.extend_from_slice(&bytes[..bytes.len().min(MAX_RDATA)]);
            }
        }
        let length = out.len() - start;
        let length = length.min(u16::MAX as usize) as u16;
        if let Some(slot) = out.get_mut(length_at..length_at + 2) {
            slot.copy_from_slice(&length.to_be_bytes());
        }
    }
}

/// A complete DNS message (query or response).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    /// Transaction id; zero for mDNS multicast messages.
    pub id: u16,
    /// Header flags.
    pub flags: u16,
    /// The questions.
    pub questions: Vec<Question>,
    /// The answer records.
    pub answers: Vec<Record>,
    /// The authority records.
    pub authorities: Vec<Record>,
    /// The additional records.
    pub additionals: Vec<Record>,
}

impl Message {
    /// A query for one name and record type.
    pub fn query(name: Name, qtype: u16) -> Self {
        Self {
            questions: vec![Question::new(name, qtype)],
            ..Self::default()
        }
    }

    /// An authoritative response carrying `answers`.
    pub fn response(answers: Vec<Record>) -> Self {
        Self {
            flags: RESPONSE_FLAGS,
            answers,
            ..Self::default()
        }
    }

    /// Whether this message is a response rather than a query.
    pub fn is_response(&self) -> bool {
        self.flags & FLAG_RESPONSE != 0
    }

    /// All records from the answer, authority and additional sections.
    pub fn records(&self) -> impl Iterator<Item = &Record> {
        self.answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
    }

    /// Encode this message, compressing repeated name suffixes.
    pub fn encode(&self) -> Vec<u8> {
        let cap = u16::MAX as usize;
        let questions = &self.questions[..self.questions.len().min(cap)];
        let answers = &self.answers[..self.answers.len().min(cap)];
        let authorities = &self.authorities[..self.authorities.len().min(cap)];
        let additionals = &self.additionals[..self.additionals.len().min(cap)];

        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&(questions.len() as u16).to_be_bytes());
        out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&(authorities.len() as u16).to_be_bytes());
        out.extend_from_slice(&(additionals.len() as u16).to_be_bytes());

        let mut names = HashMap::new();
        for question in questions {
            encode_name(&question.name, &mut out, &mut names);
            out.extend_from_slice(&question.qtype.to_be_bytes());
            out.extend_from_slice(&question.qclass.to_be_bytes());
        }
        for record in answers.iter().chain(authorities).chain(additionals) {
            record.encode(&mut out, &mut names);
        }
        out
    }

    /// Decode a message, returning `None` for anything malformed.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut offset = 0;
        let id = read_u16(bytes, &mut offset)?;
        let flags = read_u16(bytes, &mut offset)?;
        let questions = read_u16(bytes, &mut offset)? as usize;
        let answers = read_u16(bytes, &mut offset)? as usize;
        let authorities = read_u16(bytes, &mut offset)? as usize;
        let additionals = read_u16(bytes, &mut offset)? as usize;
        if questions + answers + authorities + additionals > MAX_ENTRIES {
            return None;
        }

        let mut message = Self {
            id,
            flags,
            questions: Vec::with_capacity(questions),
            answers: Vec::with_capacity(answers),
            authorities: Vec::with_capacity(authorities),
            additionals: Vec::with_capacity(additionals),
        };
        for _ in 0..questions {
            message.questions.push(decode_question(bytes, &mut offset)?);
        }
        for _ in 0..answers {
            message.answers.push(decode_record(bytes, &mut offset)?);
        }
        for _ in 0..authorities {
            message.authorities.push(decode_record(bytes, &mut offset)?);
        }
        for _ in 0..additionals {
            message.additionals.push(decode_record(bytes, &mut offset)?);
        }
        Some(message)
    }
}

/// Read a big-endian `u16` at `offset`.
fn read_u16(bytes: &[u8], offset: &mut usize) -> Option<u16> {
    let value = bytes.get(*offset..*offset + 2)?;
    *offset += 2;
    Some(u16::from_be_bytes([value[0], value[1]]))
}

/// Read a big-endian `u32` at `offset`.
fn read_u32(bytes: &[u8], offset: &mut usize) -> Option<u32> {
    let value = bytes.get(*offset..*offset + 4)?;
    *offset += 4;
    Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]))
}

/// Decode one question.
fn decode_question(message: &[u8], offset: &mut usize) -> Option<Question> {
    let name = decode_name(message, offset)?;
    let qtype = read_u16(message, offset)?;
    let qclass = read_u16(message, offset)?;
    Some(Question {
        name,
        qtype,
        qclass,
    })
}

/// Decode one resource record.
fn decode_record(message: &[u8], offset: &mut usize) -> Option<Record> {
    let name = decode_name(message, offset)?;
    let rtype = read_u16(message, offset)?;
    let class = read_u16(message, offset)?;
    let ttl = read_u32(message, offset)?;
    let length = read_u16(message, offset)? as usize;
    let start = *offset;
    let end = start.checked_add(length)?;
    message.get(start..end)?;
    let data = decode_rdata(message, start, end, rtype)?;
    *offset = end;
    Some(Record {
        name,
        rtype,
        class,
        ttl,
        data,
    })
}

/// Decode the rdata of a record occupying `start..end`.
fn decode_rdata(message: &[u8], start: usize, end: usize, rtype: u16) -> Option<RData> {
    let rdata = message.get(start..end)?;
    Some(match rtype {
        TYPE_A if rdata.len() == 4 => RData::A(Ipv4Addr::from(<[u8; 4]>::try_from(rdata).ok()?)),
        TYPE_AAAA if rdata.len() == 16 => {
            RData::Aaaa(Ipv6Addr::from(<[u8; 16]>::try_from(rdata).ok()?))
        }
        TYPE_PTR => {
            let mut offset = start;
            let name = decode_name(message, &mut offset)?;
            if offset > end {
                return None;
            }
            RData::Ptr(name)
        }
        TYPE_SRV => {
            let priority = u16::from_be_bytes([*rdata.first()?, *rdata.get(1)?]);
            let weight = u16::from_be_bytes([*rdata.get(2)?, *rdata.get(3)?]);
            let port = u16::from_be_bytes([*rdata.get(4)?, *rdata.get(5)?]);
            let mut offset = start + 6;
            let target = decode_name(message, &mut offset)?;
            if offset > end {
                return None;
            }
            RData::Srv {
                priority,
                weight,
                port,
                target,
            }
        }
        TYPE_TXT => {
            let mut strings = Vec::new();
            let mut index = 0;
            while index < rdata.len() {
                let length = rdata[index] as usize;
                index += 1;
                let string = rdata.get(index..index + length)?;
                strings.push(string.to_vec());
                index += length;
            }
            RData::Txt(strings)
        }
        _ => RData::Unknown(rdata.to_vec()),
    })
}
