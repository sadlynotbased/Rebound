//! Wire format of DNS queries and responses.

use super::{
    DnsError, Record, SrvRecord, CLASS_IN, FLAG_QR, FLAG_RD, FLAG_TC, MAX_LABEL_LEN, MAX_NAME_LEN,
    MAX_POINTER_JUMPS, TYPE_A, TYPE_AAAA, TYPE_SRV, TYPE_TXT,
};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Build a recursive query for `name`.
pub(super) fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, DnsError> {
    let mut query = Vec::with_capacity(32);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&FLAG_RD.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes()); // one question
    query.extend_from_slice(&0u16.to_be_bytes()); // no answers
    query.extend_from_slice(&0u16.to_be_bytes()); // no authority records
    query.extend_from_slice(&0u16.to_be_bytes()); // no additional records
    encode_name(name, &mut query)?;
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(query)
}

/// Append `name` in wire form, without compression.
pub(super) fn encode_name(name: &str, out: &mut Vec<u8>) -> Result<(), DnsError> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() {
        out.push(0);
        return Ok(());
    }
    let mut encoded_len = 1; // the root label
    for label in name.split('.') {
        if label.is_empty() {
            return Err(DnsError::Malformed("empty label in name"));
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(DnsError::Malformed("label too long"));
        }
        encoded_len += label.len() + 1;
        if encoded_len > MAX_NAME_LEN {
            return Err(DnsError::Malformed("name too long"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(())
}

/// Read a possibly-compressed domain name at `offset`.
///
/// Returns the name and the offset just past the name where it occurs in the
/// message (not past any pointer target), so callers can continue parsing.
/// Compression pointers are followed with a jump limit, which rejects loops.
pub(super) fn read_name(message: &[u8], offset: usize) -> Result<(String, usize), DnsError> {
    let mut labels: Vec<&[u8]> = Vec::new();
    let mut position = offset;
    let mut next = None;
    let mut jumps = 0;
    let mut total = 0;
    loop {
        let length = *message.get(position).ok_or(DnsError::Truncated)?;
        match length & 0xc0 {
            0x00 => {
                position += 1;
                if length == 0 {
                    break;
                }
                let length = usize::from(length);
                let label = message
                    .get(position..position + length)
                    .ok_or(DnsError::Truncated)?;
                total += length + 1;
                if total > MAX_NAME_LEN {
                    return Err(DnsError::Malformed("name too long"));
                }
                labels.push(label);
                position += length;
            }
            0xc0 => {
                let low = *message.get(position + 1).ok_or(DnsError::Truncated)?;
                let target = usize::from(u16::from_be_bytes([length & 0x3f, low]));
                if target >= message.len() {
                    return Err(DnsError::Malformed("compression pointer out of bounds"));
                }
                if next.is_none() {
                    next = Some(position + 2);
                }
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS {
                    return Err(DnsError::Malformed("compression pointer loop"));
                }
                position = target;
            }
            _ => return Err(DnsError::Malformed("reserved label type")),
        }
    }
    let mut name = String::new();
    for label in labels {
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label));
    }
    if name.is_empty() {
        name.push('.');
    }
    Ok((name, next.unwrap_or(position)))
}

pub(super) fn read_u16(data: &[u8], offset: usize) -> Result<u16, DnsError> {
    let bytes = data.get(offset..offset + 2).ok_or(DnsError::Truncated)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

pub(super) fn read_u32(data: &[u8], offset: usize) -> Result<u32, DnsError> {
    let bytes = data.get(offset..offset + 4).ok_or(DnsError::Truncated)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// The parsed parts of a response message that we use.
pub(super) struct Message {
    pub(super) id: u16,
    pub(super) flags: u16,
    pub(super) answers: Vec<Record>,
}

/// Validate a response to our query with transaction id `id`.
pub(super) fn check_response(id: u16, data: &[u8]) -> Result<Vec<Record>, DnsError> {
    let message = parse_message(data)?;
    if message.id != id {
        return Err(DnsError::Malformed("transaction id mismatch"));
    }
    if message.flags & FLAG_QR == 0 {
        return Err(DnsError::Malformed("not a response"));
    }
    if message.flags & FLAG_TC != 0 {
        return Err(DnsError::Truncated);
    }
    let rcode = (message.flags & 0x000f) as u8;
    if rcode != 0 {
        return Err(DnsError::Rcode(rcode));
    }
    Ok(message.answers)
}

/// Parse a DNS message, keeping only the answer records we understand.
///
/// Header counts are never trusted for allocation: each question and answer
/// is read from the message in turn, and running out of data is an error.
/// Authority and additional sections are not read.
pub(super) fn parse_message(data: &[u8]) -> Result<Message, DnsError> {
    let id = read_u16(data, 0)?;
    let flags = read_u16(data, 2)?;
    let questions = read_u16(data, 4)?;
    let answers = read_u16(data, 6)?;

    let mut offset = 12;
    for _ in 0..questions {
        let (_, next) = read_name(data, offset)?;
        // qtype and qclass
        offset = next
            .checked_add(4)
            .filter(|offset| *offset <= data.len())
            .ok_or(DnsError::Truncated)?;
    }

    let mut records = Vec::new();
    for _ in 0..answers {
        let (_, next) = read_name(data, offset)?;
        let rtype = read_u16(data, next)?;
        let _class = read_u16(data, next + 2)?;
        let _ttl = read_u32(data, next + 4)?;
        let length = usize::from(read_u16(data, next + 8)?);
        let start = next + 10;
        let rdata = data.get(start..start + length).ok_or(DnsError::Truncated)?;
        if let Some(record) = parse_record(data, start, rtype, rdata)? {
            records.push(record);
        }
        offset = start + length;
    }

    Ok(Message {
        id,
        flags,
        answers: records,
    })
}

/// Parse one record's RDATA, or `None` for record types we do not use.
///
/// `start` is where the RDATA begins in `message`, which SRV needs because
/// its target name may be compressed against the whole message.
pub(super) fn parse_record(
    message: &[u8],
    start: usize,
    rtype: u16,
    rdata: &[u8],
) -> Result<Option<Record>, DnsError> {
    let record = match rtype {
        TYPE_A => {
            let octets: [u8; 4] = rdata
                .try_into()
                .map_err(|_| DnsError::Malformed("A record is not four bytes"))?;
            Record::A(Ipv4Addr::from(octets))
        }
        TYPE_AAAA => {
            let octets: [u8; 16] = rdata
                .try_into()
                .map_err(|_| DnsError::Malformed("AAAA record is not sixteen bytes"))?;
            Record::Aaaa(Ipv6Addr::from(octets))
        }
        TYPE_TXT => Record::Txt(parse_txt(rdata)?),
        TYPE_SRV => {
            if rdata.len() < 7 {
                return Err(DnsError::Malformed("SRV record is too short"));
            }
            let (target, _) = read_name(message, start + 6)?;
            Record::Srv(SrvRecord {
                priority: read_u16(message, start)?,
                weight: read_u16(message, start + 2)?,
                port: read_u16(message, start + 4)?,
                target,
            })
        }
        _ => return Ok(None),
    };
    Ok(Some(record))
}

/// Parse the length-prefixed character strings of a TXT record.
pub(super) fn parse_txt(rdata: &[u8]) -> Result<Vec<Vec<u8>>, DnsError> {
    let mut strings = Vec::new();
    let mut rest = rdata;
    while let Some((&length, tail)) = rest.split_first() {
        let length = usize::from(length);
        let (string, tail) = tail
            .get(..length)
            .map(|s| (s, &tail[length..]))
            .ok_or(DnsError::Truncated)?;
        strings.push(string.to_vec());
        rest = tail;
    }
    Ok(strings)
}
