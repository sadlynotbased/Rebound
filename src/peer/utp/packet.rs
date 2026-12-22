//! uTP packet encoding and decoding.

/// Payload size per packet, small enough to avoid IP fragmentation.
pub const MTU: usize = 1400;
const HEADER_LEN: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketType {
    Data = 0,
    Fin = 1,
    State = 2,
    Reset = 3,
    Syn = 4,
}

impl PacketType {
    fn from_nibble(value: u8) -> Option<Self> {
        match value {
            0 => Some(PacketType::Data),
            1 => Some(PacketType::Fin),
            2 => Some(PacketType::State),
            3 => Some(PacketType::Reset),
            4 => Some(PacketType::Syn),
            _ => None,
        }
    }
}

/// A uTP packet (version 1 header plus optional extensions and payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub kind: PacketType,
    pub connection_id: u16,
    pub timestamp: u32,
    pub timestamp_difference: u32,
    pub window: u32,
    pub seq: u16,
    pub ack: u16,
    /// Selective ACK bitmask, when present.
    pub sack: Option<Vec<u8>>,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            HEADER_LEN
                + self.sack.as_ref().map(|sack| sack.len() + 2).unwrap_or(0)
                + self.payload.len(),
        );
        out.push(((self.kind as u8) << 4) | 1);
        out.push(if self.sack.is_some() { 1 } else { 0 });
        out.extend_from_slice(&self.connection_id.to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.timestamp_difference.to_be_bytes());
        out.extend_from_slice(&self.window.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.ack.to_be_bytes());
        if let Some(sack) = &self.sack {
            out.push(0); // no further extension
            out.push(sack.len() as u8);
            out.extend_from_slice(sack);
        }
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Packet> {
        if bytes.len() < HEADER_LEN {
            return None;
        }
        let version = bytes[0] & 0x0f;
        if version != 1 {
            return None;
        }
        let kind = PacketType::from_nibble(bytes[0] >> 4)?;
        let mut next_extension = bytes[1];
        let mut offset = HEADER_LEN;
        let mut sack = None;
        while next_extension != 0 {
            let block_type = next_extension;
            let next = *bytes.get(offset)?;
            let length = *bytes.get(offset + 1)? as usize;
            offset += 2;
            let payload = bytes.get(offset..offset.checked_add(length)?)?;
            if block_type == 1 {
                sack = Some(payload.to_vec());
            }
            offset += length;
            next_extension = next;
        }
        Some(Packet {
            kind,
            connection_id: u16::from_be_bytes([bytes[2], bytes[3]]),
            timestamp: u32::from_be_bytes(bytes[4..8].try_into().ok()?),
            timestamp_difference: u32::from_be_bytes(bytes[8..12].try_into().ok()?),
            window: u32::from_be_bytes(bytes[12..16].try_into().ok()?),
            seq: u16::from_be_bytes([bytes[16], bytes[17]]),
            ack: u16::from_be_bytes([bytes[18], bytes[19]]),
            sack,
            payload: bytes[offset..].to_vec(),
        })
    }
}
