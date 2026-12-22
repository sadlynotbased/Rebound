//! Piece bitfields, as used in the BitTorrent peer protocol.
//!
//! Bits are numbered from the most significant bit of the first byte, which
//! is what the wire protocol expects.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BitfieldError {
    WrongLength { expected: usize, actual: usize },
}

impl fmt::Display for BitfieldError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BitfieldError::WrongLength { expected, actual } => {
                write!(formatter, "bitfield is {actual} bytes, expected {expected}")
            }
        }
    }
}

impl std::error::Error for BitfieldError {}

/// A fixed-length set of bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bitfield {
    bytes: Vec<u8>,
    len: usize,
}

impl Bitfield {
    /// An empty bitfield with room for `len` bits.
    pub fn new(len: usize) -> Self {
        Self {
            bytes: vec![0; len.div_ceil(8)],
            len,
        }
    }

    /// Wrap wire bytes, validating their length and clearing spare bits.
    pub fn from_bytes(bytes: &[u8], len: usize) -> Result<Self, BitfieldError> {
        let expected = len.div_ceil(8);
        if bytes.len() != expected {
            return Err(BitfieldError::WrongLength {
                expected,
                actual: bytes.len(),
            });
        }
        let mut bitfield = Self {
            bytes: bytes.to_vec(),
            len,
        };
        bitfield.clear_spare_bits();
        Ok(bitfield)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn get(&self, index: usize) -> bool {
        index < self.len && self.bytes[index / 8] & (0x80 >> (index % 8)) != 0
    }

    pub fn set(&mut self, index: usize) {
        if index < self.len {
            self.bytes[index / 8] |= 0x80 >> (index % 8);
        }
    }

    pub fn clear(&mut self, index: usize) {
        if index < self.len {
            self.bytes[index / 8] &= !(0x80 >> (index % 8));
        }
    }

    pub fn count(&self) -> usize {
        self.bytes
            .iter()
            .map(|byte| byte.count_ones() as usize)
            .sum()
    }

    pub fn has_all(&self) -> bool {
        self.count() == self.len
    }

    fn clear_spare_bits(&mut self) {
        let spare = self.len % 8;
        if spare != 0 {
            if let Some(last) = self.bytes.last_mut() {
                *last &= 0xff << (8 - spare);
            }
        }
    }
}

#[cfg(test)]
mod tests;
