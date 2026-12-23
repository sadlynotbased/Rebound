//! Minimal bencode (BEP 3) encoder and decoder.
//!
//! Bencode is used for tracker responses, the torrent metadata and the
//! messages of the extension protocol.

use std::collections::BTreeMap;
use std::fmt;

/// A decoded bencode value. Dictionaries keep their keys sorted, which is
/// also the canonical encoding order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Dict(BTreeMap<Vec<u8>, Value>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    UnexpectedEof,
    InvalidToken(u8),
    InvalidInteger,
    InvalidLength,
    TrailingData,
    TooDeep,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnexpectedEof => write!(formatter, "unexpected end of bencode data"),
            Error::InvalidToken(token) => write!(formatter, "invalid bencode token 0x{token:02x}"),
            Error::InvalidInteger => write!(formatter, "invalid bencode integer"),
            Error::InvalidLength => write!(formatter, "invalid bencode string length"),
            Error::TrailingData => write!(formatter, "trailing data after bencode value"),
            Error::TooDeep => write!(formatter, "bencode nesting too deep"),
        }
    }
}

impl std::error::Error for Error {}

const MAX_DEPTH: usize = 64;

impl Value {
    /// Look up a key in a dictionary value.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Dict(map) => map.get(key.as_bytes()),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        self.as_bytes()
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
    }

    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::List(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&BTreeMap<Vec<u8>, Value>> {
        match self {
            Value::Dict(map) => Some(map),
            _ => None,
        }
    }
}

/// Decode exactly one bencode value; trailing bytes are an error.
pub fn decode(data: &[u8]) -> Result<Value, Error> {
    let mut position = 0;
    let value = parse_value(data, &mut position, 0)?;
    if position != data.len() {
        return Err(Error::TrailingData);
    }
    Ok(value)
}

/// Decode one bencode value and report how many bytes it consumed.
///
/// The extension protocol sends raw payload bytes after a bencoded header,
/// so a prefix decoder is required there.
pub fn decode_prefix(data: &[u8]) -> Result<(Value, usize), Error> {
    let mut position = 0;
    let value = parse_value(data, &mut position, 0)?;
    Ok((value, position))
}

/// Byte range of a field's value inside a top-level dictionary.
///
/// The info hash covers the *raw* info dictionary, so callers must slice the
/// original bytes instead of re-encoding the parsed value.
pub fn field_span(data: &[u8], key: &str) -> Result<Option<(usize, usize)>, Error> {
    match data.first() {
        Some(b'd') => {}
        Some(&other) => return Err(Error::InvalidToken(other)),
        None => return Err(Error::UnexpectedEof),
    }
    let mut position = 1;
    let mut span = None;
    while data.get(position) != Some(&b'e') {
        let name = parse_bytes(data, &mut position)?;
        let start = position;
        parse_value(data, &mut position, 0)?;
        if name == key.as_bytes() {
            // Keep the last occurrence: `decode` stores dictionaries in a map,
            // so a later duplicate key overwrites an earlier one. Returning
            // the first span would then disagree with the decoded value.
            span = Some((start, position));
        }
    }
    Ok(span)
}

/// Borrow the raw bytes of a top-level dictionary field.
///
/// This is the zero-copy companion to [`field_span`]: the BEP 52 info hash
/// must cover the original encoding of the info dictionary, so callers hash
/// the slice instead of re-encoding the parsed value.
pub fn field_bytes<'a>(data: &'a [u8], key: &str) -> Result<Option<&'a [u8]>, Error> {
    Ok(field_span(data, key)?.map(|(start, end)| &data[start..end]))
}

fn parse_value(data: &[u8], position: &mut usize, depth: usize) -> Result<Value, Error> {
    if depth > MAX_DEPTH {
        return Err(Error::TooDeep);
    }
    match *data.get(*position).ok_or(Error::UnexpectedEof)? {
        b'i' => {
            *position += 1;
            parse_int(data, position).map(Value::Int)
        }
        b'l' => {
            *position += 1;
            let mut items = Vec::new();
            loop {
                if data.get(*position) == Some(&b'e') {
                    *position += 1;
                    break;
                }
                items.push(parse_value(data, position, depth + 1)?);
            }
            Ok(Value::List(items))
        }
        b'd' => {
            *position += 1;
            let mut map = BTreeMap::new();
            loop {
                if data.get(*position) == Some(&b'e') {
                    *position += 1;
                    break;
                }
                let key = parse_bytes(data, position)?;
                let value = parse_value(data, position, depth + 1)?;
                map.insert(key, value);
            }
            Ok(Value::Dict(map))
        }
        b'0'..=b'9' => parse_bytes(data, position).map(Value::Bytes),
        other => Err(Error::InvalidToken(other)),
    }
}

fn parse_int(data: &[u8], position: &mut usize) -> Result<i64, Error> {
    let start = *position;
    let end = data[start..]
        .iter()
        .position(|&byte| byte == b'e')
        .map(|offset| start + offset)
        .ok_or(Error::UnexpectedEof)?;
    let text = std::str::from_utf8(&data[start..end]).map_err(|_| Error::InvalidInteger)?;
    let value = text.parse::<i64>().map_err(|_| Error::InvalidInteger)?;
    *position = end + 1;
    Ok(value)
}

fn parse_bytes(data: &[u8], position: &mut usize) -> Result<Vec<u8>, Error> {
    let start = *position;
    let colon = data[start..]
        .iter()
        .position(|&byte| byte == b':')
        .map(|offset| start + offset)
        .ok_or(Error::UnexpectedEof)?;
    let text = std::str::from_utf8(&data[start..colon]).map_err(|_| Error::InvalidLength)?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::InvalidLength);
    }
    let length: usize = text.parse().map_err(|_| Error::InvalidLength)?;
    let begin = colon + 1;
    let end = begin.checked_add(length).ok_or(Error::InvalidLength)?;
    if end > data.len() {
        return Err(Error::UnexpectedEof);
    }
    *position = end;
    Ok(data[begin..end].to_vec())
}

/// Append the canonical bencode encoding of `value` to `out`.
pub fn encode(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Int(number) => {
            out.push(b'i');
            out.extend_from_slice(number.to_string().as_bytes());
            out.push(b'e');
        }
        Value::Bytes(bytes) => {
            out.extend_from_slice(bytes.len().to_string().as_bytes());
            out.push(b':');
            out.extend_from_slice(bytes);
        }
        Value::List(items) => {
            out.push(b'l');
            for item in items {
                encode(item, out);
            }
            out.push(b'e');
        }
        Value::Dict(map) => {
            out.push(b'd');
            for (key, item) in map {
                out.extend_from_slice(key.len().to_string().as_bytes());
                out.push(b':');
                out.extend_from_slice(key);
                encode(item, out);
            }
            out.push(b'e');
        }
    }
}

/// Encode a value into a fresh buffer.
pub fn encode_to_vec(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode(value, &mut out);
    out
}

impl Value {
    pub fn int(value: i64) -> Self {
        Value::Int(value)
    }

    pub fn bytes(value: impl Into<Vec<u8>>) -> Self {
        Value::Bytes(value.into())
    }

    pub fn text(value: &str) -> Self {
        Value::Bytes(value.as_bytes().to_vec())
    }

    pub fn list(items: Vec<Value>) -> Self {
        Value::List(items)
    }

    pub fn dict<K: Into<Vec<u8>>>(entries: impl IntoIterator<Item = (K, Value)>) -> Self {
        Value::Dict(
            entries
                .into_iter()
                .map(|(key, value)| (key.into(), value))
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests;
