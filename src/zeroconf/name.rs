//! DNS names: parsing, case-insensitive comparison, and bounded wire
//! encoding with compression pointers.

use std::collections::HashMap;
use std::fmt;

/// Largest DNS label, in bytes.
const MAX_LABEL: usize = 63;

/// Largest encoded DNS name, in bytes.
const MAX_NAME: usize = 255;

/// Most labels accepted while decoding a name.
pub(crate) const MAX_LABELS: usize = 128;

/// Most compression pointers followed while decoding a name.
pub(crate) const MAX_JUMPS: usize = 64;

/// The top bits of a compression pointer.
const POINTER: u16 = 0xc000;

/// The largest offset a compression pointer can address.
const MAX_POINTER_OFFSET: usize = 0x3fff;

/// A DNS name as a sequence of labels, without the terminating root.
///
/// Names are compared case-insensitively for DNS purposes with
/// [`Name::eq_ignore_case`]; the derived `Eq` is exact and is only used by
/// tests and map keys of names we constructed ourselves.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Name {
    labels: Vec<String>,
}

impl Name {
    /// Build a name from labels.
    pub fn new<I, S>(labels: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        // Keep the invariant that every label is encodable: compression maps
        // suffixes to wire offsets, which is only sound for labels that are
        // actually written.
        Self {
            labels: labels
                .into_iter()
                .map(Into::into)
                .filter(|label: &String| !label.is_empty() && label.len() <= MAX_LABEL)
                .collect(),
        }
    }

    /// Parse a dotted name such as `_bittorrent._tcp.local.`.
    ///
    /// A single trailing dot is accepted. Returns `None` for empty labels or
    /// labels longer than 63 bytes, or when the encoded name would exceed 255
    /// bytes.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.strip_suffix('.').unwrap_or(text);
        if text.is_empty() {
            return Some(Self::default());
        }
        let labels: Vec<&str> = text.split('.').collect();
        let mut total = 1;
        for label in &labels {
            if label.is_empty() || label.len() > MAX_LABEL {
                return None;
            }
            total += 1 + label.len();
        }
        if total > MAX_NAME {
            return None;
        }
        Some(Self::new(labels))
    }

    /// The labels making up this name.
    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    /// Whether this is the root name.
    pub fn is_empty(&self) -> bool {
        self.labels.is_empty()
    }

    /// Whether this name ends with `suffix`, ignoring ASCII case.
    pub fn ends_with(&self, suffix: &Name) -> bool {
        let count = suffix.labels.len();
        self.labels.len() >= count
            && self.labels[self.labels.len() - count..]
                .iter()
                .zip(&suffix.labels)
                .all(|(left, right)| left.eq_ignore_ascii_case(right))
    }

    /// Whether two names are equal, ignoring ASCII case.
    pub fn eq_ignore_case(&self, other: &Name) -> bool {
        self.labels.len() == other.labels.len()
            && self
                .labels
                .iter()
                .zip(&other.labels)
                .all(|(left, right)| left.eq_ignore_ascii_case(right))
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.labels.is_empty() {
            return write!(formatter, ".");
        }
        for label in &self.labels {
            write!(formatter, "{label}.")?;
        }
        Ok(())
    }
}

/// Encode a name, compressing it against suffixes already written.
///
/// Invalid labels (empty or longer than 63 bytes) are skipped and the total
/// name is capped at 255 bytes, so encoding never panics on odd input.
pub(crate) fn encode_name(name: &Name, out: &mut Vec<u8>, names: &mut HashMap<Vec<String>, u16>) {
    let labels = name.labels();
    // Only this many labels fit in one wire name; the rest are dropped.
    let mut written_end = 0;
    let mut used = 0;
    for (index, label) in labels.iter().enumerate() {
        if label.is_empty() || label.len() > MAX_LABEL {
            continue;
        }
        // Leave room for the length byte and the terminating root.
        if used + 1 + label.len() + 1 > MAX_NAME {
            break;
        }
        used += 1 + label.len();
        written_end = index + 1;
    }

    for (index, label) in labels.iter().enumerate() {
        if index >= written_end {
            break;
        }
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_LABEL {
            continue;
        }
        // The wire name from here is exactly this prefix of the labels, so
        // that is what a compression pointer may be registered for. Using
        // the whole remainder would register labels that get dropped.
        let suffix = labels[index..written_end].to_vec();
        if let Some(&offset) = names.get(&suffix) {
            out.extend_from_slice(&(POINTER | offset).to_be_bytes());
            return;
        }
        if out.len() <= MAX_POINTER_OFFSET {
            names.insert(suffix, out.len() as u16);
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
}

/// Decode a name at `offset`, following compression pointers.
///
/// Pointers must point backwards, at most [`MAX_JUMPS`] are followed and at
/// most [`MAX_LABELS`] labels are accepted, so loops and malicious nesting end
/// in `None` rather than an infinite loop.
pub(crate) fn decode_name(message: &[u8], offset: &mut usize) -> Option<Name> {
    let mut labels = Vec::new();
    let mut position = *offset;
    let mut resume = None;
    let mut jumps = 0;
    loop {
        let length = *message.get(position)?;
        if length & 0xc0 == 0xc0 {
            let low = *message.get(position + 1)?;
            let target = (((length & 0x3f) as usize) << 8) | low as usize;
            // Only backwards pointers are valid; this also rules out loops.
            if target >= position {
                return None;
            }
            jumps += 1;
            if jumps > MAX_JUMPS {
                return None;
            }
            if resume.is_none() {
                resume = Some(position + 2);
            }
            position = target;
            continue;
        }
        if length & 0xc0 != 0 {
            return None;
        }
        position += 1;
        if length == 0 {
            break;
        }
        let length = length as usize;
        if length > MAX_LABEL {
            return None;
        }
        let label = message.get(position..position + length)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        if labels.len() > MAX_LABELS {
            return None;
        }
        position += length;
    }
    *offset = resume.unwrap_or(position);
    Some(Name::new(labels))
}
