use super::*;
use crate::bencode::Value;

/// A file entry in a v2 file tree, with an optional pieces root.
fn v2_file(length: u64, root: Option<[u8; 32]>) -> Value {
    let mut properties = vec![("length", Value::int(length as i64))];
    if let Some(root) = root {
        properties.push(("pieces root", Value::bytes(root.to_vec())));
    }
    Value::dict([("", Value::dict(properties))])
}

mod exchange;
mod info;
mod merkle;
mod selection;
mod v2;
