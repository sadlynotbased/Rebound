//! Tests for DNS name and message encoding and decoding.

use super::{name, INFO_HASH, PEER_ID};

use crate::zeroconf::message::{CLASS_IN, RESPONSE_FLAGS, TYPE_PTR};
use crate::zeroconf::name::{decode_name, encode_name, MAX_JUMPS, MAX_LABELS};
use crate::zeroconf::service::{host_name, instance_name, service_name, subtype_name};
use crate::zeroconf::{Message, Name, RData, Record};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

#[test]
fn parses_and_displays_names() {
    let parsed = name("_bittorrent._tcp.local.");
    assert_eq!(parsed.labels().len(), 3);
    assert_eq!(parsed.to_string(), "_bittorrent._tcp.local.");
    assert!(parsed.ends_with(&name("_tcp.local.")));
    assert!(parsed.eq_ignore_case(&name("_BitTorrent._TCP.local.")));
    assert_eq!(Name::parse(".").unwrap(), Name::default());
    assert!(Name::parse("").is_some());
    assert!(Name::parse("a..b").is_none());
    assert!(Name::parse(&"a".repeat(64)).is_none());
}

#[test]
fn encodes_and_decodes_a_query() {
    let message = Message::query(subtype_name(&INFO_HASH), TYPE_PTR);
    let decoded = Message::decode(&message.encode()).unwrap();
    assert_eq!(decoded.id, 0);
    assert!(!decoded.is_response());
    assert_eq!(decoded.questions.len(), 1);
    assert_eq!(decoded.questions[0].name, subtype_name(&INFO_HASH));
    assert_eq!(decoded.questions[0].qtype, TYPE_PTR);
    assert_eq!(decoded.questions[0].qclass, CLASS_IN);
    assert!(decoded.answers.is_empty());
}

#[test]
fn decodes_compressed_names() {
    let service = service_name();
    let target = instance_name(&PEER_ID);
    let mut names = HashMap::new();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&RESPONSE_FLAGS.to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    encode_name(&service, &mut bytes, &mut names);
    bytes.extend_from_slice(&TYPE_PTR.to_be_bytes());
    bytes.extend_from_slice(&CLASS_IN.to_be_bytes());
    // The answer owner is a pointer to the question name at offset 12.
    bytes.extend_from_slice(&[0xc0, 0x0c]);
    bytes.extend_from_slice(&TYPE_PTR.to_be_bytes());
    bytes.extend_from_slice(&CLASS_IN.to_be_bytes());
    bytes.extend_from_slice(&120u32.to_be_bytes());
    let mut rdata = Vec::new();
    encode_name(&target, &mut rdata, &mut names);
    bytes.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&rdata);

    let message = Message::decode(&bytes).unwrap();
    assert_eq!(message.questions[0].name, service);
    assert_eq!(message.answers[0].name, service);
    assert_eq!(message.answers[0].data, RData::Ptr(target));
}

#[test]
fn encoding_compresses_repeated_names() {
    let instance = instance_name(&PEER_ID);
    let message = Message::response(vec![
        Record::ptr(service_name(), instance.clone(), 1),
        Record::srv(instance.clone(), 6881, host_name(&PEER_ID), 1),
        Record::txt(instance.clone(), vec![b"txtvers=1".to_vec()], 1),
    ]);
    let decoded = Message::decode(&message.encode()).unwrap();
    assert_eq!(decoded.answers, message.answers);
    // The instance name appears three times but its service label is
    // stored once; later occurrences become compression pointers.
    let encoded = message.encode();
    let label = b"_bittorrent";
    assert_eq!(
        encoded
            .windows(label.len())
            .filter(|window| *window == label)
            .count(),
        1
    );
}

#[test]
fn compression_registers_only_fully_written_suffixes() {
    // Too long for one wire name, so encoding stops part-way through.
    let long = Name::new((0..100).map(|index| format!("label{index:03}")));
    let mut out = Vec::new();
    let mut names = HashMap::new();
    encode_name(&long, &mut out, &mut names);
    assert!(!names.is_empty());
    for (suffix, offset) in &names {
        let mut offset = usize::from(*offset);
        let decoded = decode_name(&out, &mut offset).unwrap();
        assert_eq!(decoded.labels(), suffix.as_slice());
    }
}

#[test]
fn invalid_labels_are_dropped_from_names() {
    let name = Name::new(vec![
        "a".to_string(),
        String::new(),
        "b".repeat(64),
        "c".to_string(),
    ]);
    assert_eq!(name.labels(), &["a".to_string(), "c".to_string()]);
}

#[test]
fn roundtrips_srv_txt_and_address_records() {
    let instance = instance_name(&PEER_ID);
    let host = host_name(&PEER_ID);
    let message = Message {
        id: 0,
        flags: RESPONSE_FLAGS,
        questions: Vec::new(),
        answers: vec![
            Record::srv(instance.clone(), 6881, host.clone(), 120),
            Record::txt(
                instance.clone(),
                vec![b"txtvers=1".to_vec(), Vec::new(), vec![0xff; 255]],
                120,
            ),
            Record::a(host.clone(), Ipv4Addr::new(192, 0, 2, 1), 120),
            Record::aaaa(host, Ipv6Addr::LOCALHOST, 120),
        ],
        authorities: Vec::new(),
        additionals: Vec::new(),
    };
    let decoded = Message::decode(&message.encode()).unwrap();
    assert_eq!(decoded, message);
}

#[test]
fn rejects_malformed_messages() {
    let cases: &[&[u8]] = &[
        // Empty and truncated header.
        &[],
        &[0; 11],
        // Header claims a question but there is none.
        &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
        // Truncated question name.
        &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'a'],
        // Reserved label type.
        &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 1, 0, 1],
        // Compression pointer pointing at itself.
        &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 12, 0, 1],
        // Compression pointer pointing forwards.
        &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x10, 0, 12, 0, 1],
        // Record with rdata longer than the message.
        &[
            0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2,
        ],
        // TXT string longer than its rdata.
        &[
            0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 16, 0, 1, 0, 0, 0, 0, 0, 2, 5, b'a',
        ],
        // Impossible section counts.
        &[0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
    ];
    for case in cases {
        assert!(Message::decode(case).is_none(), "{case:?}");
    }
}

#[test]
fn rejects_too_many_labels_and_pointer_chains() {
    // A name of MAX_LABELS + 1 one-byte labels is too long.
    let mut bytes = Vec::new();
    for _ in 0..(MAX_LABELS + 1) {
        bytes.push(1);
        bytes.push(b'a');
    }
    bytes.push(0);
    let mut offset = 0;
    assert!(decode_name(&bytes, &mut offset).is_none());

    // A chain of backwards pointers longer than MAX_JUMPS is cut off.
    let mut bytes = vec![0u8]; // the root name at offset 0
    let mut last = 0usize;
    for _ in 0..=MAX_JUMPS {
        let here = bytes.len();
        bytes.extend_from_slice(&(0xc000u16 | last as u16).to_be_bytes());
        last = here;
    }
    let mut offset = last;
    assert!(decode_name(&bytes, &mut offset).is_none());
}
