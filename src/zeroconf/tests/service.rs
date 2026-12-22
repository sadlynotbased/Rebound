//! Tests for DNS-SD service and instance names.

use super::{announcement_message, name, INFO_HASH, PEER_ID};

use crate::util;
use crate::zeroconf::message::{RData, Record, TYPE_PTR};
use crate::zeroconf::peer::parse_peers;
use crate::zeroconf::service::{
    host_name, info_hash_for_ptr, info_hash_from_subtype, instance_name, legacy_name,
    peer_id_from_instance, service_name, subtype_name,
};
use crate::zeroconf::Message;

#[test]
fn builds_and_parses_service_names() {
    let instance = instance_name(&PEER_ID);
    assert_eq!(
        instance.to_string(),
        format!("{}._bittorrent._tcp.local.", util::hex_encode(&PEER_ID))
    );
    assert_eq!(peer_id_from_instance(&instance), Some(PEER_ID));
    assert!(peer_id_from_instance(&service_name()).is_none());

    let subtype = subtype_name(&INFO_HASH);
    assert_eq!(
        subtype.to_string(),
        format!(
            "_{}._sub._bittorrent._tcp.local.",
            util::hex_encode(&INFO_HASH)
        )
    );
    assert_eq!(info_hash_from_subtype(&subtype), Some(INFO_HASH));
    assert_eq!(info_hash_for_ptr(&subtype), Some(INFO_HASH));
    assert_eq!(info_hash_for_ptr(&legacy_name(&INFO_HASH)), Some(INFO_HASH));
    assert!(info_hash_for_ptr(&service_name()).is_none());
}

#[test]
fn announcement_publishes_service_and_subtype() {
    let message = announcement_message();
    assert!(message.is_response());
    let ptrs: Vec<&Record> = message
        .answers
        .iter()
        .filter(|record| record.rtype == TYPE_PTR)
        .collect();
    assert!(ptrs.iter().any(|record| record.name == service_name()));
    assert!(ptrs
        .iter()
        .any(|record| record.name == subtype_name(&INFO_HASH)));

    let (port, target) = message
        .answers
        .iter()
        .find_map(|record| match &record.data {
            RData::Srv { port, target, .. } => Some((*port, target.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(port, 6881);
    assert_eq!(target, host_name(&PEER_ID));

    assert!(message
        .additionals
        .iter()
        .any(|record| matches!(record.data, RData::A(_))));
    assert!(Message::decode(&message.encode()).is_some());
}

#[test]
fn sets_a_fixed_peer_id_and_addresses() {
    // A socket is not needed for the name and record helpers.
    assert_eq!(
        host_name(&PEER_ID),
        name(&format!("{}.local.", util::hex_encode(&PEER_ID)))
    );
    let message = announcement_message();
    let decoded = Message::decode(&message.encode()).unwrap();
    assert_eq!(parse_peers(&decoded, None, None).len(), 1);
}
