//! Tests for the zeroconf module, split by the code they exercise.

use super::*;
use crate::zeroconf::service::host_name;
use crate::zeroconf::transport::announcement;
use std::net::{IpAddr, Ipv4Addr};

mod codec;
mod peers;
mod service;
mod transport;

const PEER_ID: [u8; 20] = [0x11; 20];
const INFO_HASH: [u8; 20] = [0x22; 20];

fn name(text: &str) -> Name {
    Name::parse(text).unwrap()
}

fn announcement_message() -> Message {
    announcement(
        &PEER_ID,
        &INFO_HASH,
        6881,
        &host_name(&PEER_ID),
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))],
        RECORD_TTL,
    )
}
