//! uTP (BEP 29): a reliable, congestion-controlled stream over UDP.
//!
//! An outgoing connection owns one connected UDP socket and a driver thread.
//! A listener instead shares a single UDP socket between every accepted
//! connection: a demultiplexing thread dispatches datagrams by connection id
//! and each connection's driver handles ACKs, retransmits and flow control.
//!
//! Drivers implement the SYN/STATE handshake, in-order delivery, cumulative
//! ACKs, retransmission with an RTT-derived timeout, a receive window and a
//! delay-based (LEDBAT-style) congestion window.

mod congestion;
mod driver;
mod listener;
mod packet;
mod seq;
mod stream;
mod transport;

#[cfg(test)]
mod tests;

pub use listener::UtpListener;
pub use packet::{Packet, PacketType, MTU};
pub use stream::{UtpStream, UtpWriter};

use std::time::Duration;

/// Advertised receive buffer.
const RECEIVE_WINDOW: u32 = 1 << 20;
/// How long the driver blocks waiting for a packet.
const POLL: Duration = Duration::from_millis(10);
/// Chunks buffered from the application before writes start blocking.
const OUTGOING_QUEUE: usize = 64;
/// Data chunks buffered from a driver before the reader must consume them.
const DELIVERY_QUEUE: usize = 1024;

/// Microseconds since the Unix epoch, truncated to the uTP timestamp width.
///
/// uTP timestamps are echoed back as round-trip measurements, so they must
/// share an epoch with the peer's clock. A process-relative clock (such as
/// `Instant`) breaks that check, so the wall clock is used.
fn micros() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_micros() as u32)
        .unwrap_or(0)
}
