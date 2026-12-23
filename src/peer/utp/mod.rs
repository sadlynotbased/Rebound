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

use std::net::SocketAddr;
use std::sync::mpsc::SyncSender;
use std::time::Duration;

/// Advertised receive buffer.
const RECEIVE_WINDOW: u32 = 1 << 20;
/// How long the driver blocks waiting for a packet.
const POLL: Duration = Duration::from_millis(10);
/// Chunks buffered from the application before writes start blocking.
const OUTGOING_QUEUE: usize = 64;
/// Data chunks buffered from a driver before the reader must consume them.
const DELIVERY_QUEUE: usize = 1024;

/// Commands a stream or writer sends to its own driver thread.
pub(super) enum Command {
    /// Send uTP SYN probes from this connection's socket to `target`, at most
    /// `probes` of them, then report how many were sent.
    Punch {
        target: SocketAddr,
        probes: u32,
        reply: SyncSender<u32>,
    },
}

/// Hard cap on punch probes per request, enforced independently by the
/// driver so a caller cannot flood a target through the connection's socket.
pub(super) const MAX_PUNCH_PROBES: u32 = 8;

/// Slots in the stream-to-driver command channel.
const COMMAND_QUEUE: usize = 4;

/// How long a punch waits for its driver to service the request.
///
/// The driver polls its socket every [`POLL`], so this only fires when the
/// driver is stuck or already gone.
const PUNCH_TIMEOUT: Duration = Duration::from_secs(1);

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
