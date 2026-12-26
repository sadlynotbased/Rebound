use super::*;

/// Send one holepunch message over a peer connection.
pub(super) fn send_holepunch(
    stream: &mut PeerStream,
    id: u8,
    message: extension::HolepunchMessage,
) -> io::Result<()> {
    wire::write_message(
        stream,
        &wire::Message::Extended {
            id,
            payload: extension::encode_holepunch(message),
        },
    )
}

/// How many holepunch messages one connection keeps pending.
///
/// The registered channel is a plain `Sender` (the pool API is shared with
/// other code), so the bound is applied by the session when it drains the
/// channel: messages beyond this depth are dropped instead of growing memory
/// without limit. The queue is drained on every session loop iteration, and
/// prompt reads keep that loop turning at least every 200 ms (see
/// `session::IDLE_POLL`).
pub(super) const HOLEPUNCH_QUEUE_DEPTH: usize = 64;

/// Timeout used for the rest of a message once its first bytes arrived.
///
/// The session's short idle poll only applies before a message starts:
/// timing out in the middle of a frame would desynchronise the stream, so any
/// progress switches back to this normal timeout.
pub(super) const PEER_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Whether shortening the read timeout can actually interrupt a read.
///
/// TCP and MSE streams support it on the stream itself. uTP blocks on a
/// channel inside its driver, but its stream has a read timeout of its own,
/// applied by [`set_read_timeout`], so an idle connection can still wake up to
/// service its outbound queue.
pub(super) fn can_interrupt_reads(stream: &PeerStream) -> bool {
    matches!(
        stream,
        PeerStream::Plain(_) | PeerStream::Encrypted(_) | PeerStream::Utp(_)
    )
}

/// Apply a read timeout to whichever stream can honour it.
pub(super) fn set_read_timeout(stream: &PeerStream, timeout: Option<Duration>) -> io::Result<()> {
    match stream {
        PeerStream::Utp(utp) => utp.set_read_timeout(timeout),
        other => other.set_read_timeout(timeout),
    }
}

/// The outcome of one prompt read.
pub(super) enum PromptRead {
    /// A complete message arrived.
    Message(wire::Message),
    /// Nothing arrived before the poll timeout; the caller may service its
    /// queue and try again.
    Idle,
    /// The peer closed the connection cleanly.
    Closed,
}

/// Read one message, applying a short timeout until the first byte arrives.
///
/// This lets an idle connection notice messages queued for it (see
/// [`HOLEPUNCH_POLL`]) without ever abandoning a partially read frame: as soon
/// as the first bytes are read the normal [`PEER_READ_TIMEOUT`] is restored.
///
/// `leftover` carries bytes read past the previous message boundary on the
/// same stream; see [`wire::read_message_buf`].
pub(super) fn read_message_prompt(
    stream: &mut PeerStream,
    poll: Duration,
    leftover: &mut Vec<u8>,
) -> io::Result<PromptRead> {
    if !leftover.is_empty() {
        // A complete buffered message is returned immediately by
        // `read_message_buf`; a partial frame must continue with the normal
        // timeout so we never desynchronise the stream.
        set_read_timeout(stream, Some(PEER_READ_TIMEOUT))?;
        return match wire::read_message_buf(stream, leftover) {
            Ok(Some(message)) => Ok(PromptRead::Message(message)),
            Ok(None) => Ok(PromptRead::Closed),
            Err(error) => Err(error),
        };
    }
    let mut prompt = PromptReadStream {
        stream,
        poll,
        first: true,
    };
    match wire::read_message_buf(&mut prompt, leftover) {
        Ok(Some(message)) => Ok(PromptRead::Message(message)),
        Ok(None) => Ok(PromptRead::Closed),
        Err(error) if is_timeout(&error) => {
            set_read_timeout(prompt.stream, Some(PEER_READ_TIMEOUT))?;
            if !leftover.is_empty() {
                // Bytes from a mid-frame read were buffered; dropping out as
                // Idle would desynchronise the stream.
                return Err(error);
            }
            Ok(PromptRead::Idle)
        }
        Err(error) => Err(error),
    }
}

/// Whether an i/o error is a read timeout rather than a broken connection.
pub(super) fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Reader that applies `poll` to the first read of a message only.
struct PromptReadStream<'a> {
    stream: &'a mut PeerStream,
    poll: Duration,
    first: bool,
}

impl Read for PromptReadStream<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if !self.first {
            return self.stream.read(buffer);
        }
        self.first = false;
        set_read_timeout(self.stream, Some(self.poll))?;
        let read = self.stream.read(buffer)?;
        // Any progress means a frame is in flight; give it the full timeout.
        if read > 0 {
            set_read_timeout(self.stream, Some(PEER_READ_TIMEOUT))?;
        }
        Ok(read)
    }
}

/// Decide what a rendezvous request should produce.
///
/// On success the first message goes to the initiating peer (carrying the
/// target endpoint) and the second to the target peer (carrying the
/// initiator's endpoint). On failure the tuple is the address from the request
/// and the error code to report back, as BEP 55 requires.
pub(super) fn plan_rendezvous(
    target: SocketAddr,
    initiator: SocketAddr,
    own_endpoint: Option<SocketAddr>,
    target_state: HolepunchTarget,
) -> Result<
    (extension::HolepunchMessage, extension::HolepunchMessage),
    (SocketAddr, extension::HolepunchError),
> {
    use extension::{HolepunchError, HolepunchMessage};

    if target.port() == 0 || target.ip().is_unspecified() {
        return Err((target, HolepunchError::NoSuchPeer));
    }
    if own_endpoint == Some(target) {
        return Err((target, HolepunchError::NoSelf));
    }
    match target_state {
        HolepunchTarget::NotConnected => Err((target, HolepunchError::NotConnected)),
        HolepunchTarget::Connected {
            supports_holepunch: false,
        } => Err((target, HolepunchError::NoSupport)),
        HolepunchTarget::Connected {
            supports_holepunch: true,
        } => Ok((
            HolepunchMessage::Connect { address: target },
            HolepunchMessage::Connect { address: initiator },
        )),
    }
}

/// Handle one incoming `ut_holepunch` message.
pub(super) fn handle_holepunch(
    stream: &mut PeerStream,
    pool: &PeerPool,
    remote: SocketAddr,
    own_endpoint: Option<SocketAddr>,
    peer_holepunch_id: Option<u8>,
    message: extension::HolepunchMessage,
) -> io::Result<()> {
    use extension::{HolepunchError, HolepunchMessage};

    // We can only answer over a connection whose peer advertised the id.
    let Some(id) = peer_holepunch_id else {
        return Ok(());
    };
    // A uTP connection knows the UDP endpoint it is using, which is the one
    // its NAT mapping belongs to and therefore the meaningful address for
    // self-detection. The address a peer observes for us is only visible to
    // that peer; the source endpoint of the connection (`remote`) is what the
    // rendezvous Connect message advertises for the initiator, as BEP 55
    // intends.
    let own_endpoint = match stream {
        PeerStream::Utp(utp) => Some(utp.local_addr()),
        _ => own_endpoint,
    };
    match message {
        HolepunchMessage::Rendezvous { address } => {
            let target = pool.holepunch_target(address);
            match plan_rendezvous(address, remote, own_endpoint, target) {
                Ok((to_initiator, to_target)) => {
                    if deliver_holepunch(pool, address, to_target) {
                        send_holepunch(stream, id, to_initiator)?;
                    } else {
                        // The target disappeared between planning and delivery.
                        send_holepunch(
                            stream,
                            id,
                            HolepunchMessage::Error {
                                address,
                                code: HolepunchError::NotConnected,
                            },
                        )?;
                    }
                }
                Err((address, code)) => {
                    send_holepunch(stream, id, HolepunchMessage::Error { address, code })?;
                }
            }
        }
        HolepunchMessage::Connect { address } => {
            // Already connected: the spec says to ignore the message silently.
            if address.port() == 0 || pool.is_connected(address) {
                return Ok(());
            }
            if try_holepunch(address, pool, stream) {
                pool.add(address);
            }
        }
        HolepunchMessage::Error { address, code } => {
            ui::message(&format!(
                "  holepunch from {remote} for {address} failed: {code}"
            ));
        }
    }
    Ok(())
}

/// UDP probes sent by one holepunch attempt.
pub(super) const HOLEPUNCH_PROBES: u32 = 4;
/// Time to wait for a reply to each probe.
pub(super) const HOLEPUNCH_PROBE_WAIT: Duration = Duration::from_millis(150);

/// Punch a UDP hole towards `address` and report whether it went out.
///
/// A uTP connection punches from its own socket, so the NAT mapping that the
/// rendezvous peer was told about is the one that carries the probes. Other
/// transports have no shared socket and fall back to a fresh one. The attempt
/// is bounded by the probe count (and, for the fallback, `probes * wait`).
pub(super) fn try_holepunch(address: SocketAddr, pool: &PeerPool, stream: &PeerStream) -> bool {
    let punched = match stream {
        PeerStream::Utp(utp) => utp
            .punch(address, HOLEPUNCH_PROBES)
            .map(|sent| sent > 0)
            .unwrap_or(false),
        _ => punch_udp(address, HOLEPUNCH_PROBES, HOLEPUNCH_PROBE_WAIT),
    };
    if !punched {
        return false;
    }
    pool.note_punched(address);
    true
}

/// Send a few UDP probes and wait briefly for a reply from the endpoint.
pub(super) fn punch_udp(address: SocketAddr, probes: u32, wait: Duration) -> bool {
    if address.port() == 0 || address.ip().is_unspecified() {
        return false;
    }
    let bind = if address.is_ipv4() {
        SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    };
    let Ok(socket) = UdpSocket::bind(bind) else {
        return false;
    };
    if socket.connect(address).is_err() {
        return false;
    }
    let _ = socket.set_read_timeout(Some(wait));
    // A uTP SYN is the natural probe: a uTP endpoint answers it with STATE,
    // which both opens the NAT mapping and proves the peer is reachable.
    let probe = utp::Packet {
        kind: utp::PacketType::Syn,
        connection_id: util::random_u32() as u16,
        timestamp: 0,
        timestamp_difference: 0,
        window: 0,
        seq: 1,
        ack: 0,
        sack: None,
        payload: Vec::new(),
    }
    .encode();
    let mut buffer = [0u8; 256];
    for _ in 0..probes.max(1) {
        if socket.send(&probe).is_err() {
            return false;
        }
        match socket.recv(&mut buffer) {
            Ok(_) => return true,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::ConnectionRefused
                ) =>
            {
                continue
            }
            Err(_) => return false,
        }
    }
    false
}
