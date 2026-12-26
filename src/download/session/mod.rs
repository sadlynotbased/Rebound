use super::*;

/// Blocks per peer kept in flight. At 16 KiB per block this is ~4 MiB.
pub(super) const PEER_WINDOW: u32 = 256;

/// How long a job may go without a block before it is reclaimed.
///
/// A stalled connection otherwise holds its pieces to the end: the blocks are
/// never re-requested from another peer, so the tail of the download crawls
/// at the stalled peer's pace. The job is cancelled (the base protocol
/// `cancel`, BEP 3), the piece returns to the queue and the peer skips it for
/// a while so it does not immediately re-claim it. The bound is far below the
/// historic 30 s: one stalled connection holds up to [`PEER_WINDOW`] blocks
/// (4 MiB) hostage, and on a real link an unchoked peer answers a request
/// within a round trip.
pub(super) const STALE_JOB: Duration = Duration::from_secs(10);

/// How long a reclaimed piece is skipped by the peer that stalled on it.
const STALE_SKIP: Duration = Duration::from_secs(60);

/// How long an idle connection waits before re-evaluating its claims.
///
/// Prompt reads let the session notice requeued pieces and stale claims
/// ([`STALE_PIECE`](claim::STALE_PIECE)) within this bound instead of waiting
/// for the peer's next message; once a frame starts arriving it always gets
/// the full timeout, so the stream never desynchronises.
const IDLE_POLL: Duration = Duration::from_millis(200);

/// Read timeout while transfer is active.
///
/// Bounds how long we wait for the next message so stale-job reclaim and
/// holepunch draining still run, but avoids toggling the socket timeout on
/// every message (the old 200ms prompt did two syscalls per message on the hot
/// path). It must stay well below [`STALE_JOB`] so a stalled peer is reclaimed
/// in time.
const ACTIVE_POLL: Duration = Duration::from_secs(5);

/// One piece being downloaded from a peer.
pub(super) struct PieceJob {
    pub(super) index: u32,
    pub(super) buffer: Vec<u8>,
    pub(super) received: Vec<bool>,
    pub(super) received_count: u32,
    pub(super) block_count: u32,
    pub(super) requested: u32,
    /// Last time a block for this piece arrived; jobs that stall longer than
    /// [`STALE_JOB`] are cancelled and requeued for other peers.
    pub(super) progress: Instant,
    /// BEP 30 Merkle path carried by the first `hashpiece` subpiece, checked
    /// against the torrent root before the piece is written.
    pub(super) merkle_path: Option<Vec<(usize, [u8; 20])>>,
}

impl PieceJob {
    pub(super) fn new(index: u32, piece_len: usize) -> Self {
        let block_count = piece_len.div_ceil(wire::BLOCK_SIZE as usize) as u32;
        Self {
            index,
            buffer: vec![0; piece_len],
            received: vec![false; block_count as usize],
            received_count: 0,
            block_count,
            requested: 0,
            progress: Instant::now(),
            merkle_path: None,
        }
    }

    pub(super) fn block_length(&self, block: u32) -> u32 {
        let begin = block * wire::BLOCK_SIZE;
        (self.buffer.len() as u32 - begin).min(wire::BLOCK_SIZE)
    }

    /// Whether `block` is one we asked for and have not received yet.
    ///
    /// Blocks past `requested` are unsolicited: a peer may send anything, but
    /// counting it would make `received_count` exceed `requested`.
    pub(super) fn accepts_block(&self, block: u32) -> bool {
        block < self.block_count && block < self.requested && !self.received[block as usize]
    }

    /// Requested blocks still owed by this peer when it rejects the piece.
    ///
    /// Saturating: unsolicited blocks may have pushed `received_count` past
    /// `requested` before they were rejected.
    pub(super) fn rejected_in_flight(&self) -> u32 {
        self.requested.saturating_sub(self.received_count)
    }
}

/// Wire size of one `request`/`cancel` message: the 4-byte length prefix, the
/// 1-byte id and three 4-byte integers.
pub(super) const TRIPLET_MESSAGE_SIZE: usize = 4 + 1 + 3 * 4;

/// Encode one `request` message into `writer` without flushing it.
///
/// Used both for single writes (on the stack, one syscall) and for bursts: a
/// full [`PEER_WINDOW`] fill is otherwise two tiny syscalls per 17-byte
/// message, which costs far more than the copy into one buffer.
pub(super) fn encode_request<W: Write>(
    writer: &mut W,
    index: u32,
    block: u32,
    length: u32,
) -> io::Result<()> {
    wire::write_message(
        writer,
        &wire::Message::Request {
            index,
            begin: block * wire::BLOCK_SIZE,
            length,
        },
    )
}

/// Cancel every block of `job` the peer has not sent yet (BEP 3).
///
/// The cancels are encoded into one buffer and written with a single
/// `write_all`: re-choking or reclaiming a stalled piece cancels up to
/// [`PEER_WINDOW`] blocks at once.
fn cancel_job(stream: &mut PeerStream, job: &PieceJob) -> io::Result<()> {
    let mut batch = Vec::with_capacity(job.requested as usize * TRIPLET_MESSAGE_SIZE);
    for block in 0..job.requested {
        if !job.received[block as usize] {
            wire::write_message(
                &mut batch,
                &wire::Message::Cancel {
                    index: job.index,
                    begin: block * wire::BLOCK_SIZE,
                    length: job.block_length(block),
                },
            )?;
        }
    }
    stream.write_all(&batch)
}

/// Drop jobs for pieces completed elsewhere, cancel and requeue jobs whose
/// blocks stopped arriving.
///
/// A connection whose peer stopped sending keeps its whole request window
/// hostage: up to [`PEER_WINDOW`] blocks never arrive, so the job's `have`
/// check (which runs on block arrival) never fires and the blocks are never
/// freed. Jobs for pieces another peer already completed are cancelled right
/// away so the window is reusable, jobs that stopped receiving blocks are
/// reclaimed after [`STALE_JOB`]. `skip` records the dropped pieces so the
/// caller does not immediately re-claim them from the same stalled peer, and
/// `in_flight` is corrected for the outstanding blocks. Cancel is a base
/// protocol message (BEP 3), so it is safe for peers without the fast
/// extension.
pub(super) fn drop_stale_jobs(
    stream: &mut PeerStream,
    shared: &Shared,
    remote: SocketAddr,
    jobs: &mut Vec<PieceJob>,
    in_flight: &mut u32,
    skip: &mut BTreeMap<u32, Instant>,
    max_stall: Duration,
) -> io::Result<()> {
    let now = Instant::now();
    let mut position = 0;
    while position < jobs.len() {
        let job = &jobs[position];
        if shared.have.lock().unwrap().get(job.index as usize) {
            // Completed by another peer (an endgame duplicate): the rest of
            // this copy would never be kept, so free the request window.
            let job = jobs.swap_remove(position);
            cancel_job(stream, &job)?;
            *in_flight = in_flight.saturating_sub(job.rejected_in_flight());
            continue;
        }
        if now.duration_since(jobs[position].progress) < max_stall {
            position += 1;
            continue;
        }
        let job = jobs.swap_remove(position);
        cancel_job(stream, &job)?;
        // Saturating: unsolicited blocks may have pushed `received_count`
        // past `requested` (see `rejected_in_flight`).
        *in_flight = in_flight.saturating_sub(job.rejected_in_flight());
        skip.insert(job.index, now);
        shared.requeue(job.index);
        if debug_enabled() {
            ui::message(&format!(
                "  reb debug: reclaimed piece {} from {remote}",
                job.index
            ));
        }
    }
    Ok(())
}

mod hashpiece;
use hashpiece::*;
mod trackers;
use trackers::*;

/// Whether `leftover` already holds a complete length-prefixed message.
///
/// Used to drain coalesced messages without an extra socket read or timeout
/// toggle.
fn has_complete_message(leftover: &[u8]) -> bool {
    if leftover.len() < 4 {
        return false;
    }
    let length = u32::from_be_bytes([leftover[0], leftover[1], leftover[2], leftover[3]]);
    if length > wire::MAX_MESSAGE_SIZE {
        return true;
    }
    leftover.len() >= 4 + length as usize
}

/// Download pieces from one peer, keeping many pieces in flight at once.
///
/// Pipelining across pieces matters: a single 256 KiB piece only fills 16
/// blocks, so one-piece-at-a-time workers could never saturate a fast link.
#[allow(clippy::too_many_arguments)]
pub(super) fn run_peer(
    stream: &mut PeerStream,
    shared: &Shared,
    pool: &PeerPool,
    choke: &ChokeManager,
    connection: u64,
    remote: SocketAddr,
    peer_has: &mut Option<Bitfield>,
    keep_alive: bool,
    peer_fast: bool,
    peer_extensions: bool,
    slot: Option<&ConnectionSlot>,
) -> io::Result<()> {
    // A rendezvous message carries this endpoint to the target peer, and the
    // target's address back to us. For plain connections the socket knows our
    // local endpoint; encrypted and uTP streams keep theirs private.
    let own_endpoint = match stream {
        PeerStream::Plain(tcp) => tcp.local_addr().ok(),
        _ => None,
    };
    // Any connection thread may push a holepunch message here. The pool owns a
    // plain `Sender` (shared with other code), so the bound is applied when the
    // messages are drained: see `holepunch_pending` below.
    let (holepunch_tx, holepunch_rx) = mpsc::channel();
    let holepunch_token = pool.register_holepunch(remote, holepunch_tx);
    // A uTP read blocks on a channel, so a Connect queued by another
    // connection's rendezvous could wait for the next inbound packet. Publish
    // the stream's cloneable write half too; `deliver_holepunch` uses it while
    // this reader is idle.
    if let PeerStream::Utp(utp_stream) = stream {
        register_holepunch_writer(pool, remote, holepunch_token, utp_stream.writer());
    }
    // Messages waiting to be written, capped at HOLEPUNCH_QUEUE_DEPTH.
    let mut holepunch_pending: VecDeque<extension::HolepunchMessage> = VecDeque::new();
    let mut peer_holepunch_id: Option<u8> = None;
    // BEP 16 tracks each connection's hidden piece by connection id.
    shared.register_super_peer(connection);

    // Announce our extensions, our pieces and our interest — but only to
    // peers that advertised extension support themselves. Strict clients
    // from before BEP 10 (btpd) close the connection on an unknown message
    // id, which would leave them unable to download from us at all. For
    // them the plain bitfield and unchoke carry everything they need.

    let upload_only = shared.is_upload_only();
    let mut handshake = extension_handshake(upload_only, shared.private);
    // BEP 28 advertises the hash of our tracker list, so a peer holding the
    // same list only sends us trackers we lack.
    if !shared.private {
        handshake = extension::set_tracker_hash(handshake, &learned_trackers(&shared.info_hash));
    }
    if peer_extensions {
        wire::write_message(
            stream,
            &wire::Message::Extended {
                id: extension::HANDSHAKE_ID,
                payload: handshake,
            },
        )?;
    }
    {
        // Superseeding advertises nothing until the swarm holds every piece.
        let advertised = shared.advertised();
        if peer_fast && advertised.has_all() {
            wire::write_message(stream, &wire::Message::HaveAll)?;
        } else if peer_fast && advertised.count() == 0 {
            wire::write_message(stream, &wire::Message::HaveNone)?;
        } else {
            wire::write_message(
                stream,
                &wire::Message::Bitfield(advertised.as_bytes().to_vec()),
            )?;
        }
    }
    // An upload-only peer is not interested in downloading anything.
    if !upload_only && shared.remaining.load(Ordering::Relaxed) > 0 {
        wire::write_message(stream, &wire::Message::Interested)?;
    }

    let mut jobs: Vec<PieceJob> = Vec::new();
    let mut in_flight: u32 = 0;
    let mut duplicates = 0usize;
    // Pieces this peer stalled on recently; they are skipped for a while so
    // the reclaimed pieces are claimed by other peers first.
    let mut stale: BTreeMap<u32, Instant> = BTreeMap::new();
    let mut peer_choking = true;
    let mut am_choking = true;
    // The peer told us it will not download anything (BEP 21).
    let mut peer_is_upload_only = false;
    // Pieces this peer permits while choking us (BEP 6).
    let mut allowed_fast: BTreeSet<u32> = BTreeSet::new();
    let mut peer_pex_id: Option<u8> = None;
    // BEP 30: the id this peer uses for `Tr_hashpiece` messages it receives.
    let mut peer_hashpiece_id: Option<u8> = None;
    let mut last_pex = Instant::now()
        .checked_sub(Duration::from_secs(50))
        .unwrap_or_else(Instant::now);
    // BEP 28 tracker exchange: the id the peer uses, whether its tracker-list
    // hash differs from ours (so the first message must be the full list), and
    // the trackers already sent on this connection.
    let mut peer_tex_id: Option<u8> = None;
    let mut tex_full_pending = false;
    let mut tex_sent: BTreeSet<String> = BTreeSet::new();
    let mut last_tex = Instant::now()
        .checked_sub(TEX_INTERVAL)
        .unwrap_or_else(Instant::now);
    // BEP 52 hash exchange, bounded per connection: requests in flight, pieces
    // waiting for a slot, and pieces this peer may not be asked about again.
    let mut hash_pending: VecDeque<HashPending> = VecDeque::new();
    let mut hash_waiting: VecDeque<HashPending> = VecDeque::new();
    let mut hash_rejected: BTreeSet<u32> = BTreeSet::new();
    // Cumulative piece bytes, for the REB_DEBUG per-peer diagnostics.
    let mut conn_bytes = 0u64;
    // Reused buffer for each request burst, so filling the window does not
    // reallocate (see the fill loop below).
    let mut request_batch: Vec<u8> =
        Vec::with_capacity(PEER_WINDOW as usize * TRIPLET_MESSAGE_SIZE);
    // Carries bytes read past a message boundary so the next read does not
    // issue another syscall for data already in userspace.
    let mut leftover: Vec<u8> = Vec::with_capacity(512 * 1024);
    // Whether the socket read timeout is currently set to ACTIVE_POLL.
    let mut active_timeout = false;
    let mut last_stale_check = Instant::now();

    let result = (|| -> io::Result<()> {
        loop {
            // Move queued holepunch messages into the bounded local buffer,
            // dropping any excess so a flooding peer cannot grow memory without
            // limit. `try_recv` also reports a closed connection, which just
            // leaves the buffer to drain.
            while let Ok(message) = holepunch_rx.try_recv() {
                if holepunch_pending.len() < HOLEPUNCH_QUEUE_DEPTH {
                    holepunch_pending.push_back(message);
                }
            }
            // Write them before touching the socket again. Messages stay
            // buffered until the peer advertised the id we must use.
            if let Some(id) = peer_holepunch_id {
                while let Some(message) = holepunch_pending.pop_front() {
                    send_holepunch(stream, id, message)?;
                }
            }

            if !keep_alive && shared.finished.load(Ordering::Relaxed) {
                return Ok(());
            }
            // A better connection to the same peer took over; stop this one.
            // Returning an error makes the in-flight pieces requeue below.
            if slot.map(|slot| !slot.is_active()).unwrap_or(false) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "superseded by a higher-priority connection",
                ));
            }

            // Keep our choking state in sync with the policy. Peers that
            // announced `upload_only` will never download, so there is no
            // point in unchoking them.
            let should_unchoke = choke.should_unchoke(connection) && !peer_is_upload_only;
            if should_unchoke == am_choking {
                if should_unchoke {
                    wire::write_message(stream, &wire::Message::Unchoke)?;
                    am_choking = false;
                } else {
                    wire::write_message(stream, &wire::Message::Choke)?;
                    am_choking = true;
                }
            }

            // BEP 16: reveal one hidden piece at a time, and only to a peer
            // we unchoked so it can actually request it.
            if !am_choking {
                if let Some(piece) = shared.reveal_super_piece(connection) {
                    wire::write_message(stream, &wire::Message::Have(piece))?;
                }
            }

            // Share peers we know about with this peer.
            if let Some(id) = peer_pex_id {
                if last_pex.elapsed() >= Duration::from_secs(60) {
                    let sample = pool.sample(50);
                    if !sample.is_empty() {
                        let payload = pex::encode(&sample, &[]);
                        wire::write_message(stream, &wire::Message::Extended { id, payload })?;
                    }
                    last_pex = Instant::now();
                }
            }

            // Share our tracker list with this peer (BEP 28), at most once per
            // interval and never repeating a tracker.
            if let Some(id) = peer_tex_id {
                send_tracker_updates(
                    stream,
                    id,
                    &shared.info_hash,
                    &mut tex_sent,
                    &mut last_tex,
                    tex_full_pending,
                )?;
                tex_full_pending = false;
            }

            // Send parked hash requests now that earlier ones were answered.
            flush_hash_requests(stream, &mut hash_pending, &mut hash_waiting)?;

            // Reclaim pieces this peer stopped delivering, so the tail does
            // not crawl at a stalled peer's pace while its blocks are never
            // re-requested elsewhere. Skip when a coalesced message is already
            // waiting; the active read timeout and the periodic check still run
            // often enough for the STALE_JOB bound.
            if !has_complete_message(&leftover)
                || last_stale_check.elapsed() >= Duration::from_secs(1)
            {
                drop_stale_jobs(
                    stream,
                    shared,
                    remote,
                    &mut jobs,
                    &mut in_flight,
                    &mut stale,
                    STALE_JOB,
                )?;
                last_stale_check = Instant::now();
            }

            if !peer_choking || !allowed_fast.is_empty() {
                // While choked we may still request the peer's allowed-fast
                // pieces; once unchoked every piece it has is available.
                let allowed = if peer_choking {
                    Some(&allowed_fast)
                } else {
                    None
                };
                // Skip pieces this peer refused (BEP 52) or stalled on.
                let mut skip = hash_rejected.clone();
                let now = Instant::now();
                stale.retain(|_, at| now.duration_since(*at) < STALE_SKIP);
                skip.extend(stale.keys().copied());
                let skip = (!skip.is_empty()).then_some(skip);
                // Fill the request window across as many pieces as needed.
                // Requests are encoded into one shared buffer first and
                // written with a single `write_all` below: a deep window is
                // many 17-byte messages, and two tiny syscalls per message
                // (length prefix and body) cost far more than the copy.
                request_batch.clear();
                while in_flight < PEER_WINDOW {
                    let mut requested = false;
                    for job in jobs.iter_mut() {
                        if job.requested < job.block_count && in_flight < PEER_WINDOW {
                            let block = job.requested;
                            encode_request(
                                &mut request_batch,
                                job.index,
                                block,
                                job.block_length(block),
                            )?;
                            job.requested += 1;
                            in_flight += 1;
                            requested = true;
                        }
                    }
                    if in_flight >= PEER_WINDOW {
                        break;
                    }
                    if requested {
                        continue;
                    }
                    match claim_piece(shared, peer_has.as_ref(), allowed, skip.as_ref()) {
                        Claim::Piece(piece) => {
                            if jobs.iter().any(|job| job.index == piece) {
                                // Endgame duplicate already in flight here.
                                duplicates += 1;
                                if duplicates >= 64 {
                                    break;
                                }
                                continue;
                            }
                            duplicates = 0;
                            jobs.push(PieceJob::new(piece, shared.piece_len(piece) as usize));
                        }
                        Claim::Done => break,
                    }
                }
                // The whole burst leaves in one write, before the read below.
                if !request_batch.is_empty() {
                    stream.write_all(&request_batch)?;
                }
            }

            // Publish this connection's counters so the diagnostics reporter
            // can show per-peer rates (a no-op without REB_DEBUG).
            note_activity(connection, in_flight, jobs.len(), conn_bytes);

            // Read the next message. When idle, use a short prompt timeout so
            // claims, holepunch queues and bookkeeping are re-evaluated
            // promptly. When transfer is active, keep a longer timeout in place
            // to avoid toggling the socket timeout on every message (two
            // syscalls each on the hot path) while still waking often enough
            // to reclaim stalled jobs.
            let incoming = if can_interrupt_reads(stream) {
                let active = in_flight > 0 || !jobs.is_empty();
                if active {
                    if has_complete_message(&leftover) {
                        // A coalesced message is already buffered; no socket
                        // read or timeout change needed.
                        wire::read_message_buf(stream, &mut leftover)?
                    } else if !leftover.is_empty() {
                        // A partial frame is buffered: finish it with the
                        // normal timeout so we never desynchronise.
                        set_read_timeout(stream, Some(PEER_READ_TIMEOUT))?;
                        active_timeout = false;
                        wire::read_message_buf(stream, &mut leftover)?
                    } else {
                        if !active_timeout {
                            set_read_timeout(stream, Some(ACTIVE_POLL))?;
                            active_timeout = true;
                        }
                        match wire::read_message_buf(stream, &mut leftover) {
                            Ok(message) => message,
                            Err(error) if is_timeout(&error) => {
                                if leftover.is_empty() {
                                    // No bytes arrived: wake the loop so
                                    // stale-job reclaim and holepunch draining
                                    // still run.
                                    continue;
                                }
                                // Bytes from a mid-frame read were buffered;
                                // finish the frame with the full timeout.
                                set_read_timeout(stream, Some(PEER_READ_TIMEOUT))?;
                                active_timeout = false;
                                wire::read_message_buf(stream, &mut leftover)?
                            }
                            Err(error) => return Err(error),
                        }
                    }
                } else {
                    active_timeout = false;
                    match read_message_prompt(stream, IDLE_POLL, &mut leftover)? {
                        PromptRead::Idle => continue,
                        PromptRead::Closed => None,
                        PromptRead::Message(message) => Some(message),
                    }
                }
            } else {
                wire::read_message_buf(stream, &mut leftover)?
            };
            // A BEP 30 peer sends pieces as `Tr_hashpiece` extension
            // messages. Route them through the ordinary piece handling and
            // remember the Merkle path carried by the first subpiece.
            let mut hashpiece_path: Option<Vec<(usize, [u8; 20])>> = None;
            let incoming = match incoming {
                Some(wire::Message::Extended { id, payload })
                    if id == extension::OUR_HASHPIECE_ID =>
                {
                    match extension::decode_hashpiece(&payload) {
                        Ok(message) => {
                            if message.begin == 0 && !message.hashes.is_empty() {
                                hashpiece_path = Some(
                                    message
                                        .hashes
                                        .iter()
                                        .map(|node| (node.offset, node.hash))
                                        .collect(),
                                );
                            }
                            Some(wire::Message::Piece {
                                index: message.index,
                                begin: message.begin,
                                data: message.data,
                            })
                        }
                        // Ignore a malformed extension message like an
                        // unknown one; the connection stays usable.
                        Err(_) => continue,
                    }
                }
                other => other,
            };
            match incoming {
                Some(wire::Message::Piece { index, begin, data }) => {
                    let Some(position) = jobs.iter().position(|job| job.index == index) else {
                        continue;
                    };
                    // The piece was completed by another peer (an endgame
                    // duplicate): stop pulling the rest of a copy that would
                    // never be kept. Skip the lock outside endgame: a single
                    // peer can't complete a piece we still hold.
                    if shared.endgame() && shared.have.lock().unwrap().get(index as usize) {
                        let job = jobs.remove(position);
                        cancel_job(stream, &job)?;
                        in_flight = in_flight.saturating_sub(job.rejected_in_flight());
                        continue;
                    }
                    if begin % wire::BLOCK_SIZE != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unaligned block",
                        ));
                    }
                    let block = begin / wire::BLOCK_SIZE;
                    let job = &mut jobs[position];
                    if let Some(path) = hashpiece_path.take() {
                        job.merkle_path = Some(path);
                    }
                    if !job.accepts_block(block) {
                        // Never count a block we did not request: otherwise a
                        // peer could inflate `received_count` past
                        // `requested` and the reject accounting underflows.
                        continue;
                    }
                    let expected = job.block_length(block) as usize;
                    if data.len() != expected {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "wrong block length",
                        ));
                    }
                    let offset = begin as usize;
                    job.buffer[offset..offset + data.len()].copy_from_slice(&data);
                    job.received[block as usize] = true;
                    job.received_count += 1;
                    job.progress = Instant::now();
                    // Keep the global claim tracker current so an idle peer
                    // can tell this piece is still moving (endgame recovery).
                    // Throttle: stale reclaim uses a 10s window, so per-block
                    // updates are wasted lock traffic on a fast transfer.
                    if job.received_count == 1 || job.received_count % 16 == 0 {
                        shared.note_block(index);
                    }
                    choke.record_download(connection, data.len() as u64);
                    conn_bytes += data.len() as u64;
                    in_flight = in_flight.saturating_sub(1);
                    // The next block for this job is requested by the top-of-loop
                    // fill, which batches writes. Requesting inline here would
                    // add one write syscall per received block.
                    if job.received_count == job.block_count {
                        let job = jobs.remove(position);
                        // BEP 30: a hashpiece's Merkle path must prove the
                        // piece against the trusted root before it is kept.
                        if !shared.has_piece_hashes {
                            if let (Some(path), Some(root)) = (&job.merkle_path, shared.merkle_root)
                            {
                                let leaves =
                                    shared.num_pieces.checked_next_power_of_two().unwrap_or(0);
                                let hash = sha1::sha1(&job.buffer);
                                if !metadata::verify_merkle_path(
                                    hash,
                                    job.index as usize,
                                    leaves,
                                    path,
                                    root,
                                ) {
                                    shared.requeue(job.index);
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "hashpiece Merkle path mismatch",
                                    ));
                                }
                            }
                        }
                        if !shared.verify_piece(job.index, &job.buffer) {
                            shared.requeue(job.index);
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "piece hash mismatch",
                            ));
                        }
                        // Without piece layers the peer must prove the piece
                        // belongs to the file's Merkle root before we keep it.
                        // A piece this peer already refused is not asked again.
                        if hash_rejected.contains(&job.index) {
                            requeue_hash_piece(shared, job.index);
                        } else if let Some((entry, header, offset)) =
                            shared.hash_proof_entry(job.index).and_then(|entry| {
                                let (header, offset) = entry.hash_request()?;
                                Some((entry, header, offset))
                            })
                        {
                            let piece = job.index;
                            let item = HashPending {
                                piece,
                                data: job.buffer,
                                entry,
                                header,
                                offset,
                            };
                            if !queue_hash_request(
                                stream,
                                &mut hash_pending,
                                &mut hash_waiting,
                                item,
                            )? {
                                requeue_hash_piece(shared, piece);
                            }
                        } else {
                            // The job is no longer in `jobs`, so the cleanup at
                            // the end of the session cannot requeue it: put it
                            // back before reporting the storage error.
                            if let Err(error) = shared.complete_piece(job.index, &job.buffer) {
                                shared.requeue(job.index);
                                return Err(error);
                            }
                            wire::write_message(stream, &wire::Message::Have(job.index))?;
                        }
                    }
                }
                Some(wire::Message::Choke) => {
                    peer_choking = true;
                    // BEP 3: cancel the blocks we no longer expect, so a
                    // re-choking peer stops sending them. The cancels are
                    // written before the jobs are drained, so a failed write
                    // still leaves every piece to the cleanup below.
                    for job in jobs.iter_mut() {
                        cancel_job(stream, job)?;
                    }
                    for job in jobs.drain(..) {
                        shared.requeue(job.index);
                    }
                    in_flight = 0;
                }
                Some(wire::Message::Unchoke) => peer_choking = false,
                Some(wire::Message::Request {
                    index,
                    begin,
                    length,
                }) => {
                    // A superseed only serves pieces it revealed to this peer.
                    if am_choking || !shared.super_permits(connection, index) {
                        if peer_fast {
                            wire::write_message(
                                stream,
                                &wire::Message::RejectRequest {
                                    index,
                                    begin,
                                    length,
                                },
                            )?;
                        }
                    } else if serve_piece(stream, shared, peer_hashpiece_id, index, begin, length)?
                    {
                        shared.note_super_served(connection, index, length);
                        choke.record_upload(connection, length as u64);
                    }
                }
                Some(wire::Message::Interested) => choke.set_interested(connection, true),
                Some(wire::Message::NotInterested) => choke.set_interested(connection, false),
                Some(wire::Message::Bitfield(bytes)) => {
                    *peer_has = shared.note_bitfield(&bytes);
                    if let Some(bitfield) = peer_has.as_ref() {
                        shared.note_super_bitfield(connection, bitfield);
                    }
                }
                Some(wire::Message::Have(index)) => {
                    shared.note_have(index);
                    shared.note_super_have(connection, index);
                    if let Some(bitfield) = peer_has {
                        if (index as usize) < shared.num_pieces {
                            bitfield.set(index as usize);
                        }
                    }
                }
                Some(wire::Message::Extended {
                    id: extension::HANDSHAKE_ID,
                    payload,
                }) => {
                    if let Ok(handshake) = extension::decode_handshake(&payload) {
                        // BEP 27: a private torrent neither sends nor accepts PEX.
                        if !shared.private {
                            peer_pex_id = handshake.ut_pex;
                            // A different tracker-list hash means the first
                            // BEP 28 message must carry the full list.
                            peer_tex_id = handshake.tex;
                            tex_full_pending = handshake.tracker_hash
                                != Some(extension::tracker_list_hash(&learned_trackers(
                                    &shared.info_hash,
                                )));
                        }
                        peer_is_upload_only = peer_upload_only(&payload);
                        peer_hashpiece_id = handshake.hashpiece;
                        if let Some(id) = handshake.ut_holepunch {
                            peer_holepunch_id = Some(id);
                            pool.mark_holepunch_support(remote, holepunch_token);
                            set_holepunch_writer_id(pool, remote, holepunch_token, id);
                        }
                    }
                }
                Some(wire::Message::Extended { id, payload })
                    if id == extension::OUR_HOLEPUNCH_ID =>
                {
                    if let Ok(message) = extension::decode_holepunch(&payload) {
                        handle_holepunch(
                            stream,
                            pool,
                            remote,
                            own_endpoint,
                            peer_holepunch_id,
                            message,
                        )?;
                    }
                }
                Some(wire::Message::Extended {
                    id: extension::OUR_DONTHAVE_ID,
                    payload,
                }) => {
                    if let Ok(piece) = extension::decode_donthave(&payload) {
                        if let Some(bitfield) = peer_has.as_mut() {
                            bitfield.clear(piece as usize);
                        }
                        shared.note_missing(piece);
                        shared.note_super_missing(connection, piece);
                    }
                }
                Some(wire::Message::Extended { id, payload }) => {
                    if id == extension::OUR_PEX_ID && !shared.private {
                        if let Ok(exchange) = pex::decode(&payload) {
                            for address in exchange.added {
                                pool.add(address);
                            }
                        }
                    } else if id == extension::OUR_TEX_ID && !shared.private {
                        // Malformed messages are ignored like unknown ones:
                        // the connection stays usable.
                        if let Ok(exchange) = extension::decode_tracker_exchange(&payload) {
                            let mut book = tracker_book().lock().unwrap();
                            for url in exchange.added {
                                // The peer knows it already: never echo it back.
                                if book.add(shared.info_hash, &url) {
                                    tex_sent.insert(url);
                                }
                            }
                        }
                    }
                }
                Some(wire::Message::HaveAll) => {
                    *peer_has = Some(shared.note_have_all());
                    shared.note_super_have_all(connection);
                }
                Some(wire::Message::HaveNone) => {
                    let empty = Bitfield::new(shared.num_pieces);
                    shared.note_super_bitfield(connection, &empty);
                    *peer_has = Some(empty);
                }
                Some(wire::Message::SuggestPiece(_)) => {}
                Some(wire::Message::AllowedFast(index)) => {
                    // Remember it for the next time this peer chokes us.
                    if (index as usize) < shared.num_pieces {
                        allowed_fast.insert(index);
                    }
                }
                Some(wire::Message::RejectRequest { index, .. }) => {
                    if let Some(position) = jobs.iter().position(|job| job.index == index) {
                        let job = jobs.remove(position);
                        in_flight = in_flight.saturating_sub(job.rejected_in_flight());
                        shared.requeue(job.index);
                    }
                }
                Some(wire::Message::Hashes { header, hashes }) => {
                    // Adjacent pieces share a header, so one reply may prove
                    // several pending or waiting pieces.
                    let mut items =
                        take_hash_requests(&mut hash_pending, &mut hash_waiting, &header)
                            .into_iter();
                    while let Some(item) = items.next() {
                        if verify_hash_reply(&item, &header, &hashes) {
                            // Keep the proven hashes so later peers can be
                            // served from them too.
                            record_hash_reply(shared, &header, &hashes);
                            let accepted =
                                shared
                                    .complete_piece(item.piece, &item.data)
                                    .and_then(|()| {
                                        wire::write_message(
                                            stream,
                                            &wire::Message::Have(item.piece),
                                        )
                                    });
                            if let Err(error) = accepted {
                                // The rest of this reply was already taken from
                                // the queues, so put every piece back before
                                // the connection ends.
                                requeue_hash_piece(shared, item.piece);
                                for leftover in items {
                                    requeue_hash_piece(shared, leftover.piece);
                                }
                                return Err(error);
                            }
                        } else {
                            note_hash_rejected(&mut hash_rejected, item.piece);
                            requeue_hash_piece(shared, item.piece);
                        }
                    }
                }
                Some(wire::Message::HashReject(header)) => {
                    // The peer will not serve this request, but the connection
                    // stays usable: just put the pieces back and avoid them.
                    for item in take_hash_requests(&mut hash_pending, &mut hash_waiting, &header) {
                        note_hash_rejected(&mut hash_rejected, item.piece);
                        requeue_hash_piece(shared, item.piece);
                    }
                }
                Some(wire::Message::HashRequest(header)) => {
                    // Another peer wants a Merkle proof from us. Answer with
                    // bounded work; hash requests are allowed while choked.
                    serve_hash_request(stream, shared, &header)?;
                }
                Some(_) => {}
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed the connection",
                    ))
                }
            }
        }
    })();

    if result.is_err() {
        for job in jobs {
            shared.requeue(job.index);
        }
    }
    // Pieces whose proof never arrived go back to the queue; a piece another
    // peer already completed is ignored by `requeue_hash_piece`.
    for item in hash_pending.into_iter().chain(hash_waiting) {
        requeue_hash_piece(shared, item.piece);
    }
    unregister_holepunch_writer(pool, remote, holepunch_token);
    pool.unregister_holepunch(remote, holepunch_token);
    shared.unregister_super_peer(connection);
    result
}

#[cfg(test)]
mod tests;
