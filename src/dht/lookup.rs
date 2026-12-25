//! Iterative DHT lookups and the queries they send.

use crate::bencode::{self, Value};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use super::helpers::*;
use super::session::Session;
use super::types::*;

/// Find peers for an info hash, then announce ourselves if a port is set.
pub fn find_peers(info_hash: &[u8; 20], config: &Config) -> Result<Lookup, DhtError> {
    find_peers_streaming(info_hash, config, &mut |_| {})
}

/// Like [`find_peers`], but hands every newly discovered peer to `report` as
/// soon as a response carries it, instead of only at the end of the lookup.
///
/// Callers that connect to peers while the lookup is still running (metadata
/// fetching, a download pool) pass a callback that forwards the addresses;
/// the final [`Lookup`] still holds the deduplicated full list. Batches may
/// repeat addresses across rounds: `report` is called with raw findings and
/// deduplication stays with the caller.
pub fn find_peers_streaming(
    info_hash: &[u8; 20],
    config: &Config,
    report: &mut dyn FnMut(&[SocketAddr]),
) -> Result<Lookup, DhtError> {
    let mut session = Session::open_for(config)?;
    let bootstrap = resolve(&config.bootstrap, session.has_ipv6());
    if bootstrap.is_empty() {
        return Err(DhtError::NoBootstrap);
    }

    let mut queried: HashSet<SocketAddr> = HashSet::new();
    let mut pending: HashMap<u32, SocketAddr> = HashMap::new();
    let mut reported = 0usize;
    // The query budget and overall deadline match the round-based lookup this
    // replaces (MAX_ROUNDS rounds of ALPHA queries, one timeout each).
    let max_queries = MAX_ROUNDS * ALPHA;
    let deadline = Instant::now() + config.timeout * MAX_ROUNDS as u32;
    // Queries are paced so a lookup does not blast the network: the DHT
    // answers best to clients that ask steadily instead of in bursts.
    let pace = Duration::from_millis(100);
    let mut last_fire = Instant::now()
        .checked_sub(pace)
        .unwrap_or_else(Instant::now);

    while Instant::now() < deadline {
        if session.found_peers.len() >= ENOUGH_PEERS {
            break;
        }
        let can_fire = queried.len() < max_queries && last_fire.elapsed() >= pace;
        let candidates = if can_fire {
            // Bootstrap addresses first (their ids are not known yet), then
            // the known nodes closest to the target.
            lookup_candidates(&session, &bootstrap, &queried, info_hash)
        } else {
            Vec::new()
        };
        if !candidates.is_empty() {
            last_fire = Instant::now();
            for address in candidates {
                queried.insert(address);
                let transaction = session.next_transaction();
                let id = session.id_for(address).to_vec();
                let Some(socket) = session.socket_for(address) else {
                    continue;
                };
                let mut args = vec![
                    ("id", Value::bytes(id)),
                    ("info_hash", Value::bytes(info_hash.to_vec())),
                ];
                if config.scrape {
                    args.push(("scrape", Value::int(1)));
                }
                send_query(socket, address, transaction, "get_peers", args)?;
                pending.insert(transaction, address);
            }
        } else if pending.is_empty() && (queried.len() >= max_queries || can_fire) {
            // Nothing in flight and, at this pace, nothing left to ask: the
            // lookup is as wide as this swarm's corner of the DHT gets.
            break;
        }

        // Wait one slice for the next response, then fire the candidates it
        // brought. Queries pipeline after responses instead of waiting out a
        // whole round whenever one node is a straggler, and pending queries
        // stay alive until they are answered, so a slow node's peer list is
        // not thrown away.
        let remaining = deadline.saturating_duration_since(Instant::now());
        session.receive(&mut pending, remaining.min(config.timeout))?;
        // Stream peers as they arrive: a caller that connects immediately
        // does not wait for the lookup to end.
        if session.found_peers.len() > reported {
            report(&session.found_peers[reported..]);
            reported = session.found_peers.len();
        }
    }
    if session.found_peers.len() > reported {
        report(&session.found_peers[reported..]);
    }

    let peers = dedup(std::mem::take(&mut session.found_peers));

    let mut announced = false;
    if config.announce_port != 0 && !session.tokens.is_empty() {
        let mut token_holders: Vec<SocketAddr> = session.tokens.keys().copied().collect();
        token_holders.sort_by_key(|address| {
            session
                .nodes
                .iter()
                .find(|node| node.address == *address)
                .map(|node| xor(&node.id, info_hash))
                .unwrap_or([0xff; 20])
        });
        for address in token_holders.into_iter().take(K) {
            let token = session.tokens[&address].clone();
            let transaction = session.next_transaction();
            let id = session.id_for(address).to_vec();
            let Some(socket) = session.socket_for(address) else {
                continue;
            };
            send_query(
                socket,
                address,
                transaction,
                "announce_peer",
                vec![
                    ("id", Value::bytes(id)),
                    ("info_hash", Value::bytes(info_hash.to_vec())),
                    ("port", Value::int(config.announce_port as i64)),
                    ("token", Value::bytes(token)),
                    ("implied_port", Value::int(0)),
                ],
            )?;
            announced = true;
        }
    }

    Ok(Lookup {
        peers,
        announced,
        scrape: session.scrape_estimate(),
    })
}

/// Run a `get` lookup for `target`, returning the first value `found` accepts.
///
/// `since` is BEP 44's optional `seq` argument: when set, responders omit items
/// that are not newer. `topic` is BEP 50's `c` field, present only when the
/// lookup belongs to a topic overlay.
pub(super) fn lookup_item<T>(
    target: &[u8; 20],
    config: &Config,
    since: Option<i64>,
    topic: Option<&[u8; 20]>,
    found: impl Fn(&Session) -> Option<T>,
) -> Result<Option<T>, DhtError> {
    let mut session = Session::open_for(config)?;
    let bootstrap = resolve(&config.bootstrap, session.has_ipv6());
    if bootstrap.is_empty() {
        return Err(DhtError::NoBootstrap);
    }

    let mut queried: HashSet<SocketAddr> = HashSet::new();
    let mut pending: HashMap<u32, SocketAddr> = HashMap::new();
    for _ in 0..MAX_ROUNDS {
        let candidates = lookup_candidates(&session, &bootstrap, &queried, target);
        if candidates.is_empty() {
            break;
        }
        for address in candidates {
            queried.insert(address);
            let transaction = session.next_transaction();
            let id = session.id_for(address).to_vec();
            let Some(socket) = session.socket_for(address) else {
                continue;
            };
            let mut args = vec![
                ("id", Value::bytes(id)),
                ("target", Value::bytes(target.to_vec())),
            ];
            if let Some(since) = since {
                args.push(("seq", Value::int(since)));
            }
            send_topic_query(socket, address, transaction, "get", args, topic)?;
            pending.insert(transaction, address);
        }
        drain(&mut session, &mut pending, config.timeout)?;
        if let Some(value) = found(&session) {
            return Ok(Some(value));
        }
    }
    Ok(found(&session))
}

/// Run `get` queries for `target` until enough nodes hand out write tokens.
///
/// Returns the session and the token holders sorted by XOR distance to the
/// target, so a `put` can be sent to the closest ones.
pub(super) fn lookup_token_holders(
    target: &[u8; 20],
    config: &Config,
    topic: Option<&[u8; 20]>,
) -> Result<(Session, Vec<SocketAddr>), DhtError> {
    let mut session = Session::open_for(config)?;
    let bootstrap = resolve(&config.bootstrap, session.has_ipv6());
    if bootstrap.is_empty() {
        return Err(DhtError::NoBootstrap);
    }

    let mut queried: HashSet<SocketAddr> = HashSet::new();
    let mut pending: HashMap<u32, SocketAddr> = HashMap::new();
    for _ in 0..MAX_ROUNDS {
        let candidates = lookup_candidates(&session, &bootstrap, &queried, target);
        if candidates.is_empty() {
            break;
        }
        for address in candidates {
            queried.insert(address);
            let transaction = session.next_transaction();
            let id = session.id_for(address).to_vec();
            let Some(socket) = session.socket_for(address) else {
                continue;
            };
            send_topic_query(
                socket,
                address,
                transaction,
                "get",
                vec![
                    ("id", Value::bytes(id)),
                    ("target", Value::bytes(target.to_vec())),
                ],
                topic,
            )?;
            pending.insert(transaction, address);
        }
        drain(&mut session, &mut pending, config.timeout)?;
        if session.tokens.len() >= K {
            break;
        }
    }

    let mut holders: Vec<SocketAddr> = session.tokens.keys().copied().collect();
    holders.sort_by_key(|address| {
        session
            .nodes
            .iter()
            .find(|node| node.address == *address)
            .map(|node| xor(&node.id, target))
            .unwrap_or([0xff; 20])
    });
    Ok((session, holders))
}

/// Ask one node for a BEP 51 sample of the info hashes it holds.
///
/// The request carries a random target so the node also returns routing
/// entries around it, but only the sample is reported here. A node that does
/// not answer within `config.timeout`, or does not support the extension,
/// yields an empty [`SampleResult`] with zeroed metadata.
pub fn sample_infohashes(address: SocketAddr, config: &Config) -> Result<SampleResult, DhtError> {
    let mut session = Session::open_for(config)?;
    let transaction = session.next_transaction();
    let id = session.id_for(address).to_vec();
    let target = random_id();
    let Some(socket) = session.socket_for(address) else {
        return Err(DhtError::Io(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no socket for address family",
        )));
    };
    send_query(
        socket,
        address,
        transaction,
        "sample_infohashes",
        vec![
            ("id", Value::bytes(id)),
            ("target", Value::bytes(target.to_vec())),
        ],
    )?;
    let mut pending = HashMap::new();
    pending.insert(transaction, address);
    drain(&mut session, &mut pending, config.timeout)?;
    Ok(session.sample_result())
}

pub(super) fn send_query(
    socket: &UdpSocket,
    address: SocketAddr,
    transaction: u32,
    name: &str,
    args: Vec<(&str, Value)>,
) -> io::Result<()> {
    send_topic_query(socket, address, transaction, name, args, None)
}

/// Send a query, adding BEP 50's top-level `c` field when `topic` is set.
pub(super) fn send_topic_query(
    socket: &UdpSocket,
    address: SocketAddr,
    transaction: u32,
    name: &str,
    args: Vec<(&str, Value)>,
    topic: Option<&[u8; 20]>,
) -> io::Result<()> {
    let mut message: Vec<(Vec<u8>, Value)> = vec![
        (
            b"t".to_vec(),
            Value::bytes(transaction.to_be_bytes().to_vec()),
        ),
        (b"y".to_vec(), Value::text("q")),
        (b"q".to_vec(), Value::text(name)),
        (b"a".to_vec(), Value::dict(args)),
    ];
    if let Some(topic) = topic {
        message.push((b"c".to_vec(), Value::bytes(topic.to_vec())));
    }
    socket.send_to(&bencode::encode_to_vec(&Value::dict(message)), address)?;
    Ok(())
}

/// Receive responses until every pending query is answered or time runs out.
pub(super) fn drain(
    session: &mut Session,
    pending: &mut HashMap<u32, SocketAddr>,
    timeout: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    while !pending.is_empty() && Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        session.receive(pending, remaining)?;
    }
    pending.clear();
    Ok(())
}

/// Send a `get_peers` query to `address`, returning its transaction id.
///
/// `None` means no socket exists for the address family, so nothing was sent
/// and nothing should be marked outstanding.
fn fire_get_peers(
    session: &mut Session,
    address: SocketAddr,
    info_hash: &[u8; 20],
    scrape: bool,
) -> io::Result<Option<u32>> {
    let transaction = session.next_transaction();
    let id = session.id_for(address).to_vec();
    let Some(socket) = session.socket_for(address) else {
        return Ok(None);
    };
    let mut args = vec![
        ("id", Value::bytes(id)),
        ("info_hash", Value::bytes(info_hash.to_vec())),
    ];
    if scrape {
        args.push(("scrape", Value::int(1)));
    }
    send_query(socket, address, transaction, "get_peers", args)?;
    Ok(Some(transaction))
}

/// Send a BEP 44 `get` query to `address`, returning its transaction id.
///
/// Like [`fire_get_peers`], `None` means nothing was sent.
fn fire_get(
    session: &mut Session,
    address: SocketAddr,
    target: &[u8; 20],
    since: Option<i64>,
    topic: Option<&[u8; 20]>,
) -> io::Result<Option<u32>> {
    let transaction = session.next_transaction();
    let id = session.id_for(address).to_vec();
    let Some(socket) = session.socket_for(address) else {
        return Ok(None);
    };
    let mut args = vec![
        ("id", Value::bytes(id)),
        ("target", Value::bytes(target.to_vec())),
    ];
    if let Some(since) = since {
        args.push(("seq", Value::int(since)));
    }
    send_topic_query(socket, address, transaction, "get", args, topic)?;
    Ok(Some(transaction))
}

/// The queries a lookup has fired and is still waiting on.
///
/// `pending` is the transaction-id map [`Session::receive`] validates
/// responses against. `sent` remembers when each query went out so
/// [`Outstanding::expire`] can retire a non-responsive node instead of
/// letting it hold a concurrency slot until the lookup deadline.
#[derive(Default)]
struct Outstanding {
    pending: HashMap<u32, SocketAddr>,
    sent: HashMap<u32, Instant>,
}

impl Outstanding {
    /// Remember a fired query by its transaction id and send time.
    fn insert(&mut self, transaction: u32, address: SocketAddr) {
        self.pending.insert(transaction, address);
        self.sent.insert(transaction, Instant::now());
    }

    fn len(&self) -> usize {
        self.pending.len()
    }

    fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Drop queries that have waited past `timeout` for their response.
    ///
    /// A short per-query timeout with a retry on other nodes beats a long
    /// wait: the freed slot goes to the next closest candidate at once. A
    /// late response is ignored exactly as before, because its transaction
    /// id no longer matches anything.
    fn expire(&mut self, timeout: Duration) {
        let dead: Vec<u32> = self
            .sent
            .iter()
            .filter(|(_, sent)| sent.elapsed() >= timeout)
            .map(|(transaction, _)| *transaction)
            .collect();
        for transaction in dead {
            self.sent.remove(&transaction);
            self.pending.remove(&transaction);
        }
    }
}

/// Pick up to `ALPHA` unqueried addresses, bootstrap nodes first and then the
/// known nodes closest to `target`.
pub(super) fn lookup_candidates(
    session: &Session,
    bootstrap: &[SocketAddr],
    queried: &HashSet<SocketAddr>,
    target: &[u8; 20],
) -> Vec<SocketAddr> {
    let mut candidates: Vec<SocketAddr> = bootstrap
        .iter()
        .copied()
        .filter(|address| !queried.contains(address))
        .collect();
    let mut known: Vec<&Node> = session
        .nodes
        .iter()
        .chain(session.lookup_nodes.iter())
        .filter(|node| !queried.contains(&node.address))
        .collect();
    known.sort_by_key(|node| xor(&node.id, target));
    // BEP 45: do not query one remote node through several sockets at once.
    let mut seen_ids: HashSet<[u8; 20]> = HashSet::new();
    let mut seen_addresses: HashSet<SocketAddr> = candidates.iter().copied().collect();
    for node in known {
        if candidates.len() >= ALPHA {
            break;
        }
        if seen_ids.insert(node.id) && seen_addresses.insert(node.address) {
            candidates.push(node.address);
        }
    }
    candidates.truncate(ALPHA);
    candidates
}
