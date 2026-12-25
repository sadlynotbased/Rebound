//! DHT session state and socket handling.

use crate::util;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

use super::helpers::*;
use super::types::*;

/// The DHT sockets with their routing table, tokens and stored peers.
pub(super) struct Session {
    pub(super) socket: UdpSocket,
    /// Extra IPv6 socket; `None` when the host has no usable IPv6.
    pub(super) socket6: Option<UdpSocket>,
    /// Node id used on the IPv4 socket.
    pub(super) id: [u8; 20],
    /// Node id used on the IPv6 socket (BEP 45: one id per socket address).
    pub(super) id6: [u8; 20],
    pub(super) secret: [u8; 20],
    pub(super) nodes: Vec<Node>,
    /// Nodes that failed BEP 42's id check or were otherwise unfit for the
    /// routing table. They are still queried during lookups (they can return
    /// peers), but they are never served to other nodes and their tokens are
    /// ignored.
    pub(super) lookup_nodes: Vec<Node>,
    /// Addresses that answered a query, used to prefer reachable entries.
    pub(super) reachable: HashSet<SocketAddr>,
    pub(super) tokens: HashMap<SocketAddr, Vec<u8>>,
    pub(super) stored: HashMap<[u8; 20], Vec<StoredPeer>>,
    /// BEP 44 items served by the responder, keyed by their SHA-1 target.
    pub(super) items: HashMap<[u8; 20], StoredItem>,
    pub(super) found_peers: Vec<SocketAddr>,
    /// Values received from `get` responses during a lookup.
    pub(super) found_items: Vec<FoundItem>,
    /// The last BEP 51 sample response, if a node answered one.
    pub(super) sample: Option<SampleResult>,
    /// Union of the seed bloom filters seen during the lookup.
    pub(super) scrape_seeds: Option<Bloom>,
    /// Union of the peer bloom filters seen during the lookup.
    pub(super) scrape_peers: Option<Bloom>,
    pub(super) transaction: u32,
}

impl Session {
    #[cfg(test)]
    pub(super) fn open() -> io::Result<Self> {
        Self::open_at(None)
    }

    /// Open a session for `config`, applying its external address to the id.
    ///
    /// A tracker-reported address (BEP 24) makes the node id satisfy BEP 42;
    /// without one the id stays random.
    pub(super) fn open_for(config: &Config) -> io::Result<Self> {
        Self::open_at(config.external_ip)
    }

    /// Open a session, deriving our node id from `external` when it is known.
    ///
    /// The id is only derived from an address when a caller can supply one
    /// (see [`Session::open_for`]), which keeps lookups working on hosts whose
    /// external address cannot be determined.
    pub(super) fn open_at(external: Option<IpAddr>) -> io::Result<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.set_read_timeout(Some(Duration::from_millis(250)))?;
        // IPv6 is optional: fall back to IPv4-only when it cannot be bound.
        let socket6 = UdpSocket::bind("[::]:0")
            .and_then(|socket6| {
                socket6.set_read_timeout(Some(Duration::from_millis(250)))?;
                Ok(socket6)
            })
            .ok();
        // BEP 45: every socket address uses its own, widely separated id.
        // When one external address is known only the matching family can
        // satisfy BEP 42; the other id is derived from it in reverse bit
        // order, which differs in the high-order bits first.
        let (id, id6) = match external {
            Some(IpAddr::V6(ip)) => {
                let id6 = generate_id(Some(IpAddr::V6(ip)));
                let id = sibling_id(&id6);
                (id, id6)
            }
            Some(ip) => {
                let id = generate_id(Some(ip));
                let id6 = sibling_id(&id);
                (id, id6)
            }
            None => {
                let id = random_id();
                let id6 = sibling_id(&id);
                (id, id6)
            }
        };
        Ok(Self {
            socket,
            socket6,
            id,
            id6,
            secret: random_id(),
            nodes: Vec::new(),
            lookup_nodes: Vec::new(),
            reachable: HashSet::new(),
            tokens: HashMap::new(),
            stored: HashMap::new(),
            items: HashMap::new(),
            found_peers: Vec::new(),
            found_items: Vec::new(),
            sample: None,
            scrape_seeds: None,
            scrape_peers: None,
            transaction: util::random_u32(),
        })
    }

    pub(super) fn has_ipv6(&self) -> bool {
        self.socket6.is_some()
    }

    /// The socket matching an address's family, if that family is available.
    pub(super) fn socket_for(&self, address: SocketAddr) -> Option<&UdpSocket> {
        match address {
            SocketAddr::V4(_) => Some(&self.socket),
            SocketAddr::V6(_) => self.socket6.as_ref(),
        }
    }

    /// The node id used when talking to `address` (BEP 45: one per socket).
    pub(super) fn id_for(&self, address: SocketAddr) -> &[u8; 20] {
        match address {
            SocketAddr::V4(_) => &self.id,
            SocketAddr::V6(_) => &self.id6,
        }
    }

    pub(super) fn next_transaction(&mut self) -> u32 {
        self.transaction = self.transaction.wrapping_add(1);
        self.transaction
    }

    /// Record a response verified through its transaction id.
    ///
    /// BEP 45's shared routing table evicts an entry at `address` whose id
    /// contradicts the verified responder, and a multi-address node keeps a
    /// single slot. The address is remembered as reachable so it wins over an
    /// alternative address of the same node that has never answered.
    pub(super) fn add_responder(&mut self, id: [u8; 20], address: SocketAddr) {
        self.reachable.insert(address);
        self.nodes
            .retain(|known| known.address != address || known.id == id);
        self.add_node(Node { id, address });
    }

    pub(super) fn add_node(&mut self, node: Node) {
        if node.address.port() == 0 || self.socket_for(node.address).is_none() {
            return;
        }
        // BEP 42: a node whose id does not match its address is not a valid
        // storage target, so it never enters the routing table, is never served
        // to other nodes and its token is ignored. It is still queried during
        // lookups: most of the DHT does not implement BEP 42, and rejecting
        // those nodes outright leaves a lookup with nowhere to go.
        if !valid_node_id(&node.id, node.address.ip()) {
            self.add_lookup_node(node);
            return;
        }
        if self.nodes.iter().any(|known| known.address == node.address) {
            return;
        }
        self.lookup_nodes
            .retain(|known| known.address != node.address);
        // BEP 45: a node id is one identity even when it is reachable at
        // several addresses, so it must not occupy several table slots.
        if let Some(index) = self.nodes.iter().position(|known| known.id == node.id) {
            let known = self.nodes[index].address;
            let known_reachable = self.reachable.contains(&known);
            let new_reachable = self.reachable.contains(&node.address);
            if known_reachable && !new_reachable {
                return;
            }
            self.nodes.swap_remove(index);
        }
        if self.nodes.len() < MAX_NODES {
            self.nodes.push(node);
        }
    }

    /// Keep a node that failed BEP 42's check as a lookup candidate only.
    ///
    /// The list is bounded and unique by address; the oldest entry makes room
    /// when it is full, so a long-lived session keeps recent candidates.
    fn add_lookup_node(&mut self, node: Node) {
        if self
            .nodes
            .iter()
            .any(|known| known.address == node.address || known.id == node.id)
        {
            return;
        }
        if self
            .lookup_nodes
            .iter()
            .any(|known| known.address == node.address)
        {
            return;
        }
        if self.lookup_nodes.len() >= MAX_NODES {
            self.lookup_nodes.remove(0);
        }
        self.lookup_nodes.push(node);
    }

    /// Wait up to `timeout` for one datagram on either socket and handle it.
    pub(super) fn receive(
        &mut self,
        pending: &mut HashMap<u32, SocketAddr>,
        timeout: Duration,
    ) -> io::Result<()> {
        // Poll both families in short slices so neither socket starves the
        // other while a query is outstanding. A small slice also lets the
        // lookup loop refill its concurrency window promptly on an idle
        // family instead of stalling behind the busy one.
        let slice = timeout
            .min(Duration::from_millis(25))
            .max(Duration::from_millis(1));
        let mut buffer = [0u8; 4096];
        if let Some((size, from)) = recv_one(&self.socket, &mut buffer, slice)? {
            self.handle(&buffer[..size], from, pending);
            return Ok(());
        }
        let received = match self.socket6.as_ref() {
            Some(socket6) => recv_one(socket6, &mut buffer, slice)?,
            None => None,
        };
        if let Some((size, from)) = received {
            self.handle(&buffer[..size], from, pending);
        }
        Ok(())
    }
}
