//! Incoming DHT message handling and KRPC responses.

use crate::bencode::{self, Value};
use crate::sha1;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Instant;

use super::helpers::*;
use super::session::Session;
use super::types::*;

impl Session {
    /// Handle one incoming datagram: a response to one of our queries or a
    /// query from another node.
    pub(super) fn handle(
        &mut self,
        packet: &[u8],
        from: SocketAddr,
        pending: &mut HashMap<u32, SocketAddr>,
    ) {
        let Ok(value) = bencode::decode(packet) else {
            return;
        };
        match value.get("y").and_then(Value::as_str) {
            Some("r") => {
                let Some(transaction) = value.get("t").and_then(Value::as_bytes) else {
                    return;
                };
                let Ok(bytes) = <[u8; 4]>::try_from(transaction) else {
                    return;
                };
                let transaction = u32::from_be_bytes(bytes);
                // Only the node we actually queried may answer. Matching the
                // transaction id alone lets any address spoof a response
                // (and preempt the honest one by consuming its id).
                if pending.get(&transaction) != Some(&from) {
                    return;
                }
                pending.remove(&transaction);
                let Some(body) = value.get("r") else {
                    return;
                };
                let node_id = body
                    .get("id")
                    .and_then(Value::as_bytes)
                    .and_then(|bytes| <[u8; 20]>::try_from(bytes).ok());
                let read_only = is_read_only(&value);
                if read_only {
                    // BEP 43: read-only nodes are unreachable for incoming
                    // traffic, so drop any earlier entry and never add one.
                    self.nodes.retain(|node| node.address != from);
                    self.tokens.remove(&from);
                } else if let Some(id) = node_id {
                    self.add_responder(id, from);
                }
                // BEP 42: a node whose id does not match its address is not a
                // valid storage target, so its token is ignored. BEP 43 also
                // forbids announcing to read-only nodes.
                let compliant = node_id
                    .map(|id| valid_node_id(&id, from.ip()))
                    .unwrap_or(false);
                if compliant && !read_only {
                    if let Some(token) = body.get("token").and_then(Value::as_bytes) {
                        self.tokens.insert(from, token.to_vec());
                    }
                }
                if let Some(values) = body.get("values").and_then(Value::as_list) {
                    for value in values {
                        if let Some(peer) = parse_peer(value) {
                            self.found_peers.push(peer);
                        }
                    }
                }
                if let Some(nodes) = body.get("nodes").and_then(Value::as_bytes) {
                    for node in parse_nodes(nodes) {
                        self.add_node(node);
                    }
                }
                if let Some(nodes) = body.get("nodes6").and_then(Value::as_bytes) {
                    for node in parse_nodes6(nodes) {
                        self.add_node(node);
                    }
                }
                if let Some(bloom) = body.get("BFsd").and_then(parse_bloom) {
                    merge_bloom(&mut self.scrape_seeds, bloom);
                }
                if let Some(bloom) = body.get("BFpe").and_then(parse_bloom) {
                    merge_bloom(&mut self.scrape_peers, bloom);
                }
                if let Some(value) = body.get("v") {
                    // Mutable metadata is parsed defensively; it is never
                    // trusted because no signature verification happens here.
                    self.found_items.push(FoundItem {
                        value: value.clone(),
                        mutable: parse_mutable(body),
                    });
                }
                // BEP 51: `samples` is always present on supporting nodes, so
                // its absence means the node does not implement the extension.
                if let Some(samples) = body.get("samples").and_then(Value::as_bytes) {
                    self.sample = Some(SampleResult {
                        interval: sample_metadata(body, "interval"),
                        total: sample_metadata(body, "num"),
                        samples: parse_samples(samples),
                    });
                }
            }
            Some("q") => self.respond(&value, from),
            _ => {}
        }
    }

    /// Answer a KRPC query from another node.
    pub(super) fn respond(&mut self, request: &Value, from: SocketAddr) {
        let Some(kind) = request.get("q").and_then(Value::as_str) else {
            return;
        };
        let transaction = request
            .get("t")
            .and_then(Value::as_bytes)
            .unwrap_or(&[])
            .to_vec();
        let args = request.get("a");

        // BEP 50: `c` names the topic this message belongs to. It is optional
        // for ordinary DHT traffic, but when present it must be a 20-byte hash.
        let topic = match request.get("c") {
            Some(value) => match value.as_bytes().and_then(to_hash) {
                Some(topic) => Some(topic),
                None => {
                    self.send_error(from, &transaction, 203, "invalid topic");
                    return;
                }
            },
            None => None,
        };

        // BEP 45: answer with the identity of the socket that received the
        // query, and `socket_for` below sends the reply from that same socket.
        let mut body: Vec<(Vec<u8>, Value)> =
            vec![(b"id".to_vec(), Value::bytes(self.id_for(from).to_vec()))];

        match kind {
            "ping" => {}
            "find_node" => {
                let target = args
                    .and_then(|args| args.get("target"))
                    .and_then(Value::as_bytes)
                    .and_then(to_hash)
                    .unwrap_or([0; 20]);
                self.push_nodes(&mut body, &target);
            }
            "get_peers" => {
                if let Some(topic) = topic {
                    self.send_error_tagged(
                        from,
                        &transaction,
                        203,
                        "get_peers is not allowed on a topic",
                        Some(&topic),
                    );
                    return;
                }
                let Some(info_hash) = args
                    .and_then(|args| args.get("info_hash"))
                    .and_then(Value::as_bytes)
                    .and_then(to_hash)
                else {
                    self.send_error(from, &transaction, 203, "invalid info_hash");
                    return;
                };
                self.prune_stored();
                let stored = self.stored.get(&info_hash);
                let (peers, seeds) = stored
                    .map(|entries| {
                        (
                            entries.len(),
                            entries.iter().filter(|entry| entry.seed).count(),
                        )
                    })
                    .unwrap_or((0, 0));
                // Close to the bloom filter's useful limit, withhold the token
                // so announces spread over other nodes instead of piling up.
                if peers.max(seeds) < SCRAPE_LIMIT {
                    body.push((b"token".to_vec(), Value::bytes(self.token_for(from.ip()))));
                }
                self.push_nodes(&mut body, &info_hash);
                let scrape = args
                    .and_then(|args| args.get("scrape"))
                    .and_then(Value::as_int)
                    == Some(1);
                match stored {
                    Some(entries) if !entries.is_empty() && scrape => {
                        // BEP 33: both filters are mandatory in a scrape
                        // response, even when one of the sets is empty.
                        let mut seed_filter = [0u8; SCRAPE_BYTES];
                        let mut peer_filter = [0u8; SCRAPE_BYTES];
                        for entry in entries {
                            let filter = if entry.seed {
                                &mut seed_filter
                            } else {
                                &mut peer_filter
                            };
                            bloom_insert(filter, entry.address.ip());
                        }
                        body.push((b"BFsd".to_vec(), Value::bytes(seed_filter.to_vec())));
                        body.push((b"BFpe".to_vec(), Value::bytes(peer_filter.to_vec())));
                    }
                    Some(entries) => {
                        let values: Vec<Value> = entries
                            .iter()
                            .filter_map(|entry| compact_peer(entry.address).map(Value::Bytes))
                            .take(MAX_VALUES)
                            .collect();
                        if !values.is_empty() {
                            body.push((b"values".to_vec(), Value::List(values)));
                        }
                    }
                    None => {}
                }
            }
            "sample_infohashes" => {
                // BEP 51: the target only steers the returned routing entries;
                // it has no effect on the sample itself.
                let target = args
                    .and_then(|args| args.get("target"))
                    .and_then(Value::as_bytes)
                    .and_then(to_hash)
                    .unwrap_or([0; 20]);
                let hashes = self.known_infohashes();
                let total = u32::try_from(hashes.len()).unwrap_or(u32::MAX);
                let samples = sample_hashes(hashes, MAX_SAMPLES);
                self.push_nodes(&mut body, &target);
                body.push((b"interval".to_vec(), Value::int(i64::from(SAMPLE_INTERVAL))));
                body.push((b"num".to_vec(), Value::int(i64::from(total))));
                let mut packed = Vec::with_capacity(samples.len() * 20);
                for hash in samples {
                    packed.extend_from_slice(&hash);
                }
                // Always present, even when empty: indexers use it to tell
                // supporting nodes apart from ones that answer unknown
                // queries with a target field.
                body.push((b"samples".to_vec(), Value::bytes(packed)));
            }
            "get" => {
                let Some(target) = args
                    .and_then(|args| args.get("target"))
                    .and_then(Value::as_bytes)
                    .and_then(to_hash)
                else {
                    self.send_error_tagged(
                        from,
                        &transaction,
                        203,
                        "invalid target",
                        topic.as_ref(),
                    );
                    return;
                };
                // BEP 50 only permits gets for the mutable item of the topic.
                if let Some(topic) = topic {
                    if target != topic {
                        self.send_error_tagged(
                            from,
                            &transaction,
                            203,
                            "target does not match topic",
                            Some(&topic),
                        );
                        return;
                    }
                }
                self.prune_items();
                body.push((b"token".to_vec(), Value::bytes(self.token_for(from.ip()))));
                // A topic is a mutable item, so an immutable value is never a
                // valid answer there even if a hash collision reached it.
                let item = self
                    .items
                    .get(&target)
                    .filter(|item| topic.is_none() || item.mutable.is_some());
                if let Some(item) = item {
                    // A mutable item only answers when it is newer than the
                    // `seq` the requester already has.
                    let minimum = args
                        .and_then(|args| args.get("seq"))
                        .and_then(Value::as_int);
                    let newer = match &item.mutable {
                        Some(meta) => minimum.map(|seq| meta.seq > seq).unwrap_or(true),
                        None => true,
                    };
                    if newer {
                        body.push((b"v".to_vec(), item.value.clone()));
                        if let Some(meta) = &item.mutable {
                            body.push((b"k".to_vec(), Value::bytes(meta.key.clone())));
                            body.push((b"seq".to_vec(), Value::int(meta.seq)));
                            body.push((b"sig".to_vec(), Value::bytes(meta.signature.clone())));
                        }
                    }
                }
                self.push_nodes(&mut body, &target);
            }
            "put" => {
                let token = args
                    .and_then(|args| args.get("token"))
                    .and_then(Value::as_bytes);
                if token != Some(self.token_for(from.ip()).as_slice()) {
                    self.send_error_tagged(from, &transaction, 203, "bad token", topic.as_ref());
                    return;
                }
                let Some(args) = args else {
                    self.send_error_tagged(from, &transaction, 203, "missing v", topic.as_ref());
                    return;
                };
                let Some(value) = args.get("v") else {
                    self.send_error_tagged(from, &transaction, 203, "missing v", topic.as_ref());
                    return;
                };
                if let Some(topic) = topic {
                    if !has_mutable_fields(args) {
                        self.send_error_tagged(
                            from,
                            &transaction,
                            203,
                            "topic items must be mutable",
                            Some(&topic),
                        );
                        return;
                    }
                }
                if has_mutable_fields(args) {
                    match self.store_mutable(from, &transaction, args, value, topic.as_ref()) {
                        Some(updated) => {
                            if updated {
                                // BEP 50: a valid update is pushed to the
                                // topic's routing table.
                                if let Some(topic) = topic {
                                    self.forward_topic_put(&topic, args, from);
                                }
                            }
                        }
                        None => return,
                    }
                } else {
                    let encoded = bencode::encode_to_vec(value);
                    if encoded.len() > MAX_ITEM_BYTES {
                        self.send_error_tagged(
                            from,
                            &transaction,
                            205,
                            "message too big",
                            topic.as_ref(),
                        );
                        return;
                    }
                    let target = sha1::sha1(&encoded);
                    self.items.insert(
                        target,
                        StoredItem {
                            value: value.clone(),
                            mutable: None,
                            seen: Instant::now(),
                        },
                    );
                }
            }
            "announce_peer" => {
                if let Some(topic) = topic {
                    self.send_error_tagged(
                        from,
                        &transaction,
                        203,
                        "announce_peer is not allowed on a topic",
                        Some(&topic),
                    );
                    return;
                }
                let Some(info_hash) = args
                    .and_then(|args| args.get("info_hash"))
                    .and_then(Value::as_bytes)
                    .and_then(to_hash)
                else {
                    self.send_error(from, &transaction, 203, "invalid info_hash");
                    return;
                };
                let token = args
                    .and_then(|args| args.get("token"))
                    .and_then(Value::as_bytes);
                if token != Some(self.token_for(from.ip()).as_slice()) {
                    self.send_error(from, &transaction, 203, "bad token");
                    return;
                }
                let implied_port = args
                    .and_then(|args| args.get("implied_port"))
                    .and_then(Value::as_int)
                    .unwrap_or(0)
                    != 0;
                let port = if implied_port {
                    from.port()
                } else {
                    args.and_then(|args| args.get("port"))
                        .and_then(Value::as_int)
                        .and_then(|port| u16::try_from(port).ok())
                        .unwrap_or(0)
                };
                if port == 0 {
                    self.send_error(from, &transaction, 203, "invalid port");
                    return;
                }
                // BEP 33: a missing (or non-1) seed flag means the announcer
                // is a regular peer.
                let seed = args
                    .and_then(|args| args.get("seed"))
                    .and_then(Value::as_int)
                    == Some(1);
                let address = SocketAddr::new(from.ip(), port);
                let now = Instant::now();
                // Entries are unique per <infohash, IP>; port, seed status
                // and the timestamp are refreshed on every announce.
                let entries = self.stored.entry(info_hash).or_default();
                if let Some(entry) = entries
                    .iter_mut()
                    .find(|entry| entry.address.ip() == address.ip())
                {
                    entry.address = address;
                    entry.seed = seed;
                    entry.seen = now;
                } else {
                    entries.push(StoredPeer {
                        address,
                        seed,
                        seen: now,
                    });
                }
            }
            _ => {
                self.send_error_tagged(from, &transaction, 204, "method unknown", topic.as_ref());
                return;
            }
        }

        let mut response: Vec<(Vec<u8>, Value)> = vec![
            (b"t".to_vec(), Value::bytes(transaction)),
            (b"y".to_vec(), Value::text("r")),
            (b"ip".to_vec(), Value::bytes(compact_address(from))),
            (b"r".to_vec(), Value::Dict(body.into_iter().collect())),
        ];
        if let Some(topic) = topic {
            response.push((b"c".to_vec(), Value::bytes(topic.to_vec())));
        }
        let response = Value::dict(response);
        if let Some(socket) = self.socket_for(from) {
            let _ = socket.send_to(&bencode::encode_to_vec(&response), from);
        }
    }

    pub(super) fn send_error(&self, to: SocketAddr, transaction: &[u8], code: i64, message: &str) {
        self.send_error_tagged(to, transaction, code, message, None);
    }

    /// Send a KRPC error, echoing BEP 50's topic when the request carried one.
    pub(super) fn send_error_tagged(
        &self,
        to: SocketAddr,
        transaction: &[u8],
        code: i64,
        message: &str,
        topic: Option<&[u8; 20]>,
    ) {
        let mut entries: Vec<(Vec<u8>, Value)> = vec![
            (b"t".to_vec(), Value::bytes(transaction.to_vec())),
            (b"y".to_vec(), Value::text("e")),
            (b"ip".to_vec(), Value::bytes(compact_address(to))),
            (
                b"e".to_vec(),
                Value::list(vec![Value::int(code), Value::text(message)]),
            ),
        ];
        if let Some(topic) = topic {
            entries.push((b"c".to_vec(), Value::bytes(topic.to_vec())));
        }
        let response = Value::dict(entries);
        if let Some(socket) = self.socket_for(to) {
            let _ = socket.send_to(&bencode::encode_to_vec(&response), to);
        }
    }

    /// Add the closest IPv4 nodes, plus the closest IPv6 nodes when known.
    pub(super) fn push_nodes(&self, body: &mut Vec<(Vec<u8>, Value)>, target: &[u8; 20]) {
        let nodes = self.closest(target, K, false);
        body.push((b"nodes".to_vec(), Value::bytes(compact_nodes(&nodes))));
        let nodes6 = self.closest(target, K, true);
        if !nodes6.is_empty() {
            body.push((b"nodes6".to_vec(), Value::bytes(compact_nodes6(&nodes6))));
        }
    }

    pub(super) fn closest(&self, target: &[u8; 20], limit: usize, ipv6: bool) -> Vec<Node> {
        let mut nodes: Vec<&Node> = self
            .nodes
            .iter()
            .filter(|node| node.address.is_ipv6() == ipv6)
            .filter(|node| valid_node_id(&node.id, node.address.ip()))
            .collect();
        nodes.sort_by_key(|node| xor(&node.id, target));
        nodes.into_iter().take(limit).cloned().collect()
    }
}
