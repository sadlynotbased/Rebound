use super::*;

/// A peer address waiting for (or running) a connection.
pub(super) struct PeerEntry {
    pub(super) address: SocketAddr,
    pub(super) attempts: u32,
    pub(super) retry_at: Instant,
}

/// Addresses waiting for a worker, plus the count of running workers.
///
/// Failed peers are retried with exponential backoff, and workers can add
/// addresses discovered through PEX, so a download survives network outages
/// and peer churn. `connected` counts live connections per address so the
/// holepunch extension can tell whether a rendezvous target is reachable.
pub(super) struct PoolState {
    pub(super) pending: Vec<PeerEntry>,
    pub(super) seen: BTreeSet<SocketAddr>,
    pub(super) connected: BTreeMap<SocketAddr, usize>,
    pub(super) active: usize,
}

/// One live peer connection that can receive holepunch messages.
pub(super) struct HolepunchEntry {
    pub(super) token: u64,
    pub(super) outbound: Sender<extension::HolepunchMessage>,
    pub(super) supports_holepunch: bool,
}

/// What we know about a holepunch rendezvous target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HolepunchTarget {
    NotConnected,
    Connected { supports_holepunch: bool },
}

pub(super) struct PeerPool {
    pub(super) state: Mutex<PoolState>,
    pub(super) changed: Condvar,
    pub(super) retry_base: Duration,
    pub(super) refreshing: AtomicBool,
    /// Outbound holepunch queues of the connections we currently serve.
    pub(super) holepunch: Mutex<BTreeMap<SocketAddr, HolepunchEntry>>,
    /// Peers a holepunch reached at least once.
    pub(super) punched: Mutex<BTreeSet<SocketAddr>>,
}

impl PeerPool {
    pub(super) fn new(peers: &[SocketAddr], retry_base: Duration) -> Self {
        let mut state = PoolState {
            pending: Vec::new(),
            seen: BTreeSet::new(),
            connected: BTreeMap::new(),
            active: 0,
        };
        for address in peers {
            Self::push(&mut state, *address);
        }
        Self {
            state: Mutex::new(state),
            changed: Condvar::new(),
            retry_base,
            refreshing: AtomicBool::new(false),
            holepunch: Mutex::new(BTreeMap::new()),
            punched: Mutex::new(BTreeSet::new()),
        }
    }

    pub(super) fn push(state: &mut PoolState, address: SocketAddr) {
        if address.port() == 0 || !state.seen.insert(address) {
            return;
        }
        state.pending.push(PeerEntry {
            address,
            attempts: 0,
            retry_at: Instant::now(),
        });
    }

    pub(super) fn add(&self, address: SocketAddr) {
        let mut state = self.state.lock().unwrap();
        if state.seen.len() >= 10_000 {
            return;
        }
        let before = state.seen.len();
        Self::push(&mut state, address);
        if state.seen.len() != before {
            self.changed.notify_all();
        }
    }

    pub(super) fn take_ready(&self, state: &mut PoolState) -> Option<PeerEntry> {
        let now = Instant::now();
        let position = state
            .pending
            .iter()
            .position(|entry| entry.retry_at <= now)?;
        Some(state.pending.swap_remove(position))
    }

    pub(super) fn worker_finished(&self, address: SocketAddr, attempts: u32, finished: bool) {
        let mut state = self.state.lock().unwrap();
        state.active = state.active.saturating_sub(1);
        Self::remove_connection(&mut state, address);
        if !finished {
            let attempts = attempts.saturating_add(1);
            let exponent = attempts.min(6);
            let delay = self
                .retry_base
                .saturating_mul(1u32 << exponent)
                .min(Duration::from_secs(60));
            state.pending.push(PeerEntry {
                address,
                attempts,
                retry_at: Instant::now() + delay,
            });
        }
        self.changed.notify_all();
    }

    pub(super) fn start_refresh(&self) -> bool {
        !self.refreshing.swap(true, Ordering::SeqCst)
    }

    pub(super) fn finish_refresh(&self) {
        self.refreshing.store(false, Ordering::SeqCst);
        self.changed.notify_all();
    }

    pub(super) fn next_retry_in(&self, state: &PoolState) -> Option<Duration> {
        state
            .pending
            .iter()
            .map(|entry| entry.retry_at.saturating_duration_since(Instant::now()))
            .min()
    }

    /// Up to `limit` known peer addresses, for PEX.
    pub(super) fn sample(&self, limit: usize) -> Vec<SocketAddr> {
        self.state
            .lock()
            .unwrap()
            .seen
            .iter()
            .take(limit)
            .copied()
            .collect()
    }

    /// Count one more live connection to `address`.
    pub(super) fn add_connection(state: &mut PoolState, address: SocketAddr) {
        *state.connected.entry(address).or_insert(0) += 1;
    }

    /// Drop one live connection to `address`.
    pub(super) fn remove_connection(state: &mut PoolState, address: SocketAddr) {
        if let Some(count) = state.connected.get_mut(&address) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.connected.remove(&address);
            }
        }
    }

    pub(super) fn note_connected(&self, address: SocketAddr) {
        let mut state = self.state.lock().unwrap();
        Self::add_connection(&mut state, address);
    }

    pub(super) fn note_disconnected(&self, address: SocketAddr) {
        let mut state = self.state.lock().unwrap();
        Self::remove_connection(&mut state, address);
    }

    pub(super) fn is_connected(&self, address: SocketAddr) -> bool {
        self.state.lock().unwrap().connected.contains_key(&address)
    }

    /// Register a connection's outbound holepunch queue, returning its token.
    pub(super) fn register_holepunch(
        &self,
        address: SocketAddr,
        outbound: Sender<extension::HolepunchMessage>,
    ) -> u64 {
        static TOKENS: AtomicU64 = AtomicU64::new(1);
        let token = TOKENS.fetch_add(1, Ordering::Relaxed);
        self.holepunch.lock().unwrap().insert(
            address,
            HolepunchEntry {
                token,
                outbound,
                supports_holepunch: false,
            },
        );
        token
    }

    /// Remove a queue, but only if it still belongs to this connection.
    pub(super) fn unregister_holepunch(&self, address: SocketAddr, token: u64) {
        let mut entries = self.holepunch.lock().unwrap();
        let ours = entries
            .get(&address)
            .map(|entry| entry.token == token)
            .unwrap_or(false);
        if ours {
            entries.remove(&address);
        }
    }

    /// Remember that the peer behind this connection advertised `ut_holepunch`.
    pub(super) fn mark_holepunch_support(&self, address: SocketAddr, token: u64) {
        if let Some(entry) = self.holepunch.lock().unwrap().get_mut(&address) {
            if entry.token == token {
                entry.supports_holepunch = true;
            }
        }
    }

    /// Whether a rendezvous target has a live, holepunch-capable connection.
    pub(super) fn holepunch_target(&self, address: SocketAddr) -> HolepunchTarget {
        match self.holepunch.lock().unwrap().get(&address) {
            Some(entry) if entry.supports_holepunch => HolepunchTarget::Connected {
                supports_holepunch: true,
            },
            Some(_) => HolepunchTarget::Connected {
                supports_holepunch: false,
            },
            None => HolepunchTarget::NotConnected,
        }
    }

    /// Queue a message for another connection's holepunch extension.
    pub(super) fn queue_holepunch(
        &self,
        address: SocketAddr,
        message: extension::HolepunchMessage,
    ) -> bool {
        self.holepunch
            .lock()
            .unwrap()
            .get(&address)
            .map(|entry| entry.outbound.send(message).is_ok())
            .unwrap_or(false)
    }

    /// Remember a peer a holepunch reached; returns whether it was new.
    pub(super) fn note_punched(&self, address: SocketAddr) -> bool {
        let inserted = self.punched.lock().unwrap().insert(address);
        if inserted {
            ui::message(&format!("  holepunch: {address} is reachable"));
        }
        inserted
    }
}
