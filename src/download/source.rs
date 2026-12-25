use super::*;
use crate::metadata::FileSelection;
use crate::torrent::{match_local_data, LocalDataMatch, LocalFile, LocalTorrent};

/// Download a magnet link to disk.
pub fn run(magnet: &Magnet, options: &Options) -> Result<(), DownloadError> {
    // Magnet links carry no `httpseeds`; only `.torrent` metadata does.
    run_source(
        magnet.info_hash,
        magnet.info_hash_v2,
        &magnet.trackers,
        None,
        None,
        None,
        &magnet.web_seeds,
        &[],
        magnet.select_only.as_deref(),
        &[],
        None,
        options,
    )
}

/// Download from a `.torrent` file, which already carries the metadata.
///
/// `local_data` lists directories that are scanned for files the torrent can
/// re-use (BEP 38); pass an empty slice to download normally.
pub fn run_torrent(
    torrent: &TorrentFile,
    options: &Options,
    local_data: &[PathBuf],
) -> Result<(), DownloadError> {
    run_source(
        torrent.info_hash,
        torrent.info_hash_v2,
        &torrent.announce,
        Some(torrent.info.clone()),
        Some(&torrent.piece_layers),
        Some(&torrent.piece_layers_v2),
        &torrent.web_seeds,
        &torrent.http_seeds,
        None,
        local_data,
        Some(torrent),
        options,
    )
}

/// What a local-data match means for the download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalDataDecision {
    /// Nothing usable was found: download normally.
    Download,
    /// Some files can be re-used, but the torrent is incomplete.
    Partial,
    /// Every needed file is already present: skip the download.
    Skip,
}

/// Decide what to do after matching a torrent against local data.
///
/// Pure helper so the CLI behaviour can be unit-tested without any I/O.
fn local_data_decision(matched: &LocalDataMatch) -> LocalDataDecision {
    if matched.can_skip {
        LocalDataDecision::Skip
    } else if matched.files.is_empty() {
        LocalDataDecision::Download
    } else {
        LocalDataDecision::Partial
    }
}

/// Match a torrent against files in local data directories before discovery.
///
/// Reports what can be re-used and returns `true` when every needed file is
/// already present, so the caller can skip the download entirely.
fn check_local_data(torrent: &TorrentFile, directories: &[PathBuf]) -> bool {
    let local = scan_local_data(torrent, directories);
    if local.iter().all(|candidate| candidate.files.is_empty()) {
        ui::message("local data: no files found in the given directories");
        return false;
    }
    let matched = match_local_data(torrent, &torrent.file_entries(), &local);
    match local_data_decision(&matched) {
        LocalDataDecision::Skip => {
            ui::message("local data: every needed file is already present, skipping the download");
            print_local_matches(&matched);
            true
        }
        LocalDataDecision::Partial => {
            ui::message("local data: some files can be re-used");
            print_local_matches(&matched);
            false
        }
        LocalDataDecision::Download => {
            ui::message("local data: no needed file matched");
            false
        }
    }
}

/// Print one line per re-usable file plus the re-usable byte count.
fn print_local_matches(matched: &LocalDataMatch) {
    let bytes: u64 = matched.files.iter().map(|file| file.matched_bytes).sum();
    ui::message(&format!(
        "  {} file(s), {} bytes re-usable",
        matched.files.len(),
        bytes
    ));
    for file in &matched.files {
        ui::message(&format!(
            "  {} <- {}{}",
            file.path,
            file.local_path,
            if file.whole { "" } else { " (partial)" }
        ));
    }
}

/// Scan local data directories into BEP 38 local torrents.
///
/// The scanned files belong to `torrent` itself rather than to separate
/// torrents in a library, so each directory carries the torrent's info hash
/// and its `similar`/`collections` hints. That makes every scanned file a
/// candidate for this torrent's needed files.
fn scan_local_data(torrent: &TorrentFile, directories: &[PathBuf]) -> Vec<LocalTorrent> {
    directories
        .iter()
        .map(|directory| LocalTorrent {
            info_hash: torrent.info_hash,
            similar: torrent.similar.clone(),
            collections: torrent.collections.clone(),
            files: scan_directory(directory),
        })
        .collect()
}

/// Regular files under `directory`, recursively, as BEP 38 local files.
fn scan_directory(directory: &Path) -> Vec<LocalFile> {
    let mut files = Vec::new();
    collect_files(directory, Path::new(""), &mut files);
    files
}

/// Recursively collect regular files below `root/relative`.
///
/// Symlinks are not followed: `entry.file_type` describes the link itself, so
/// only real directories are descended into and only real files are listed.
fn collect_files(root: &Path, relative: &Path, files: &mut Vec<LocalFile>) {
    let Ok(entries) = std::fs::read_dir(root.join(relative)) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let path = relative.join(entry.file_name());
        if file_type.is_dir() {
            collect_files(root, &path, files);
        } else if file_type.is_file() {
            if let Ok(metadata) = entry.metadata() {
                files.push(LocalFile {
                    path: torrent_path(&path),
                    length: metadata.len(),
                    pieces: Vec::new(),
                });
            }
        }
    }
}

/// Join relative path components with `/`, the way torrent paths are written.
fn torrent_path(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether the 20-byte identifier is the truncation of the v2 hash.
///
/// That is the case for a pure v2 torrent or magnet; hybrid torrents keep the
/// SHA-1 hash and therefore stay on the v1 path.
pub(super) fn is_v2_only(info_hash: &[u8; 20], info_hash_v2: Option<&[u8; 32]>) -> bool {
    info_hash_v2
        .map(|hash| handshake::truncate_sha256(hash) == *info_hash)
        .unwrap_or(false)
}

/// Which peer-discovery mechanisms a torrent may use.
///
/// BEP 27 restricts private torrents to their tracker: DHT, PEX and local
/// service discovery could leak the swarm to peers the tracker never admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Discovery {
    pub(super) dht: bool,
    /// LAN discovery: LSD (BEP 14), zeroconf (BEP 26) and local trackers
    /// (BEP 22) all share the user's LSD switch.
    pub(super) lsd: bool,
    pub(super) pex: bool,
}

/// Whether LAN discovery may run for a torrent.
///
/// BEP 27 restricts private torrents to their tracker, so LSD, zeroconf and
/// local tracker discovery are all off for them regardless of the user's
/// switch. The switch itself only matters for public torrents.
pub(super) fn lan_discovery(private: bool, enable_lsd: bool) -> bool {
    !private && enable_lsd
}

impl Discovery {
    /// Discovery allowed for a torrent, honouring BEP 27.
    ///
    /// Public torrents keep the user's DHT and LSD settings and may always use
    /// PEX. Private torrents only announce to their tracker.
    pub(super) fn for_torrent(private: bool, enable_dht: bool, enable_lsd: bool) -> Self {
        Self {
            dht: !private && enable_dht,
            lsd: lan_discovery(private, enable_lsd),
            pex: !private,
        }
    }
}

/// Peer addresses discovered while a download runs, routed to whoever can use
/// them.
///
/// The DHT lookup, tracker announces, LSD and LAN discovery all stream
/// addresses into one channel. A forwarder thread deduplicates them and hands
/// each address to the metadata fetchers while metadata is still missing, and
/// to the download pool once it exists. That way the first peers are being
/// contacted while the lookup is still running, instead of after it completes.
pub(super) struct PeerRouter {
    state: Mutex<RouterState>,
    /// Wakes a metadata worker waiting for the next address.
    ready: Condvar,
}

struct RouterState {
    /// Every unique address seen, also the pool seed.
    discovered: BTreeSet<SocketAddr>,
    /// Addresses waiting for a metadata worker (before the pool exists).
    pending: VecDeque<SocketAddr>,
    /// The download pool, once the download has started.
    pool: Option<Arc<PeerPool>>,
    /// The discovery channel is closed: no more addresses will arrive.
    channel_closed: bool,
    /// Discovery threads still running; workers wait for them before giving
    /// up, because the next lookup round may still produce peers.
    discovering: usize,
}

/// Upper bound on routed addresses, matching the pool's own limit.
const ROUTED_PEER_LIMIT: usize = 10_000;

impl PeerRouter {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(RouterState {
                discovered: BTreeSet::new(),
                pending: VecDeque::new(),
                pool: None,
                channel_closed: false,
                discovering: 0,
            }),
            ready: Condvar::new(),
        }
    }

    /// Route one discovered address: to a waiting metadata worker, or to the
    /// download pool once it exists.
    pub(super) fn route(&self, address: SocketAddr) {
        if address.port() == 0 {
            return;
        }
        let mut state = self.state.lock().unwrap();
        if state.discovered.len() >= ROUTED_PEER_LIMIT || !state.discovered.insert(address) {
            return;
        }
        if let Some(pool) = state.pool.as_ref() {
            pool.add(address);
        } else {
            state.pending.push_back(address);
            self.ready.notify_one();
        }
    }

    /// Take one address for a metadata worker, waiting up to `timeout` for
    /// more to arrive.
    ///
    /// `None` means nothing arrived in time; the caller re-checks
    /// [`PeerRouter::finished`] to decide whether to keep waiting.
    pub(super) fn take(&self, timeout: Duration) -> Option<SocketAddr> {
        let mut state = self.state.lock().unwrap();
        if let Some(address) = state.pending.pop_front() {
            return Some(address);
        }
        let (next, _) = self.ready.wait_timeout(state, timeout).unwrap();
        state = next;
        state.pending.pop_front()
    }

    /// Whether discovery is over and every address has been taken.
    pub(super) fn finished(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.channel_closed && state.discovering == 0 && state.pending.is_empty()
    }

    /// Mark the discovery channel as closed (the forwarder saw its end).
    fn channel_closed(&self) {
        let mut state = self.state.lock().unwrap();
        state.channel_closed = true;
        self.ready.notify_all();
    }

    /// Register a discovery thread so workers know more may be coming.
    pub(super) fn start_discovery(&self) {
        self.state.lock().unwrap().discovering += 1;
    }

    /// Report a discovery thread as finished, waking waiting workers.
    pub(super) fn finish_discovery(&self) {
        let mut state = self.state.lock().unwrap();
        state.discovering = state.discovering.saturating_sub(1);
        self.ready.notify_all();
    }

    /// Hand the download pool every address discovered so far — including
    /// ones metadata workers already tried — and route all future discoveries
    /// straight into it.
    pub(super) fn attach_pool(&self, pool: Arc<PeerPool>) {
        let mut state = self.state.lock().unwrap();
        let addresses: Vec<SocketAddr> = state.discovered.iter().copied().collect();
        for address in addresses {
            pool.add(address);
        }
        state.pending.clear();
        state.pool = Some(pool);
        self.ready.notify_all();
    }

    /// How many unique addresses have been discovered so far.
    pub(super) fn discovered(&self) -> usize {
        self.state.lock().unwrap().discovered.len()
    }

    /// Whether anything at all has been discovered.
    pub(super) fn is_empty(&self) -> bool {
        self.discovered() == 0
    }
}

/// Marks one discovery thread as running for its whole life, so workers know
/// more addresses may be coming while it runs — and never wait for a thread
/// that has already returned, panicked or exited early.
struct DiscoveryGuard<'a>(&'a PeerRouter);

impl DiscoveryGuard<'_> {
    fn new(router: &PeerRouter) -> DiscoveryGuard<'_> {
        router.start_discovery();
        DiscoveryGuard(router)
    }
}

impl Drop for DiscoveryGuard<'_> {
    fn drop(&mut self) {
        self.0.finish_discovery();
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_source(
    info_hash: [u8; 20],
    info_hash_v2: Option<[u8; 32]>,
    trackers: &[String],
    info_dict: Option<Vec<u8>>,
    piece_layers: Option<&BTreeMap<[u8; 20], Vec<[u8; 20]>>>,
    piece_layers_v2: Option<&BTreeMap<[u8; 32], Vec<[u8; 32]>>>,
    web_seeds: &[String],
    http_seeds: &[String],
    select_only: Option<&[usize]>,
    local_data: &[PathBuf],
    torrent: Option<&TorrentFile>,
    options: &Options,
) -> Result<(), DownloadError> {
    ui::begin();
    let result = run_source_inner(
        info_hash,
        info_hash_v2,
        trackers,
        info_dict,
        piece_layers,
        piece_layers_v2,
        web_seeds,
        http_seeds,
        select_only,
        local_data,
        torrent,
        options,
    );
    ui::finish();
    result
}

#[allow(clippy::too_many_arguments)]
fn run_source_inner(
    info_hash: [u8; 20],
    info_hash_v2: Option<[u8; 32]>,
    trackers: &[String],
    info_dict: Option<Vec<u8>>,
    piece_layers: Option<&BTreeMap<[u8; 20], Vec<[u8; 20]>>>,
    piece_layers_v2: Option<&BTreeMap<[u8; 32], Vec<[u8; 32]>>>,
    web_seeds: &[String],
    http_seeds: &[String],
    select_only: Option<&[usize]>,
    local_data: &[PathBuf],
    torrent: Option<&TorrentFile>,
    options: &Options,
) -> Result<(), DownloadError> {
    // BEP 38: files already on disk may make the whole download unnecessary,
    // so check them before any tracker, DHT or LAN announce. Only a `.torrent`
    // source can be matched up front; a magnet has no file list yet.
    if let Some(torrent) = torrent {
        if !local_data.is_empty() && check_local_data(torrent, local_data) {
            return Ok(());
        }
    }

    let started = Instant::now();
    let peer_id = peer::generate_peer_id();

    let resources = resources::Resources::detect();
    let budget = resources.budget();
    let peer_limit = peer_limit(options.max_peers, budget.max_peers);
    if debug_enabled() {
        ui::message(&format!(
            "resources: {:.1} GB free memory, {} cpus, fd limit {} -> using up to {} peers (75% budget)",
            resources.memory_available as f64 / 1_000_000_000.0,
            resources.cpus,
            resources.open_files_limit,
            peer_limit
        ));
        ui::message(&format!("info hash: {}", util::hex_encode(&info_hash)));
    }

    // BEP 52 requires trackers, the DHT, LSD and the handshake to use the
    // 20-byte truncated SHA-256 hash for a pure v2 torrent. `info_hash` already
    // carries it (see the magnet and torrent parsers), so discovery below is
    // unchanged; the v2 hash itself only chooses the metadata and handshake
    // paths inside the workers.

    // A `.torrent` already carries the info dictionary, so BEP 27 can be
    // honoured before any discovery starts. A magnet only learns the flag once
    // metadata arrives, after LAN discovery has already run: a private magnet
    // may therefore briefly announce itself on the local link. PEX and the DHT
    // refresh are disabled from then on.
    let known_private = match info_dict.as_deref() {
        Some(info) => metadata::private_flag(info).unwrap_or(false),
        None => false,
    };
    let discovery = Discovery::for_torrent(known_private, options.enable_dht, options.enable_lsd);

    // Peer discovery streams into one channel; a forwarder hands each new
    // address to the metadata fetcher (and later the download pool) the moment
    // it arrives, so connecting starts while the DHT lookup is still running.
    // Every discovery thread holds its own sender, so the channel closes as
    // soon as the last one is done: metadata workers then know the stream is
    // over and give up instead of polling until the deadline. Later peer
    // refreshes go straight to the download pool, not through this channel.
    let (peer_tx, peer_rx) = mpsc::channel::<SocketAddr>();
    let router = Arc::new(PeerRouter::new());
    {
        let router = Arc::clone(&router);
        thread::spawn(move || {
            for address in peer_rx {
                router.route(address);
            }
            router.channel_closed();
        });
    }

    // Local trackers found by the LAN worker are appended to this list, so
    // they also see peer refreshes and partial-seed announces.
    let mut tracker_list: Vec<String> = trackers.to_vec();
    let (lan_trackers_tx, lan_trackers_rx) = mpsc::channel::<Vec<String>>();
    // Report the real number of bytes left to the tracker. A magnet does not
    // know the torrent size yet, so it starts at zero and refreshes later.
    let initial_left = initial_left(info_dict.as_deref());

    // The DHT lookup streams peers as responses arrive, then announces. A
    // transient miss (a swarm that starts empty) is retried before giving up.
    if discovery.dht {
        let announce_port = if options.listen { options.port } else { 0 };
        let sender = peer_tx.clone();
        let router = Arc::clone(&router);
        // Start the spinner on the main thread so the steps keep their order.
        ui::step("DHT lookup");
        thread::spawn(move || {
            let _guard = DiscoveryGuard::new(&router);
            let mut attempts = 0;
            let mut routed = 0usize;
            let mut failure = "no peers found".to_string();
            while routed == 0 && attempts < 3 {
                attempts += 1;
                let config = dht::Config {
                    announce_port,
                    ..dht::Config::default()
                };
                let mut debug_first = debug_enabled();
                let lookup_started = Instant::now();
                let result = dht::find_peers_streaming(&info_hash, &config, &mut |batch| {
                    for address in batch {
                        routed += 1;
                        let _ = sender.send(*address);
                    }
                    if debug_first {
                        ui::message(&format!(
                            "  reb debug: dht batch of {} at +{:.3} s",
                            batch.len(),
                            lookup_started.elapsed().as_secs_f64()
                        ));
                        debug_first = false;
                    }
                });
                match result {
                    Ok(_) => failure = format!("no peers after {attempts} round(s)"),
                    Err(error) => failure = error.to_string(),
                }
            }
            if routed > 0 {
                ui::step_done("DHT lookup", &peers_word(routed));
            } else {
                ui::step_fail("DHT lookup", &failure);
            }
        });
    }

    if discovery.lsd {
        let port = options.port;
        let sender = peer_tx.clone();
        let router = Arc::clone(&router);
        thread::spawn(move || {
            let _guard = DiscoveryGuard::new(&router);
            for address in discover_lsd(info_hash, port) {
                let _ = sender.send(address);
            }
        });
    }

    // Zeroconf (BEP 26) and local tracker discovery (BEP 22) share the LSD
    // switch and one worker: both bind mDNS port 5353, so they run one after
    // the other instead of fighting over the socket. New local trackers are
    // announced right away so their swarm joins ours.
    if discovery.lsd {
        let sender = peer_tx.clone();
        let router = Arc::clone(&router);
        let trackers = tracker_list.clone();
        let fresh_tx = lan_trackers_tx.clone();
        let port = options.port;
        let left = initial_left;
        thread::spawn(move || {
            let _guard = DiscoveryGuard::new(&router);
            let lan = discover_lan(info_hash, port);
            for address in lan.peers {
                let _ = sender.send(address);
            }
            let fresh: Vec<String> = lan
                .trackers
                .into_iter()
                .filter(|url| !trackers.contains(url))
                .collect();
            if !fresh.is_empty() {
                ui::message(&format!("local tracker: {}", fresh.join(", ")));
                let route = |peers: Vec<SocketAddr>| {
                    for address in peers {
                        let _ = sender.send(address);
                    }
                };
                announce_all_streaming(&fresh, &info_hash, &peer_id, port, left, &route);
            }
            let _ = fresh_tx.send(fresh);
        });
    }

    // A magnet announces from a worker thread so metadata fetching starts on
    // the first peer found, whichever source delivers it. A `.torrent` source
    // announces up front as before: the tracker list is needed for refreshes
    // anyway and its peers seed the pool before the download begins.
    let announce_in_background = info_dict.is_none();
    if !tracker_list.is_empty() {
        // Start the spinner on the main thread so the steps keep their order.
        ui::step("Trackers");
    }
    if announce_in_background && !tracker_list.is_empty() {
        let sender = peer_tx.clone();
        let router = Arc::clone(&router);
        let trackers = tracker_list.clone();
        let tracker_count = tracker_list.len();
        let port = options.port;
        thread::spawn(move || {
            let _guard = DiscoveryGuard::new(&router);
            // Each tracker's peers stream into the router as its response
            // arrives, so the first tracker to answer feeds the metadata
            // fetch while a slow one is still pending.
            let route = |peers: Vec<SocketAddr>| {
                for address in peers {
                    let _ = sender.send(address);
                }
            };
            let summary = announce_all_streaming(&trackers, &info_hash, &peer_id, port, 0, &route);
            settle_trackers(&summary, tracker_count);
        });
    } else if !tracker_list.is_empty() {
        let route = |peers: Vec<SocketAddr>| {
            for address in peers {
                router.route(address);
            }
        };
        let summary = announce_all_streaming(
            &tracker_list,
            &info_hash,
            &peer_id,
            options.port,
            initial_left,
            &route,
        );
        settle_trackers(&summary, tracker_list.len());
    }

    // A magnet fetches metadata from whichever peers arrive first; a torrent
    // file already carries it.
    let metadata_bytes = match info_dict {
        Some(info) => info,
        None => {
            ui::step("Metadata");
            let metadata_started = Instant::now();
            let fetched = fetch_metadata(
                &router,
                &info_hash,
                info_hash_v2.as_ref(),
                &peer_id,
                options.timeout,
                peer_limit,
            );
            match &fetched {
                Ok(_) => ui::step_done(
                    "Metadata",
                    &format!("in {:.1} s", metadata_started.elapsed().as_secs_f64()),
                ),
                Err(error) => ui::step_fail("Metadata", &error.to_string()),
            }
            // Nothing was ever discovered and there is no other source: the
            // download cannot start, and `NoPeers` says why more precisely
            // than a metadata error.
            if fetched.is_err()
                && router.is_empty()
                && web_seeds.is_empty()
                && http_seeds.is_empty()
            {
                return Err(DownloadError::NoPeers);
            }
            fetched?
        }
    };
    // A Merkle torrent (BEP 30) has a root hash instead of per-piece hashes.
    // Piece layers live outside the info dictionary, so a magnet link can only
    // get them from a `.torrent` source; without them the root is checked once
    // the download completes.
    let merkle_root = metadata::root_hash(&metadata_bytes)
        .map_err(|error| DownloadError::Metadata(error.to_string()))?;
    let leaves = merkle_root.and_then(|root| piece_layers.and_then(|layers| layers.get(&root)));
    let info = metadata::parse_info_with_leaves(&metadata_bytes, leaves.map(Vec::as_slice))
        .map_err(|error| DownloadError::Metadata(error.to_string()))?;

    // BEP 52 piece hashes live in the top-level `piece layers` dictionary, so a
    // magnet only has the file tree's `pieces root` values. Hybrid torrents
    // keep the v1 path for the handshake and v1 hashes, but their v2 tree is
    // still parsed so pieces can be cross-validated against it.
    let v2 = match info_hash_v2 {
        Some(hash) => {
            let v2_info = metadata::parse_info_v2_with_layers(&metadata_bytes, piece_layers_v2)
                .map_err(|error| DownloadError::Metadata(error.to_string()))?
                .ok_or_else(|| {
                    DownloadError::Metadata("v2 metadata has no file tree".to_string())
                })?;
            Some(Bep52::new(hash, &info, &v2_info).ok_or_else(|| {
                DownloadError::Metadata(
                    "v2 torrent has an invalid piece length (must be a power of two \
                     multiple of 16 KiB)"
                        .to_string(),
                )
            })?)
        }
        None => None,
    };

    // BEP 53: a magnet's `so` selects files. It only narrows multi-file
    // torrents; out-of-range indices are ignored. A selection of every real
    // file is the same as no selection at all.
    let selection = select_only
        .filter(|_| info.is_multi)
        .and_then(|indices| FileSelection::from_indices(&info, indices))
        .filter(|selection| !selection.selects_all(&info));
    if selection.is_some() {
        ui::message("  file selection active (BEP 53)");
    }

    let name = safe_default_name(&info.name, &info_hash);
    let output = options
        .output
        .clone()
        .unwrap_or_else(|| PathBuf::from(name));
    ui::message(&format!(
        "downloading \"{}\" ({} bytes, {} pieces) -> {}",
        info.name,
        info.total_length,
        info.piece_count(),
        output.display()
    ));

    // Local trackers discovered while metadata was being fetched join the
    // list, so the download refreshes them too (BEP 22).
    while let Ok(fresh) = lan_trackers_rx.try_recv() {
        tracker_list.extend(fresh);
    }

    let existed = output.exists();
    let storage = Storage::create_with_selection(&output, &info, selection.as_ref())?;

    // Every discovered address flows into the pool: the ones queued while
    // metadata was being fetched now, and everything found later directly
    // from the router. The download keeps connecting while later DHT rounds
    // are still running.
    let pool = Arc::new(PeerPool::new(&[], options.retry_base));
    router.attach_pool(Arc::clone(&pool));
    // BEP 19 web seeds work for multi-file torrents too, one URL per file or a
    // root folder per mirror. Hoffman-style http seeds (BEP 17) request pieces
    // by index over the whole concatenated stream, so they need no file mapping
    // and work for multi-file torrents as well.
    download_pieces(
        &[],
        &info,
        merkle_root,
        &info_hash,
        &peer_id,
        storage,
        existed && options.resume,
        &tracker_list,
        web_seeds,
        http_seeds,
        peer_limit,
        v2,
        options,
        Some(pool),
    )?;
    ui::message(&format!(
        "done: {} ({:.1} s total)",
        output.display(),
        started.elapsed().as_secs_f64()
    ));
    Ok(())
}

/// Bytes left for the first announce: the whole torrent, when its metadata is
/// already known. A magnet has none yet and announces zero.
pub(super) fn initial_left(info: Option<&[u8]>) -> u64 {
    info.and_then(|info| metadata::parse_info(info).ok())
        .map(|info| info.total_length)
        .unwrap_or(0)
}

/// What a round of announces produced.
#[derive(Debug, Default)]
pub(super) struct AnnounceSummary {
    /// Unique peers from every tracker that answered.
    pub(super) peers: Vec<SocketAddr>,
    /// Trackers that answered.
    pub(super) ok: usize,
}

/// Settle the tracker step with what the announces produced.
fn settle_trackers(summary: &AnnounceSummary, trackers: usize) {
    if summary.ok == 0 {
        ui::step_fail("Trackers", "every tracker failed");
    } else {
        ui::step_done(
            "Trackers",
            &format!(
                "{}/{} trackers, {}",
                summary.ok,
                trackers,
                peers_word(summary.peers.len())
            ),
        );
    }
}

/// "1 peer" or "N peers", for step details.
fn peers_word(count: usize) -> String {
    if count == 1 {
        "1 peer".to_string()
    } else {
        format!("{count} peers")
    }
}

/// Announce to every tracker in parallel and collect the unique peers.
///
/// Each tracker runs on its own thread and reports through a channel, so
/// responses are processed the moment they arrive: peers are handed to `route`
/// (from the calling thread) while slower trackers are still pending, instead
/// of after every announce has finished. A tracker that answers first can
/// therefore feed the metadata fetch while a slow one is still timing out.
pub(super) fn announce_all_streaming(
    trackers: &[String],
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    port: u16,
    left: u64,
    route: &dyn Fn(Vec<SocketAddr>),
) -> AnnounceSummary {
    let request = AnnounceRequest {
        info_hash: *info_hash,
        peer_id: *peer_id,
        port,
        uploaded: 0,
        downloaded: 0,
        left,
        event: Event::Started,
    };

    let (results, receiver) = mpsc::channel::<(
        String,
        Result<tracker::AnnounceResponse, tracker::TrackerError>,
    )>();
    let mut handles = Vec::with_capacity(trackers.len());
    for url in trackers {
        let url = url.clone();
        let request = request.clone();
        let results = results.clone();
        handles.push(thread::spawn(move || {
            let result = tracker::announce(&url, &request);
            let _ = results.send((url, result));
        }));
    }
    drop(results);

    let mut peers = BTreeSet::new();
    let mut ok = 0usize;
    let mut answered = 0usize;
    for (url, result) in receiver {
        answered += 1;
        match result {
            Ok(response) => {
                ok += 1;
                if debug_enabled() {
                    ui::message(&format!("  {url}: {} peer(s)", response.peers.len()));
                }
                route(response.peers.clone());
                peers.extend(response.peers);
            }
            Err(error) => {
                if debug_enabled() {
                    ui::message(&format!("  {url}: {error}"));
                }
            }
        }
    }
    // A tracker thread that panicked never reported back; say so as before.
    if answered < trackers.len() && debug_enabled() {
        ui::message(&format!(
            "  {} tracker thread(s) panicked",
            trackers.len() - answered
        ));
    }
    for handle in handles {
        let _ = handle.join();
    }
    AnnounceSummary {
        peers: peers.into_iter().collect(),
        ok,
    }
}

/// Announce to every tracker in parallel and collect the unique peers.
///
/// Like [`announce_all_streaming`], but the peers are only available in the
/// returned summary. Callers that want them routed as each tracker answers
/// pass their own sink to [`announce_all_streaming`] instead.
pub(super) fn announce_all(
    trackers: &[String],
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    port: u16,
    left: u64,
) -> AnnounceSummary {
    announce_all_streaming(trackers, info_hash, peer_id, port, left, &|_| {})
}

/// Connect budget per peer during the metadata fetch.
///
/// Shorter than the download's per-peer timeout on purpose: a peer that needs
/// many seconds just to finish TCP, MSE and the handshake will not serve
/// metadata quickly either, and holding the worker slot for it delays the
/// peers that can. The budget covers `peer::connect_with_handshake`'s three
/// serialized transport attempts (MSE, plain, uTP).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Per-read timeout once a metadata peer is connected.
///
/// A peer that has already completed the handshake proved it can answer, so
/// it gets a little more slack than an unconnected one — but it must keep
/// making progress within this window. It applies per read rather than per
/// exchange, so a peer streaming pieces steadily is never cut off, while a
/// peer that stalls after connecting frees its worker for the next address.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(6);

/// Fetch metadata from peers as discovery finds them; the first success wins.
///
/// Workers pull addresses from `router` — which the discovery threads keep
/// feeding — instead of working through a fixed list, so fetching starts on
/// the first peer found rather than after the whole lookup. When the full
/// BEP 52 hash is known the metadata is verified with SHA-256, and pure v2
/// torrents also connect with the v2 handshake.
pub(super) fn fetch_metadata(
    router: &Arc<PeerRouter>,
    info_hash: &[u8; 20],
    info_hash_v2: Option<&[u8; 32]>,
    peer_id: &[u8; 20],
    timeout: Duration,
    worker_limit: usize,
) -> Result<Vec<u8>, DownloadError> {
    use std::sync::mpsc;

    // Workers run on their own threads, so they share the router by value.
    let router = Arc::clone(router);
    let stop = Arc::new(AtomicBool::new(false));
    let connected = Arc::new(AtomicUsize::new(0));
    let extension = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let failures = Arc::new(Mutex::new(
        std::collections::BTreeMap::<String, usize>::new(),
    ));
    let (sender, receiver) = mpsc::channel();
    let worker_timeout = CONNECT_TIMEOUT;
    let workers = worker_limit.max(1);
    let info_hash_v2 = info_hash_v2.copied();
    // The address stream pauses between DHT rounds, so workers poll instead
    // of treating an empty queue as the end.
    let poll = Duration::from_millis(250);
    let debug = debug_enabled();
    let fetch_started = Instant::now();
    let connect_failed = Arc::new(Mutex::new(0usize));

    for _ in 0..workers {
        let stop = Arc::clone(&stop);
        let connected = Arc::clone(&connected);
        let extension = Arc::clone(&extension);
        let active = Arc::clone(&active);
        let failures = Arc::clone(&failures);
        let sender = sender.clone();
        let router = Arc::clone(&router);
        let connect_failed = Arc::clone(&connect_failed);
        let info_hash = *info_hash;
        let peer_id = *peer_id;
        active.fetch_add(1, Ordering::Relaxed);
        thread::spawn(move || {
            let record = |message: &str| {
                *failures
                    .lock()
                    .unwrap()
                    .entry(message.to_string())
                    .or_insert(0) += 1;
            };
            loop {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let Some(address) = router.take(poll) else {
                    if router.finished() {
                        break;
                    }
                    continue;
                };
                let connection = match info_hash_v2 {
                    Some(hash) if is_v2_only(&info_hash, Some(&hash)) => {
                        peer::connect_with_handshake_v2(address, &hash, &peer_id, worker_timeout)
                    }
                    _ => {
                        peer::connect_with_handshake(address, &info_hash, &peer_id, worker_timeout)
                    }
                };
                let Ok((mut stream, handshake)) = connection else {
                    if debug {
                        let mut failed = connect_failed.lock().unwrap();
                        *failed += 1;
                        if connected.load(Ordering::Relaxed) == 0 && *failed == 1 {
                            ui::message(&format!(
                                "  reb debug: first connect failed at +{:.3} s",
                                fetch_started.elapsed().as_secs_f64()
                            ));
                        }
                    }
                    record("connect failed");
                    continue;
                };
                connected.fetch_add(1, Ordering::Relaxed);
                if debug && connected.load(Ordering::Relaxed) == 1 {
                    ui::message(&format!(
                        "  reb debug: first peer connected at +{:.3} s ({} failed before)",
                        fetch_started.elapsed().as_secs_f64(),
                        connect_failed.lock().unwrap()
                    ));
                }
                if !peer::supports_extension(&handshake.reserved) {
                    record("peer has no extension support");
                    continue;
                }
                extension.fetch_add(1, Ordering::Relaxed);
                // Stalled peers must not hold the worker slot until the
                // connect timeout expires: cap each read of the extension
                // handshake and metadata exchange instead. uTP streams
                // enforce their own idle timeout, so failures here are fine.
                let _ = stream.set_read_timeout(Some(EXCHANGE_TIMEOUT));
                let fetched = match info_hash_v2 {
                    Some(hash) => metadata::fetch_v2(&mut stream, &hash),
                    None => metadata::fetch(&mut stream, &info_hash),
                };
                match fetched {
                    Ok(metadata) => {
                        if debug {
                            ui::message(&format!(
                                "  reb debug: metadata from {address} at +{:.3} s \
                                 ({} peer(s) connected so far)",
                                fetch_started.elapsed().as_secs_f64(),
                                connected.load(Ordering::Relaxed)
                            ));
                        }
                        let _ = sender.send(metadata);
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                    Err(error) => record(&error.to_string()),
                }
            }
            active.fetch_sub(1, Ordering::Relaxed);
        });
    }
    drop(sender);

    let deadline = Instant::now() + timeout.min(Duration::from_secs(90));
    let mut metadata = None;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let slice = remaining.min(Duration::from_millis(200));
        match receiver.recv_timeout(slice) {
            Ok(bytes) => {
                metadata = Some(bytes);
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Every worker gave up: discovery is over and nothing worked.
                if active.load(Ordering::Relaxed) == 0 {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    stop.store(true, Ordering::Relaxed);
    if metadata.is_none() {
        for (message, count) in failures.lock().unwrap().iter() {
            ui::message(&format!("    {count}x {message}"));
        }
    }
    metadata.ok_or_else(|| {
        DownloadError::Metadata(format!(
            "no peer served it ({} connected, {} support extensions)",
            connected.load(Ordering::Relaxed),
            extension.load(Ordering::Relaxed)
        ))
    })
}

#[cfg(test)]
mod tests;
