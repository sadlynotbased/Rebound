use super::*;

/// Tunables for one download.
#[derive(Debug, Clone)]
pub struct Options {
    /// Output file or directory; defaults to the torrent name.
    pub output: Option<PathBuf>,
    /// Port announced to trackers and the DHT.
    pub port: u16,
    /// Maximum number of peer connections; `0` derives the limit from the
    /// available resources (75% of free memory, CPUs and file descriptors).
    pub max_peers: usize,
    /// Connect/read/write timeout per peer.
    pub timeout: Duration,
    /// Look up peers in the DHT in addition to trackers.
    pub enable_dht: bool,
    /// Discover peers on the local network with LSD (BEP 14).
    pub enable_lsd: bool,
    /// Verify and keep pieces already present in the output.
    pub resume: bool,
    /// Base delay before retrying a failed peer (doubles per attempt, capped).
    pub retry_base: Duration,
    /// Give up after this long without a completed piece.
    pub idle_timeout: Duration,
    /// How often to re-query trackers and the DHT when no peer is connected.
    pub refresh_interval: Duration,
    /// Accept incoming peer connections (and upload pieces to them).
    pub listen: bool,
    /// Keep seeding after the download completes.
    pub seed: bool,
    /// Seed with BEP 16 superseeding: hide pieces until they are needed.
    pub super_seed: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            output: None,
            port: 6881,
            max_peers: 0,
            timeout: Duration::from_secs(60),
            enable_dht: true,
            enable_lsd: true,
            resume: true,
            retry_base: Duration::from_secs(1),
            idle_timeout: Duration::from_secs(15 * 60),
            refresh_interval: Duration::from_secs(30),
            listen: true,
            seed: false,
            super_seed: false,
        }
    }
}

#[derive(Debug)]
pub enum DownloadError {
    NoPeers,
    Metadata(String),
    Io(io::Error),
    Incomplete { missing: usize },
    Corrupt(String),
}

impl fmt::Display for DownloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DownloadError::NoPeers => write!(formatter, "no peers were found"),
            DownloadError::Metadata(message) => {
                write!(formatter, "could not fetch metadata: {message}")
            }
            DownloadError::Io(error) => write!(formatter, "i/o error: {error}"),
            DownloadError::Incomplete { missing } => {
                write!(formatter, "download incomplete: {missing} piece(s) missing")
            }
            DownloadError::Corrupt(message) => write!(formatter, "corrupt download: {message}"),
        }
    }
}

impl std::error::Error for DownloadError {}

impl From<io::Error> for DownloadError {
    fn from(error: io::Error) -> Self {
        DownloadError::Io(error)
    }
}
