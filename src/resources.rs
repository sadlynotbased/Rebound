//! System resource detection and Rebound's usage budget.
//!
//! Rebound uses at most 75% of what is free: memory, CPUs and file
//! descriptors. The peer limit is the largest connection count that fits
//! inside that budget. Each connection is one socket descriptor (uTP
//! connections share one), so on a typical desktop the CPU budget binds
//! first and the limit lands near what mainstream clients allow by
//! default, while a small VPS is bounded by its memory or descriptor
//! budget just as before.

use std::fs;

/// A snapshot of the resources Rebound could use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resources {
    pub memory_available: u64,
    pub cpus: usize,
    pub open_files_limit: u64,
}

/// 75% ceilings plus the peer limit derived from them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub memory: u64,
    pub cpus: usize,
    pub open_files: u64,
    pub max_peers: usize,
}

/// Estimated memory per peer connection (buffers plus thread stack).
///
/// A connection keeps at most 128 blocks of 16 KiB in flight (the per-peer
/// request window is 2 MiB, shared across the pieces it is downloading)
/// plus its job bookkeeping, kernel socket buffers and a mostly-idle thread
/// stack. Torrents with pieces far above 2 MiB allocate one whole-piece
/// buffer per claimed piece and can exceed this estimate; staying at 4 MiB
/// keeps the budget honest for those without starving ordinary torrents.
pub const PEER_MEMORY: u64 = 4 * 1024 * 1024;
/// File descriptors used by one peer connection.
///
/// One connection is one socket at our end, whether we dialled it or
/// accepted it: the far end's descriptor belongs to the peer. uTP
/// connections share the listener's single UDP socket, so they cost even
/// less. The listener sockets themselves, the DHT sockets, stdio and the
/// output files are covered by [`RESERVED_FDS`].
const FDS_PER_PEER: u64 = 1;
/// Descriptors kept for the output files, sockets and the runtime.
const RESERVED_FDS: u64 = 64;
/// Peer connections one CPU budget unit can supervise. Peer threads are
/// almost always blocked on I/O, so many connections per core is fine.
const PEERS_PER_CPU: usize = 48;
const MAX_PEERS: usize = 500;

impl Resources {
    /// Detect the resources of the current machine.
    pub fn detect() -> Self {
        Self {
            memory_available: available_memory().unwrap_or(0),
            cpus: std::thread::available_parallelism()
                .map(|count| count.get())
                .unwrap_or(1),
            open_files_limit: open_file_limit().unwrap_or(0),
        }
    }

    /// The 75% budget and the peer count it allows.
    pub fn budget(&self) -> Budget {
        let memory = three_quarters(self.memory_available);
        let cpus = ((self.cpus * 3) / 4).max(1);
        let open_files = if self.open_files_limit == 0 {
            0
        } else {
            three_quarters(self.open_files_limit)
        };

        let mut peers = usize::MAX;
        if memory > 0 {
            peers = peers.min((memory / PEER_MEMORY).max(1) as usize);
        }
        peers = peers.min(cpus.saturating_mul(PEERS_PER_CPU));
        if open_files > RESERVED_FDS {
            peers = peers.min(((open_files - RESERVED_FDS) / FDS_PER_PEER) as usize);
        }
        if peers == usize::MAX {
            // Nothing could be detected: keep a conservative default.
            peers = 100;
        }

        Budget {
            memory,
            cpus,
            open_files,
            max_peers: peers.clamp(1, MAX_PEERS),
        }
    }
}

fn three_quarters(value: u64) -> u64 {
    value / 4 * 3
}

fn available_memory() -> Option<u64> {
    match (proc_mem_available(), cgroup_memory_available()) {
        (Some(proc_value), Some(cgroup_value)) => Some(proc_value.min(cgroup_value)),
        (proc_value, cgroup_value) => proc_value.or(cgroup_value),
    }
}

/// Free memory as reported by `/proc/meminfo`.
fn proc_mem_available() -> Option<u64> {
    let text = fs::read_to_string("/proc/meminfo").ok()?;
    let mut mem_free = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("MemAvailable:") {
            return parse_kib(value);
        }
        if let Some(value) = line.strip_prefix("MemFree:") {
            mem_free = parse_kib(value);
        }
    }
    mem_free
}

/// Free memory inside a cgroup, when one is enforced.
fn cgroup_memory_available() -> Option<u64> {
    let limit = read_first(&[
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ])?;
    if limit == "max" {
        return None;
    }
    let limit: u64 = limit.parse().ok()?;
    // Cgroup v1 reports a huge number when the limit is unlimited.
    if limit >= 1 << 60 {
        return None;
    }
    let current = read_first(&[
        "/sys/fs/cgroup/memory.current",
        "/sys/fs/cgroup/memory/memory.usage_in_bytes",
    ])
    .and_then(|text| text.parse::<u64>().ok())
    .unwrap_or(0);
    Some(limit.saturating_sub(current))
}

fn open_file_limit() -> Option<u64> {
    let text = fs::read_to_string("/proc/self/limits").ok()?;
    let line = text
        .lines()
        .find(|line| line.starts_with("Max open files"))?;
    let soft = line.split_whitespace().nth(3)?;
    if soft == "unlimited" {
        None
    } else {
        soft.parse().ok()
    }
}

fn parse_kib(value: &str) -> Option<u64> {
    value
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()
        .map(|kib| kib * 1024)
}

fn read_first(paths: &[&str]) -> Option<String> {
    for path in paths {
        if let Ok(text) = fs::read_to_string(path) {
            return Some(text.trim().to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests;
