# Rebound

A high-performance BitTorrent client written in Rust. The BitTorrent protocol
is implemented from scratch; third-party dependencies are limited to
general-purpose infrastructure: `ureq` (HTTP/TLS, for HTTPS trackers and feeds)
and `ring` (cryptographic primitives for Ed25519 and SHA-256). The command-line
binary is `reb`.

## Status

A complete client for the BitTorrent protocol suite: v1 and v2 torrents,
magnet links, trackers, the Mainline DHT, peer exchange, MSE/PE encryption,
uTP, web seeds, uploading and seeding, resume, and local discovery. Every BEP
in the official index has an implementation except BEP 18, which specifies a
search-engine website rather than a client protocol.

## Build

```sh
cargo build --release
# binary: target/release/reb
```

## Usage

```sh
reb pull <magnet link | torrent file> [-o <path>] [--local-data <dir>]... [--no-dht] [--seed] [--super-seed]
reb update <torrent file> [-o <path>]
reb rss <feed url> [-o <path>]
reb meta <magnet link | torrent file>
```

- `pull` downloads a torrent. `-o, --output <path>` is the output file for
  single-file torrents or the root directory for multi-file torrents (defaults
  to the torrent name).
- `--local-data <dir>` re-uses matching files already present in a directory
  (repeatable, `.torrent` input only).
- `--no-dht` uses trackers only; `--seed` keeps seeding after completion;
  `--super-seed` seeds with BEP 16 superseeding (implies `--seed`).
- `update` follows a BEP 39 update URL from a torrent file and downloads the
  newest torrent it advertises.
- `rss` lists a BEP 36 torrent RSS feed, or with `-o` downloads its newest
  torrent.
- `meta` prints every metadata field of a magnet link or `.torrent` file.
- `-h, --help`, `-V, --version`.

Example:

```sh
reb pull 'magnet:?xt=urn:btih:dd8255ecdc7ca55fb0bbf81323d87062db1f6d1c&tr=udp://tracker.example:6969/announce' -o ./downloads
```

## Architecture

| Module | Responsibility |
| --- | --- |
| `src/cli/` | Argument parsing. |
| `src/magnet.rs` | Magnet URI parsing (v1/v2 hashes, `dn`, `tr`, `so`, `ws`, `xs`, `as`). |
| `src/meta.rs` | The `meta` command: metadata report for magnets and torrent files. |
| `src/dht/` | Mainline DHT (BEP 5) over IPv4/IPv6: lookups, announces, KRPC responder, security, data, feeds, topics, indexing. |
| `src/bencode.rs` | Bencode encoder/decoder. |
| `src/sha1.rs` | Streaming SHA-1. |
| `src/tracker/` | HTTP(S)/UDP announces and scrape, peer obfuscation, DNS tracker preferences. |
| `src/peer/` | Handshake, message framing, extension protocol, PEX, MSE/PE encryption, uTP transport, Fast Extension. |
| `src/choke.rs` | Tit-for-tat unchoking with regular and optimistic slots. |
| `src/metadata/` | Info parsing (v1/v2/hybrid), metadata exchange, Merkle helpers. |
| `src/torrent/` | `.torrent` parsing, BEP 35 signatures, BEP 38 hints and matching. |
| `src/storage.rs` | Pre-sized output files, multi-file layouts, padding, random-access reads. |
| `src/download/` | The engine: discovery, peer pool, sessions, uploads, v2 verification, web seeds, statistics. |
| `src/feed/` | BEP 36 torrent RSS feeds and BEP 39 update feeds. |
| `src/zeroconf/`, `src/local_tracker/`, `src/lsd.rs` | LAN peer discovery (BEPs 26, 22, 14). |
| `src/resources.rs` | Detects free memory (incl. cgroups), CPUs and fd limits, and derives a 75% usage budget. |
| `src/util.rs` | Percent/hex codecs and randomness. |

Downloads run one thread per peer, supervised by a dynamic peer pool that
retries failed peers with backoff and refreshes its sources (trackers, DHT,
PEX, LAN discovery) when starved. Each worker keeps many pieces in flight,
claims the rarest piece it can serve, reclaims pieces whose blocks stop
arriving and duplicates stalled claims near the end of the download, verifies
piece hashes, writes at the piece's offset and serves upload requests on the
same connection. Metadata is fetched from many peers in parallel and the first
success wins.

## BEP coverage

Implemented: 3 (core), 5-12, 14-17, 19-24, 26-36, 38-55.

Not applicable: 18 (search-engine specification, no client protocol).

Known depth limits: BEP 55 holepunch remains best-effort behind NAT (a peer's
public endpoint is only observable by the other side). uTP has been verified
against libtorrent (qBittorrent); its congestion control follows libtorrent's
LEDBAT, and holepunch probes are sent from the open uTP connection's own
socket. See `VERIFICATION.md` for what has and has not been tested.

## Tests

```sh
cargo test
```

Unit tests live next to each module in separate test files. `tests/download.rs`
runs the whole client against a fake tracker and fake peers, verifying
downloaded files byte for byte.
