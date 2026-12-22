# Rebound

A high-performance BitTorrent client written in Rust. The BitTorrent protocol
itself is implemented from scratch; the only third-party dependency is a
general-purpose HTTP client (`ureq`) used for HTTPS tracker announces, since
the standard library has no TLS. The command-line binary is `reb`.

## Status

Working: `reb pull <magnet link> -o file` performs a complete download. It
finds peers through HTTP/UDP trackers and the Mainline DHT, fetches the
torrent metadata from peers (`ut_metadata`, BEP 9), exchanges peers over PEX
(`ut_pex`, BEP 11), and downloads every piece with deep pipelined requests,
rarest-first selection, endgame duplicates and SHA-1 verification before
writing to disk. It also listens for incoming peers, uploads pieces with a
tit-for-tat choke algorithm, and can keep seeding. Connections use MSE/PE
encryption with a plaintext fallback, over TCP or uTP. Existing partial
downloads are verified and resumed.

Verified against a live swarm: a 795 MB Debian ISO completes in under a
minute through DHT alone.

## Build

```sh
cargo build --release
# binary: target/release/reb
```

## Usage

```sh
reb pull <magnet link> [-o <path>] [--no-dht]
```

- `-o, --output <path>`: output file for single-file torrents, or the root
  directory for multi-file torrents. Defaults to the torrent name.
- `--no-dht`: use trackers only (useful for debugging or when UDP is blocked).
- `--seed`: keep seeding after the download completes.
- `-h, --help`, `-V, --version`

Example:

```sh
reb pull 'magnet:?xt=urn:btih:dd8255ecdc7ca55fb0bbf81323d87062db1f6d1c&tr=udp://tracker.example:6969/announce' -o ./downloads
```

## Architecture

| Module | Responsibility |
| --- | --- |
| `src/cli.rs` | Argument parsing for `reb pull`. |
| `src/magnet.rs` | Magnet URI parsing (hex and base32 info hashes, `dn`, `tr`). |
| `src/dht.rs` | Mainline DHT (BEP 5): iterative `get_peers`, `announce_peer`, and a KRPC responder. |
| `src/bencode.rs` | Bencode encoder/decoder (tracker responses, metadata, extensions). |
| `src/sha1.rs` | Streaming SHA-1 for piece, metadata and info-hash verification. |
| `src/tracker/` | HTTP (`http.rs`) and UDP (`udp.rs`) tracker announces. |
| `src/peer/` | Peer handshake (`handshake.rs`), message framing (`wire.rs`), extension protocol and `ut_metadata` (`extension.rs`), peer exchange (`pex.rs`), MSE/PE encryption (`mse.rs`), uTP transport (`utp.rs`). |
| `src/choke.rs` | Tit-for-tat unchoking with regular and optimistic slots. |
| `src/metadata.rs` | Metadata exchange with peers and torrent info parsing. |
| `src/bitfield.rs` | Piece bitfields. |
| `src/storage.rs` | Pre-sized output files, multi-file layouts, padding handling, random-access reads for resume. |
| `src/download.rs` | Orchestration: discovery, metadata, peer pool, piece workers, progress. |
| `src/resources.rs` | Detects free memory (incl. cgroups), CPUs and fd limits, and derives a 75% usage budget. |
| `src/util.rs` | Percent/hex codecs and randomness. |

Downloads run one thread per peer, supervised by a dynamic peer pool that
retries failed peers with backoff and refreshes its sources (trackers, DHT,
PEX) when starved. Each worker claims the rarest piece available in a window,
keeps up to 128 block requests in flight, verifies the piece hash, writes it at
its offset and marks it complete. Metadata is fetched from up to 64 peers in
parallel and the first success wins.

## What works

- Magnet links with hex or base32 info hashes, with or without trackers.
- `.torrent` files as input, including `announce-list` trackers and web seeds.
- HTTP and UDP trackers, announced in parallel and deduplicated.
- HTTPS trackers (via the `ureq` TLS client).
- Mainline DHT peer discovery over IPv4 and IPv6, plus a responder for
  incoming KRPC queries.
- Local Service Discovery (LSD, BEP 14) for peers on the same network.
- Extension protocol handshake, metadata exchange (BEP 9 / BEP 10), PEX in
  both directions and `lt_donthave` (BEP 54).
- Fast Extension (BEP 6): have-all/have-none, reject-request and allowed-fast
  message handling.
- MSE/PE encryption (RC4 over a 768-bit Diffie-Hellman exchange), with a
  plaintext fallback when a peer does not support it.
- uTP (BEP 29) as an additional transport, with TCP preferred.
- Incoming connections, uploads with tit-for-tat unchoking (regular plus
  optimistic slots), and optional continued seeding (`--seed`).
- Single-file and multi-file torrents, including padding files (BEP 47),
  which are skipped instead of being written.
- Web seeds (BEP 19) over HTTP/HTTPS for single-file torrents.
- Resume: pieces already on disk are hashed and kept.
- Pre-sized output written at offsets, so pieces may arrive out of order.
- Rarest-first piece choice, endgame duplicate requests and throttled progress
  with live MB/s plus a final average and phase timings.
- Resilience: failed or dropped peers are retried with exponential backoff,
  and trackers plus the DHT are re-queried whenever nothing is connected, so a
  download continues after a network switch or outage. A run only gives up
  after a configurable idle period with no completed piece.
- Resource-aware concurrency: free memory (including cgroup limits), CPUs and
  file-descriptor limits are detected at startup, and peer/worker counts are
  capped at 75% of what is free.

## Not implemented yet

- Multi-file web seeds, BitTorrent v2 (BEP 52), holepunch (BEP 55).
- The DHT data/indexing extensions (BEPs 44-46, 49-51), tracker scrape,
  partial seeds, Merkle tree torrents and tracker peer obfuscation.

## Tests

```sh
cargo test
```

Unit tests cover each module. `tests/download.rs` runs the whole client against
a fake tracker and a fake peer, verifying the downloaded file byte for byte.
