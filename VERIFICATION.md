# Verification

What has been verified, how, and what has not.

## Automated tests

```sh
cargo test
```

424 unit tests plus 2 end-to-end tests in `tests/download.rs`. Every module's
tests live in its own `tests/` files. The end-to-end tests run the real engine
against a fake HTTP tracker and fake peers, including a peer that drops the
connection mid-download and a peer that downloads a piece from us.

## Live swarms

- A 795 MB Debian netinst ISO was downloaded through the DHT only.
- `early_xmas.zip` was downloaded and compared with qBittorrent's copy:
  `cmp` reports the files are identical.
- DHT lookups return on the order of 100-350 peers for a popular info hash.

## Cross-client interoperability

Against qBittorrent 5.3.1 (libtorrent), seeding a local torrent on a known port:

- **TCP**: BitTorrent handshake, have-all, allowed-fast, unchoke and a piece
  with correct bytes all succeeded.
- **uTP**: the same exchange succeeded after the fixes in commit `8efd7c4`
  (wall-clock microsecond timestamps, ack bootstrap on the first data packet,
  and the connection id for data being the SYN id plus one). A 16 KiB piece
  was fetched over uTP and matched the source data.

The interop harness was a temporary local example and is not committed; the
fake-peer integration tests cover the same code paths offline.

## Known limits

- **uTP**: interop verified against libtorrent for outgoing connections. The
  congestion control mirrors libtorrent's LEDBAT (16.16 gain, saturation
  guard, slow-start threshold, loss multiplier); it has not been benchmarked
  across real wide-area links.
- **BEP 30**: `hashpiece` is sent and received. Sending needs the piece hashes,
  either from the torrent or accumulated as pieces complete; a BEP 53
  selection has no hash map and falls back to plain pieces.
- **BEP 52**: hash exchange works in both directions and serves every Merkle
  layer, with a work cap of 2M source hashes per request.
- **BEP 55**: holepunch is best effort behind NAT. Probes go out from the open
  uTP connection's socket, but a punch cannot be confirmed locally through a
  connected socket, and the NAT-mapped endpoint is only observable by the peer.
- **Version**: 0.1.0. No external security audit has been performed.
