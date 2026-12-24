# BEP coverage

Status of every BEP in the official index
([BEP 0](https://www.bittorrent.org/beps/bep_0000.html)) in Rebound.
BEPs 13, 25 and 37 are unallocated and do not exist. See `VERIFICATION.md`
for what has been tested against real implementations.

| BEP | Title | Description | Status |
| --- | --- | --- | --- |
| [0](https://www.bittorrent.org/beps/bep_0000.html) | Index of BitTorrent Enhancement Proposals | The index and process for the proposal documents themselves. | Not applicable (process) |
| [1](https://www.bittorrent.org/beps/bep_0001.html) | The BEP Process | How proposals are written, reviewed and accepted. | Not applicable (process) |
| [2](https://www.bittorrent.org/beps/bep_0002.html) | Sample reStructured Text BEP Template | Formatting template for proposal documents. | Not applicable (process) |
| [3](https://www.bittorrent.org/beps/bep_0003.html) | The BitTorrent Protocol Specification | The core protocol: metainfo files, piece addressing, the peer wire protocol, single- and multi-file downloads. | Implemented |
| [4](https://www.bittorrent.org/beps/bep_0004.html) | Known Number Allocations | Registry of assigned protocol numbers (extension messages, ports). | Not applicable (process) |
| [5](https://www.bittorrent.org/beps/bep_0005.html) | DHT Protocol | Mainline Kademlia DHT: `ping`, `find_node`, `get_peers`, `announce_peer`, routing tables and tokens. | Implemented |
| [6](https://www.bittorrent.org/beps/bep_0006.html) | Fast Extension | `have-all`/`have-none`, `reject-request`, `allowed-fast` and `suggest` for quicker startups and smarter piece selection. | Implemented |
| [7](https://www.bittorrent.org/beps/bep_0007.html) | IPv6 Tracker Extension | Announcing and receiving IPv6 peers over the tracker protocols. | Implemented |
| [8](https://www.bittorrent.org/beps/bep_0008.html) | Tracker Peer Obfuscation | Obfuscated peer IDs in tracker responses, so trackers cannot be used to harvest IP-to-torrent mappings. | Implemented |
| [9](https://www.bittorrent.org/beps/bep_0009.html) | Extension for Peers to Send Metadata Files | `ut_metadata`: fetching the metainfo from peers given only a magnet link. | Implemented |
| [10](https://www.bittorrent.org/beps/bep_0010.html) | Extension Protocol | `ut_handshake` handshake frame negotiating BEP 5-style extension message IDs per connection. | Implemented |
| [11](https://www.bittorrent.org/beps/bep_0011.html) | Peer Exchange (PEX) | `ut_pex`: peers trading the addresses they know with connected peers. | Implemented |
| [12](https://www.bittorrent.org/beps/bep_0012.html) | Multitracker Metadata Extension | The `announce-list` tiered tracker list in metainfo files. | Implemented |
| [14](https://www.bittorrent.org/beps/bep_0014.html) | Local Service Discovery | Multicast UDP announcements to find peers on the same LAN. | Implemented |
| [15](https://www.bittorrent.org/beps/bep_0015.html) | UDP Tracker Protocol | Binary UDP tracker protocol with `connect`/`announce`/`scrape` and its authentication option. | Implemented |
| [16](https://www.bittorrent.org/beps/bep_0016.html) | Superseeding | Seeding mode where the seeder hands out distinct pieces per peer to detect duplicated uploads. | Implemented |
| [17](https://www.bittorrent.org/beps/bep_0017.html) | HTTP Seeding (Hoffman-style) | Legacy `httpseeds` web-seed lists that fetch ranges over HTTP. | Implemented |
| [18](https://www.bittorrent.org/beps/bep_0018.html) | Search Engine Specification | A website specification for searching torrents; no client protocol. | Not applicable (specifies a website, not a protocol) |
| [19](https://www.bittorrent.org/beps/bep_0019.html) | HTTP/FTP Seeding (GetRight-style) | Web seeds via the `url-list` key and the webseed request conventions. | Implemented |
| [20](https://www.bittorrent.org/beps/bep_0020.html) | Peer ID Conventions | Peer-ID fingerprint conventions used to identify client implementations. | Implemented |
| [21](https://www.bittorrent.org/beps/bep_0021.html) | Extension for Partial Seeds | `have`-based signalling letting partial seeds serve the pieces they have without full availability lies. | Implemented |
| [22](https://www.bittorrent.org/beps/bep_0022.html) | BitTorrent Local Tracker Discovery Protocol | mDNS/DNS-SD discovery of trackers running on the LAN. | Implemented |
| [23](https://www.bittorrent.org/beps/bep_0023.html) | Tracker Returns Compact Peer Lists | The compact 6-byte peer-list format for tracker responses. | Implemented |
| [24](https://www.bittorrent.org/beps/bep_0024.html) | Tracker Returns External IP | Trackers reporting the client's external address, used for BEP 42 node IDs. | Implemented |
| [26](https://www.bittorrent.org/beps/bep_0026.html) | Zeroconf Peer Advertising and Discovery | Zeroconf/mDNS advertising of a running BitTorrent client for LAN peers. | Implemented |
| [27](https://www.bittorrent.org/beps/bep_0027.html) | Private Torrents | The `private` key and its semantics for tracker-restricted swarms. | Implemented |
| [28](https://www.bittorrent.org/beps/bep_0028.html) | Tracker exchange | Peers exchanging tracker lists (superseded in practice by PEX and DHT). | Implemented |
| [29](https://www.bittorrent.org/beps/bep_0029.html) | uTorrent transport protocol | uTP: reliable transport over UDP with LEDBAT congestion control. | Implemented (verified against libtorrent) |
| [30](https://www.bittorrent.org/beps/bep_0030.html) | Merkle tree torrent extension | Merkle-tree torrents: `root hash` instead of piece hashes, `hashes`/`hash_of_hashes` messages. | Implemented |
| [31](https://www.bittorrent.org/beps/bep_0031.html) | Tracker Failure Retry Extension | `min_request_interval` and retry semantics for failing trackers. | Implemented |
| [32](https://www.bittorrent.org/beps/bep_0032.html) | IPv6 extension for DHT | DHT operation over IPv6, including the `nodes6` compact format. | Implemented |
| [33](https://www.bittorrent.org/beps/bep_0033.html) | DHT scrape | Bloom-filter based swarm size estimates (`BFsd`/`BFpe`) from DHT nodes. | Implemented |
| [34](https://www.bittorrent.org/beps/bep_0034.html) | DNS Tracker Preferences | `dns`/`dns6` keys letting torrent files prefer specific tracker hostnames. | Implemented |
| [35](https://www.bittorrent.org/beps/bep_0035.html) | Torrent Signing | `signature`-carrying torrents and verification against trusted certificates. | Implemented |
| [36](https://www.bittorrent.org/beps/bep_0036.html) | Torrent RSS feeds | RSS feeds of torrents (`torrent` enclosure links), consumed by the `rss` command. | Implemented |
| [38](https://www.bittorrent.org/beps/bep_0038.html) | Finding Local Data Via Torrent File Hints | `similar` and `file-collection` hints for reusing already-downloaded data. | Implemented |
| [39](https://www.bittorrent.org/beps/bep_0039.html) | Updating Torrents Via Feed URL | Feed URLs inside torrent files pointing at newer revisions, consumed by the `update` command. | Implemented |
| [40](https://www.bittorrent.org/beps/bep_0040.html) | Canonical Peer Priority | Deterministic ordering of a peer's candidate addresses (prevents IPv4/IPv6 double connections). | Implemented |
| [41](https://www.bittorrent.org/beps/bep_0041.html) | UDP Tracker Protocol Extensions | Extended UDP tracker options and `announce`/`scrape` variants. | Implemented |
| [42](https://www.bittorrent.org/beps/bep_0042.html) | DHT Security Extension | Node IDs derived from addresses via CRC32C to harden the DHT against floods. | Implemented |
| [43](https://www.bittorrent.org/beps/bep_0043.html) | Read-only DHT Nodes | The `ro` flag for DHT clients that cannot accept incoming traffic. | Implemented |
| [44](https://www.bittorrent.org/beps/bep_0044.html) | Storing arbitrary data in the DHT | Immutable items (`get`/`put` with SHA-1 targets). | Implemented |
| [45](https://www.bittorrent.org/beps/bep_0045.html) | Multiple-address operation for the BitTorrent DHT | One node id per socket address; multi-homed operation and id conflicts. | Implemented |
| [46](https://www.bittorrent.org/beps/bep_0046.html) | Updating Torrents Via DHT Mutable Items | Mutable items signed with Ed25519 (`k`, `seq`, `sig`, salted targets). | Implemented |
| [47](https://www.bittorrent.org/beps/bep_0047.html) | Padding files and extended file attributes | Padding files in multi-file layouts and the file-attribute key. | Implemented |
| [48](https://www.bittorrent.org/beps/bep_0048.html) | Tracker Protocol Extension: Scrape | The tracker `scrape` query for multi-torrent swarm statistics. | Implemented |
| [49](https://www.bittorrent.org/beps/bep_0049.html) | Distributed Torrent Feeds | Serving BEP 36 feeds and BEP 39 update feeds from DHT items. | Implemented |
| [50](https://www.bittorrent.org/beps/bep_0050.html) | Publish/Subscribe Protocol | Topic overlays on the DHT (`c` field, per-topic routing). | Implemented |
| [51](https://www.bittorrent.org/beps/bep_0051.html) | DHT Infohash Indexing | `sample_infohashes` for walking the info hashes a node stores. | Implemented |
| [52](https://www.bittorrent.org/beps/bep_0052.html) | The BitTorrent Protocol Specification v2 | Merkle-tree piece addressing per file layer, SHA-256 Info hashes, `tt[0-9a-f]{2}` and `ht` messages. | Implemented |
| [53](https://www.bittorrent.org/beps/bep_0053.html) | Magnet URI extension - Select specific file indices for download | The `so` magnet key selecting specific file indices. | Implemented |
| [54](https://www.bittorrent.org/beps/bep_0054.html) | The lt_donthave extension | `lt_donthave` message letting peers retract pieces they no longer have. | Implemented |
| [55](https://www.bittorrent.org/beps/bep_0055.html) | Holepunch extension | Coordinated NAT traversal via rendezvous (`holepunch` messages). | Implemented (best-effort behind NAT: a peer's public endpoint is only observable by the other side) |

BEP 1000 is the index's placeholder for pending standards-track documents and
carries no protocol content.
