use super::*;

/// One file of a multi-file torrent served by a web seed (BEP 19).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WebSeedFile {
    /// Absolute offset of the file in the torrent's concatenated stream.
    pub(super) start: u64,
    /// Length of the file in bytes.
    pub(super) length: u64,
    /// URL that serves this file.
    pub(super) url: String,
}

/// One file's share of a piece.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileSegment {
    /// Offset of the segment within the piece.
    pub(super) piece_offset: u64,
    /// Offset of the segment within the file.
    pub(super) file_offset: u64,
    /// Length of the segment in bytes.
    pub(super) length: u64,
    /// Index into the [`WebSeedFile`] mapping.
    pub(super) file: usize,
}

/// Map the real files of a torrent to the URLs that serve them.
///
/// `url_for` is called with each file's index and entry. Padding files are
/// skipped: their bytes are zeros (BEP 47) and are never requested.
pub(super) fn web_seed_files<F>(files: &[metadata::FileEntry], url_for: F) -> Vec<WebSeedFile>
where
    F: Fn(usize, &metadata::FileEntry) -> String,
{
    let mut mapping = Vec::new();
    let mut offset = 0u64;
    for (index, file) in files.iter().enumerate() {
        let start = offset;
        offset = offset.saturating_add(file.length);
        if file.padding || file.length == 0 {
            continue;
        }
        mapping.push(WebSeedFile {
            start,
            length: file.length,
            url: url_for(index, file),
        });
    }
    mapping
}

/// Web-seed workers for a multi-file torrent.
///
/// A `url-list` with one entry per file names each file's URL directly.
/// Otherwise every entry is a root folder, and each file's URL is that folder
/// plus the torrent name and the file's path. Root folders are mirrors, so
/// each gets its own worker.
pub(super) fn multi_web_seed_sources(info: &TorrentInfo, urls: &[String]) -> Vec<Vec<WebSeedFile>> {
    if urls.is_empty() || info.files.is_empty() {
        return Vec::new();
    }
    if urls.len() == info.files.len() {
        return vec![web_seed_files(&info.files, |index, _| urls[index].clone())];
    }
    urls.iter()
        .map(|url| {
            web_seed_files(&info.files, |_, file| {
                web_seed_file_url(url, &info.name, &file.path)
            })
        })
        .collect()
}

/// URL of a single-file web seed (BEP 19).
///
/// A URL ending in `/` names the directory that holds the file, so the
/// torrent's name is appended (percent-encoded). Any other URL already names
/// the file itself and is used unchanged.
pub(super) fn single_file_web_seed_url(base: &str, name: &str) -> String {
    if !base.ends_with('/') {
        return base.to_string();
    }
    let mut url = String::with_capacity(base.len() + name.len());
    url.push_str(base);
    percent_encode_segment(name, &mut url);
    url
}

/// URL of one file below a web-seed root folder (BEP 19).
///
/// A URL ending in `/` is the root itself, so the torrent name and the file's
/// path are appended. Otherwise the URL is a base and gets a `/` first. Every
/// component is percent-encoded on its own, so a `/` inside a name cannot
/// change the path.
pub(super) fn web_seed_file_url(base: &str, name: &str, path: &Path) -> String {
    let mut url = String::with_capacity(base.len() + name.len() + 16);
    url.push_str(base);
    if !url.ends_with('/') {
        url.push('/');
    }
    percent_encode_segment(name, &mut url);
    for component in path.components() {
        let Some(text) = component.as_os_str().to_str() else {
            continue;
        };
        url.push('/');
        percent_encode_segment(text, &mut url);
    }
    url
}

/// Percent-encode one path segment into `out`.
pub(super) fn percent_encode_segment(segment: &str, out: &mut String) {
    for &byte in segment.as_bytes() {
        percent_encode_byte(byte, out);
    }
}

/// Split a piece's byte range into the per-file segments that cover it.
///
/// `files` is sorted by `start`. Bytes not covered by a real file (padding)
/// are left out: the piece buffer already holds zeros there.
pub(super) fn piece_segments(
    files: &[WebSeedFile],
    piece_start: u64,
    piece_length: u64,
) -> Vec<FileSegment> {
    let piece_end = piece_start.saturating_add(piece_length);
    let mut segments = Vec::new();
    for (index, file) in files.iter().enumerate() {
        let file_end = file.start.saturating_add(file.length);
        let start = piece_start.max(file.start);
        let end = piece_end.min(file_end);
        if start >= end {
            continue;
        }
        segments.push(FileSegment {
            piece_offset: start - piece_start,
            file_offset: start - file.start,
            length: end - start,
            file: index,
        });
    }
    segments
}

/// HTTP client reused by every fetch on the calling thread.
///
/// Each web-seed worker keeps its own pooled agent, so consecutive piece
/// fetches — and the per-segment range requests of one piece — reuse the
/// TCP and TLS connections instead of paying a fresh handshake and slow
/// start per request. The 30 s per-request timeouts are unchanged.
fn worker_agent() -> ureq::Agent {
    thread_local! {
        static AGENT: ureq::Agent = ureq::AgentBuilder::new().build();
    }
    AGENT.with(Clone::clone)
}

/// Fetch one byte range from `url` into `out`.
///
/// `start` is the offset within the file the URL serves. A server that
/// ignores the range request answers 200 with the whole file; the unwanted
/// prefix is then skipped.
pub(super) fn fetch_range(url: &str, start: u64, out: &mut [u8]) -> Result<(), String> {
    let length = out.len() as u64;
    if length == 0 {
        return Ok(());
    }
    let end = start.saturating_add(length - 1);
    let response = worker_agent()
        .get(url)
        .set("Range", &format!("bytes={start}-{end}"))
        .timeout(Duration::from_secs(30))
        .call()
        .map_err(|error| error.to_string())?;
    let status = response.status();
    let mut reader = response.into_reader();

    if status == 200 && start > 0 {
        // The server ignored the range request; skip to the wanted offset.
        let skipped = io::copy(&mut reader.by_ref().take(start), &mut io::sink())
            .map_err(|error| error.to_string())?;
        if skipped != start {
            return Err("web seed returned a short response".to_string());
        }
    } else if status != 200 && status != 206 {
        return Err(format!("HTTP {status}"));
    }

    reader.read_exact(out).map_err(|error| error.to_string())
}

/// Fetch pieces from one web seed until it fails or the download finishes.
///
/// Both web-seed styles share this claim/verify loop; they differ only in
/// `fetch`, which builds the request(s) and hands the data to
/// [`accept_piece`].
pub(super) fn download_from_web_seed<F>(label: &str, shared: Arc<Shared>, fetch: F)
where
    F: Fn(u32, &Shared) -> Result<(), String>,
{
    loop {
        if shared.finished.load(Ordering::Relaxed) {
            break;
        }
        let piece = match claim_piece(&shared, None, None, None) {
            Claim::Piece(piece) => piece,
            Claim::Done => break,
        };
        if shared.have.lock().unwrap().get(piece as usize) {
            continue;
        }
        if let Err(error) = fetch(piece, &shared) {
            shared.requeue(piece);
            ui::message(&format!("  {label}: {error}"));
            break;
        }
    }
}

/// Verify a fetched piece against its hash and write it to disk.
///
/// A web seed cannot prove a piece the way a peer can with a Merkle hash
/// exchange, so a piece with no immediate hash is only accepted when the
/// final root check will still run (never with a BEP 53 selection, which
/// disables those checks).
pub(super) fn accept_piece(piece: u32, data: &[u8], shared: &Shared) -> Result<(), String> {
    if !shared.has_immediate_hash(piece) && !shared.defers_root_check() {
        return Err("piece has no hash that can verify it".to_string());
    }
    if !shared.verify_piece(piece, data) {
        return Err("piece hash mismatch".to_string());
    }
    shared
        .complete_piece(piece, data)
        .map_err(|error| error.to_string())
}

/// Fetch one piece with a byte-range request from a GetRight-style web seed
/// (BEP 19) that serves a single file.
pub(super) fn fetch_piece_from_web_seed(
    url: &str,
    piece: u32,
    shared: &Shared,
) -> Result<(), String> {
    let start = piece as u64 * shared.piece_length;
    let mut buffer = vec![0u8; shared.piece_len(piece) as usize];
    fetch_range(url, start, &mut buffer).map_err(|error| format!("{url}: {error}"))?;
    accept_piece(piece, &buffer, shared)
}

/// Fetch a piece that may span several files (BEP 19 multi-file torrents).
///
/// One byte-range request is issued per file segment and the replies are
/// stitched into the piece buffer; padding gaps stay zero.
pub(super) fn fetch_piece_from_web_seed_files(
    files: &[WebSeedFile],
    piece: u32,
    shared: &Shared,
) -> Result<(), String> {
    let start = piece as u64 * shared.piece_length;
    let length = shared.piece_len(piece);
    let segments = piece_segments(files, start, length);
    if segments.is_empty() {
        return Err("piece is not served by this web seed".to_string());
    }
    let mut buffer = vec![0u8; length as usize];
    for segment in segments {
        let Some(file) = files.get(segment.file) else {
            continue;
        };
        let range = segment.piece_offset as usize
            ..(segment.piece_offset.saturating_add(segment.length)) as usize;
        let Some(destination) = buffer.get_mut(range) else {
            return Err("piece segment is out of range".to_string());
        };
        fetch_range(&file.url, segment.file_offset, destination)
            .map_err(|error| format!("{}: {error}", file.url))?;
    }
    accept_piece(piece, &buffer, shared)
}

/// Percent-encode one byte for a URL query value.
///
/// Alphanumerics and the RFC 3986 unreserved marks stay literal, matching the
/// BEP 17 examples; every other byte becomes `%XX`.
pub(super) fn percent_encode_byte(byte: u8, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
        out.push(byte as char);
    } else {
        out.push('%');
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
}

/// Hoffman-style (BEP 17) URL for one piece:
/// `<url>?info_hash=<hash>&piece=<index>`.
///
/// The info hash is the raw 20-byte value, percent-encoded. Any query string
/// already present on the seed URL is preserved.
pub(super) fn http_seed_piece_url(url: &str, info_hash: &[u8; 20], piece: u32) -> String {
    let mut result = String::with_capacity(url.len() + 64);
    result.push_str(url);
    result.push(if url.contains('?') { '&' } else { '?' });
    result.push_str("info_hash=");
    for &byte in info_hash {
        percent_encode_byte(byte, &mut result);
    }
    result.push_str("&piece=");
    result.push_str(&piece.to_string());
    result
}

/// Fetch one piece from a Hoffman-style HTTP seed (BEP 17).
///
/// The seed maps the info hash and piece index to the piece's bytes itself, so
/// the whole piece is requested without ranges. Because the index covers the
/// torrent's concatenated stream, multi-file torrents need no file mapping.
pub(super) fn fetch_piece_from_http_seed(
    url: &str,
    piece: u32,
    shared: &Shared,
) -> Result<(), String> {
    let piece_url = http_seed_piece_url(url, &shared.info_hash, piece);
    let response = worker_agent()
        .get(&piece_url)
        .timeout(Duration::from_secs(30))
        .call()
        .map_err(|error| error.to_string())?;
    let status = response.status();
    if status != 200 {
        return Err(format!("HTTP {status}"));
    }
    let mut buffer = vec![0u8; shared.piece_len(piece) as usize];
    response
        .into_reader()
        .read_exact(&mut buffer)
        .map_err(|error| error.to_string())?;
    accept_piece(piece, &buffer, shared)
}
