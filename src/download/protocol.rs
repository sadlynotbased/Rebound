use super::*;

/// Our extension handshake (BEP 10), with BEP 21's `upload_only` flag added
/// when we are a partial seed.
///
/// `upload_only: 1` tells peers we are not interested in downloading anything.
/// A private torrent (BEP 27) does not advertise PEX, so peers never offer us
/// peer lists either.
pub(super) fn extension_handshake(upload_only: bool, private: bool) -> Vec<u8> {
    let encoded = extension::encode_handshake(None);
    let Ok(bencode::Value::Dict(mut fields)) = bencode::decode(&encoded) else {
        return encoded;
    };
    if private {
        if let Some(bencode::Value::Dict(map)) = fields.get_mut(b"m".as_slice()) {
            map.remove(extension::UT_PEX.as_bytes());
        }
    }
    if upload_only {
        fields.insert(b"upload_only".to_vec(), bencode::Value::Int(1));
    }
    bencode::encode_to_vec(&bencode::Value::Dict(fields))
}

/// Whether a peer's extension handshake marked it as not downloading.
///
/// BEP 21 defines `upload_only` as `1`; any non-zero value is accepted since
/// the field is a flag.
pub(super) fn peer_upload_only(payload: &[u8]) -> bool {
    bencode::decode(payload)
        .ok()
        .and_then(|value| value.get("upload_only").and_then(bencode::Value::as_int))
        .map(|flag| flag != 0)
        .unwrap_or(false)
}

/// Query parameters of a BEP 21 paused announce.
pub(super) fn paused_query(request: &AnnounceRequest) -> String {
    format!(
        "info_hash={}&peer_id={}&port={}&uploaded={}&downloaded={}&left={}&compact=1&event=paused&key={}",
        util::percent_encode(&request.info_hash),
        util::percent_encode(&request.peer_id),
        request.port,
        request.uploaded,
        request.downloaded,
        request.left,
        request.key(),
    )
}

/// Tell an HTTP(S) tracker that we are a partial seed (BEP 21).
///
/// The tracker module has no `paused` event yet, so the query is built here.
/// UDP trackers have no paused event and are skipped by the caller. The reply
/// carries nothing we need, so it is ignored.
pub(super) fn announce_paused(
    url: &str,
    request: &AnnounceRequest,
) -> Result<(), tracker::TrackerError> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| tracker::TrackerError::InvalidUrl(url.to_string()))?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(tracker::TrackerError::Unsupported(format!(
            "paused announce over '{scheme}'"
        )));
    }
    let separator = if rest.contains('?') { '&' } else { '?' };
    let target = format!("{scheme}://{rest}{separator}{}", paused_query(request));
    ureq::get(&target)
        .set("User-Agent", "Rebound/0.1")
        .timeout(Duration::from_secs(15))
        .call()
        .map_err(|error| {
            tracker::TrackerError::Io(io::Error::other(format!("paused announce failed: {error}")))
        })?;
    Ok(())
}

/// Tell every HTTP(S) tracker that we are a partial seed (BEP 21).
///
/// The announce reports the bytes still missing, so the tracker keeps us in
/// the `incomplete` count, and `event=paused` marks us as not downloading.
/// UDP trackers have no paused event, so they are reported as unsupported.
pub(super) fn announce_partial_seed(
    trackers: &[String],
    shared: &Shared,
    peer_id: &[u8; 20],
    port: u16,
    downloaded: u64,
) {
    if trackers.is_empty() {
        return;
    }
    let request = AnnounceRequest {
        info_hash: shared.info_hash,
        peer_id: *peer_id,
        port,
        uploaded: 0,
        downloaded,
        left: shared.total_length.saturating_sub(shared.have_bytes()),
        // Ignored: `announce_paused` always sends `event=paused`.
        event: Event::None,
    };
    for url in trackers {
        if let Err(error) = announce_paused(url, &request) {
            ui::message(&format!("  {url}: {error}"));
        }
    }
}
