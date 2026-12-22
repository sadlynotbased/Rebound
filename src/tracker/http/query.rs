//! Building announce and scrape requests for HTTP(S) trackers.

use crate::tracker::{
    local_ipv6, obfuscation, scrape_url, split_host_port, AnnounceRequest, AnnounceResponse,
    ScrapeStats, TrackerError,
};
use crate::util;
use std::collections::BTreeMap;
use std::net::Ipv6Addr;

use super::fetch::{fetch_http, fetch_https};

pub(super) struct Url {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) host_header: String,
    pub(super) path: String,
}

impl Url {
    pub(super) fn parse(rest: &str) -> Result<Self, TrackerError> {
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return Err(TrackerError::InvalidUrl(rest.to_string()));
        }
        let (host, port) = split_host_port(authority, 80)?;
        let host_header = authority
            .rsplit('@')
            .next()
            .unwrap_or(authority)
            .to_string();
        Ok(Url {
            host,
            port,
            host_header,
            path: path.to_string(),
        })
    }
}

pub fn announce(url: &str, request: &AnnounceRequest) -> Result<AnnounceResponse, TrackerError> {
    announce_inner(url, request, false)
}

/// Announce using BEP 8 tracker peer obfuscation.
///
/// `sha_ih` replaces `info_hash`, the port is obscured, and peer lists in the
/// response are decoded with the mask derived from the info hash (and the
/// tracker's `iv`, when present).
pub fn announce_obfuscated(
    url: &str,
    request: &AnnounceRequest,
) -> Result<AnnounceResponse, TrackerError> {
    announce_inner(url, request, true)
}

fn announce_inner(
    url: &str,
    request: &AnnounceRequest,
    obfuscate: bool,
) -> Result<AnnounceResponse, TrackerError> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| TrackerError::InvalidUrl(url.to_string()))?;
    let parsed = Url::parse(rest)?;

    let ipv6 = local_ipv6(&parsed.host, parsed.port);
    let path = announce_path(&parsed, request, ipv6, obfuscate);

    let body = if scheme.eq_ignore_ascii_case("https") {
        fetch_https(&parsed, &path)?
    } else {
        fetch_http(&parsed, &path)?
    };
    super::parse::parse_tracker_body_with(&body, obfuscate.then_some(&request.info_hash))
}

/// Build the announce request path, keeping any query the tracker URL has.
fn announce_path(
    parsed: &Url,
    request: &AnnounceRequest,
    ipv6: Option<Ipv6Addr>,
    obfuscate: bool,
) -> String {
    let mut path = parsed.path.clone();
    let mut separator = if path.contains('?') { '&' } else { '?' };
    for param in announce_params_with(request, ipv6, obfuscate) {
        path.push(separator);
        path.push_str(&param);
        separator = '&';
    }
    path
}

/// The query parameters of an ordinary announce.
#[cfg(test)]
pub(super) fn announce_params(request: &AnnounceRequest, ipv6: Option<Ipv6Addr>) -> Vec<String> {
    announce_params_with(request, ipv6, false)
}

/// The query parameters of an announce (BEP 3, plus BEP 7 `key`/`ipv6`).
///
/// With `obfuscate` set this follows BEP 8: `sha_ih` replaces `info_hash`
/// and the port is obscured. Peers must never send both hashes, so exactly
/// one of them is included. Address parameters we do know are still sent;
/// `ip` is omitted because the client does not know its external address.
pub(super) fn announce_params_with(
    request: &AnnounceRequest,
    ipv6: Option<Ipv6Addr>,
    obfuscate: bool,
) -> Vec<String> {
    let (hash, port) = if obfuscate {
        (
            format!("sha_ih={}", util::percent_encode(&request.sha_ih())),
            obfuscation::obscure_port(&request.info_hash, request.port),
        )
    } else {
        (
            format!("info_hash={}", util::percent_encode(&request.info_hash)),
            request.port,
        )
    };
    let mut params = vec![
        hash,
        format!("peer_id={}", util::percent_encode(&request.peer_id)),
        format!("port={port}"),
        format!("uploaded={}", request.uploaded),
        format!("downloaded={}", request.downloaded),
        format!("left={}", request.left),
        "compact=1".to_string(),
        format!("key={}", request.key()),
    ];
    if let Some(event) = request.event.as_str() {
        params.push(format!("event={event}"));
    }
    // BEP 7 defines `ipv6` as a second address family for the client. It is
    // optional, so leave it out when no usable local IPv6 address is known.
    if let Some(ipv6) = ipv6 {
        params.push(format!("ipv6={ipv6}"));
    }
    params
}

/// Scrape one or more swarms from an HTTP(S) tracker (BEP 48).
pub fn scrape(
    url: &str,
    info_hashes: &[[u8; 20]],
) -> Result<BTreeMap<[u8; 20], ScrapeStats>, TrackerError> {
    let scrape_url = scrape_url(url)?;
    let (scheme, rest) = scrape_url
        .split_once("://")
        .ok_or_else(|| TrackerError::InvalidUrl(scrape_url.clone()))?;
    let parsed = Url::parse(rest)?;

    let mut path = parsed.path.clone();
    let mut separator = if path.contains('?') { '&' } else { '?' };
    for info_hash in info_hashes {
        path.push(separator);
        path.push_str("info_hash=");
        path.push_str(&util::percent_encode(info_hash));
        separator = '&';
    }

    let body = if scheme.eq_ignore_ascii_case("https") {
        fetch_https(&parsed, &path)?
    } else {
        fetch_http(&parsed, &path)?
    };
    super::parse::parse_scrape_body(&body)
}
