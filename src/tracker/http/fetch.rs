//! Transport for HTTP(S) tracker requests.

use crate::tracker::{connect, TrackerError};
use std::io::{self, Read, Write};
use std::time::Duration;

use super::query::Url;

const MAX_RESPONSE: usize = 2 * 1024 * 1024;

pub(super) fn fetch_http(parsed: &Url, path: &str) -> Result<Vec<u8>, TrackerError> {
    let mut stream = connect(&parsed.host, parsed.port, Duration::from_secs(10))?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;

    let http_request = format!(
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: Rebound/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        host = parsed.host_header,
    );
    stream.write_all(http_request.as_bytes())?;

    let mut raw = Vec::new();
    stream.take(MAX_RESPONSE as u64).read_to_end(&mut raw)?;
    parse_http_response(&raw)
}

pub(super) fn fetch_https(parsed: &Url, path: &str) -> Result<Vec<u8>, TrackerError> {
    let url = format!("https://{}{path}", parsed.host_header);
    let response = ureq::get(&url)
        .set("User-Agent", "Rebound/0.1")
        .timeout(Duration::from_secs(30))
        .call()
        .map_err(|error| {
            TrackerError::Io(io::Error::other(format!(
                "HTTPS tracker request failed: {error}"
            )))
        })?;
    let mut body = Vec::new();
    response
        .into_reader()
        .take(MAX_RESPONSE as u64)
        .read_to_end(&mut body)?;
    Ok(body)
}

pub(super) fn parse_http_response(raw: &[u8]) -> Result<Vec<u8>, TrackerError> {
    let header_end = find(raw, b"\r\n\r\n")
        .ok_or_else(|| TrackerError::Malformed("truncated HTTP response".to_string()))?;
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .ok_or_else(|| TrackerError::Malformed("missing HTTP status line".to_string()))?;
    let code: u16 = status
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| TrackerError::Malformed(format!("bad HTTP status line: {status}")))?;
    if code != 200 {
        return Err(TrackerError::Malformed(format!(
            "tracker returned HTTP {code}"
        )));
    }

    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.trim().eq_ignore_ascii_case("chunked")
            {
                chunked = true;
            }
        }
    }

    let body = &raw[header_end + 4..];
    if chunked {
        decode_chunked(body)
    } else {
        Ok(body.to_vec())
    }
}

pub(super) fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, TrackerError> {
    let mut out = Vec::new();
    loop {
        let line_end = find(data, b"\r\n")
            .ok_or_else(|| TrackerError::Malformed("truncated chunked body".to_string()))?;
        let size_text = String::from_utf8_lossy(&data[..line_end]);
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| TrackerError::Malformed(format!("bad chunk size: {size_text}")))?;
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        // The chunk is `size` bytes plus a trailing CRLF; compute the total
        // with checked arithmetic so a malicious size cannot overflow.
        let end = size
            .checked_add(2)
            .ok_or_else(|| TrackerError::Malformed("chunk size overflow".to_string()))?;
        if data.len() < end {
            return Err(TrackerError::Malformed("truncated chunk".to_string()));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[end..];
    }
    Ok(out)
}

fn find(data: &[u8], needle: &[u8]) -> Option<usize> {
    data.windows(needle.len())
        .position(|window| window == needle)
}
