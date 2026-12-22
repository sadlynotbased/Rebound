//! Inspect the metadata of a magnet link or a `.torrent` file.

use crate::magnet::Magnet;
use crate::metadata;
use crate::torrent::TorrentFile;
use crate::util;

/// What `meta` was pointed at.
pub enum Source {
    Magnet(Magnet),
    Torrent(TorrentFile),
}

/// Load a magnet URI or a `.torrent` file path.
pub fn load(input: &str) -> Result<Source, String> {
    if input.trim_start().starts_with("magnet:") {
        crate::magnet::parse(input)
            .map(Source::Magnet)
            .map_err(|error| error.to_string())
    } else {
        let data =
            std::fs::read(input).map_err(|error| format!("cannot read '{input}': {error}"))?;
        crate::torrent::parse(&data)
            .map(Source::Torrent)
            .map_err(|error| error.to_string())
    }
}

/// A readable report of everything we know about the source.
pub fn describe(source: &Source) -> String {
    match source {
        Source::Magnet(magnet) => describe_magnet(magnet),
        Source::Torrent(torrent) => describe_torrent(torrent),
    }
}

pub fn describe_magnet(magnet: &Magnet) -> String {
    let mut out = String::from("Magnet link\n");
    field(
        &mut out,
        "info hash (v1)",
        &util::hex_encode(&magnet.info_hash),
    );
    if let Some(hash) = magnet.info_hash_v2 {
        field(&mut out, "info hash (v2)", &util::hex_encode(&hash));
    }
    if let Some(name) = &magnet.display_name {
        field(&mut out, "name", name);
    }
    if let Some(selection) = &magnet.select_only {
        let indices: Vec<String> = selection.iter().map(usize::to_string).collect();
        field(&mut out, "select only", &indices.join(", "));
    }
    list(&mut out, "trackers", &magnet.trackers);
    list(&mut out, "web seeds", &magnet.web_seeds);
    list(&mut out, "exact sources", &magnet.exact_sources);
    list(&mut out, "acceptable sources", &magnet.acceptable_sources);
    out
}

pub fn describe_torrent(torrent: &TorrentFile) -> String {
    let mut out = String::from("Torrent file\n");
    field(&mut out, "name", &torrent.name);
    field(
        &mut out,
        "info hash (v1)",
        &util::hex_encode(&torrent.info_hash),
    );
    if let Some(hash) = torrent.info_hash_v2 {
        field(&mut out, "info hash (v2)", &util::hex_encode(&hash));
    }
    if let Some(version) = torrent.meta_version {
        field(&mut out, "meta version", &version.to_string());
    }

    match metadata::parse_info(&torrent.info) {
        Ok(info) => {
            field(&mut out, "private", if info.private { "yes" } else { "no" });
            field(
                &mut out,
                "piece length",
                &format!("{} bytes", info.piece_length),
            );
            field(&mut out, "pieces", &info.pieces.len().to_string());
            field(
                &mut out,
                "total size",
                &format!(
                    "{} bytes ({})",
                    info.total_length,
                    human_size(info.total_length)
                ),
            );
            out.push_str("  files:\n");
            for file in &info.files {
                out.push_str(&format!(
                    "    - {} ({} bytes{})\n",
                    file.path.display(),
                    file.length,
                    if file.padding { ", padding" } else { "" }
                ));
            }
        }
        Err(error) => field(&mut out, "info", &format!("could not parse: {error}")),
    }

    list(&mut out, "trackers", &torrent.announce);
    list(&mut out, "web seeds", &torrent.web_seeds);
    list(&mut out, "http seeds", &torrent.http_seeds);
    list(&mut out, "collections", &torrent.collections);
    if !torrent.similar.is_empty() {
        let hashes: Vec<String> = torrent
            .similar
            .iter()
            .map(|hash| util::hex_encode(hash))
            .collect();
        list(&mut out, "similar", &hashes);
    }
    if let Some(signature) = &torrent.signature {
        field(
            &mut out,
            "signature",
            if signature.verified {
                "verified"
            } else {
                "present, not verified"
            },
        );
    }
    if !torrent.piece_layers.is_empty() || !torrent.piece_layers_v2.is_empty() {
        field(
            &mut out,
            "piece layers",
            &format!(
                "{} v1, {} v2",
                torrent.piece_layers.len(),
                torrent.piece_layers_v2.len()
            ),
        );
    }
    out
}

fn field(out: &mut String, label: &str, value: &str) {
    out.push_str(&format!("  {label:<20} {value}\n"));
}

fn list(out: &mut String, label: &str, values: &[String]) {
    if values.is_empty() {
        return;
    }
    out.push_str(&format!("  {label}:\n"));
    for value in values {
        out.push_str(&format!("    - {value}\n"));
    }
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["bytes", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} bytes")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests;
