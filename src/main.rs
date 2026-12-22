//! The `reb` command-line entry point.

use rebound::cli::{self, Command};
use rebound::download::{self, Options};
use rebound::feed;
use rebound::magnet;
use rebound::meta;
use rebound::torrent;
use std::path::PathBuf;
use std::process::ExitCode;

/// Maximum feed response size; a torrent response is a few MiB at most.
const FEED_LIMIT: usize = 8 * 1024 * 1024;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("reb: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    match cli::parse(args)? {
        Command::Help => {
            print!("{}", cli::USAGE);
            Ok(())
        }
        Command::Version => {
            println!("reb {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Pull(pull) => {
            let options = Options {
                output: pull.output,
                enable_dht: !pull.no_dht,
                // Superseeding is a seeding mode, so it keeps us running.
                seed: pull.seed || pull.super_seed,
                super_seed: pull.super_seed,
                ..Options::default()
            };
            if pull.source.trim_start().starts_with("magnet:") {
                if !pull.local_data.is_empty() {
                    eprintln!(
                        "local data matching needs a .torrent file; ignoring --local-data for a magnet"
                    );
                }
                let magnet = magnet::parse(&pull.source).map_err(|error| error.to_string())?;
                download::run(&magnet, &options).map_err(|error| error.to_string())
            } else {
                let data = std::fs::read(&pull.source)
                    .map_err(|error| format!("cannot read '{}': {error}", pull.source))?;
                let torrent = torrent::parse(&data).map_err(|error| error.to_string())?;
                download::run_torrent(&torrent, &options, &pull.local_data)
                    .map_err(|error| error.to_string())
            }
        }
        Command::Update(update) => {
            let options = Options {
                output: update.output,
                ..Options::default()
            };
            let data = std::fs::read(&update.torrent)
                .map_err(|error| format!("cannot read '{}': {error}", update.torrent))?;
            let torrent = torrent::parse(&data).map_err(|error| error.to_string())?;
            let url = feed::feed_url(&torrent)
                .ok_or_else(|| format!("'{}' has no BEP 39 update-url", update.torrent))?;
            let entries = feed::fetch_update(&url, &torrent.info_hash, FEED_LIMIT)
                .map_err(|error| error.to_string())?;
            match feed::latest_torrent(&entries) {
                Some(entry) => {
                    let bytes = entry
                        .torrent
                        .as_deref()
                        .ok_or("the newest update entry has no torrent")?;
                    let updated = torrent::parse(bytes).map_err(|error| error.to_string())?;
                    download::run_torrent(&updated, &options, &[])
                        .map_err(|error| error.to_string())
                }
                None => {
                    println!(
                        "No torrent in the update feed for '{}'; nothing to download.",
                        torrent.name
                    );
                    Ok(())
                }
            }
        }
        Command::Rss(rss) => run_rss(rss),
        Command::Meta(arguments) => {
            let source = meta::load(&arguments.source)?;
            print!("{}", meta::describe(&source));
            Ok(())
        }
    }
}

/// List a BEP 36 feed, or download its newest torrent when `-o` is given.
fn run_rss(rss: cli::RssArgs) -> Result<(), String> {
    let entries =
        feed::fetch_torrent_feed(&rss.feed, FEED_LIMIT).map_err(|error| error.to_string())?;
    match rss.output {
        Some(output) => download_newest(&entries, output),
        None => {
            print_torrent_feed(&entries);
            Ok(())
        }
    }
}

/// Print one line per entry: publication date, size, title and URL.
fn print_torrent_feed(entries: &[feed::TorrentFeedEntry]) {
    if entries.is_empty() {
        println!("No torrent entries in the feed.");
        return;
    }
    for entry in entries {
        println!(
            "{}\t{}\t{}\t{}",
            entry.published.as_deref().unwrap_or("-"),
            entry
                .length
                .map(human_size)
                .unwrap_or_else(|| "-".to_string()),
            entry.title.as_deref().unwrap_or("-"),
            entry.torrent_url,
        );
    }
}

/// Fetch the newest entry's `.torrent` and hand it to the download engine.
fn download_newest(entries: &[feed::TorrentFeedEntry], output: PathBuf) -> Result<(), String> {
    let entry = feed::latest_torrent_feed(entries).ok_or("the feed has no torrent entries")?;
    let fetched =
        feed::fetch_feed(&entry.torrent_url, FEED_LIMIT).map_err(|error| error.to_string())?;
    let bytes = fetched
        .into_iter()
        .find_map(|fetched| fetched.torrent)
        .ok_or_else(|| format!("'{}' did not return a torrent", entry.torrent_url))?;
    let torrent = torrent::parse(&bytes).map_err(|error| error.to_string())?;
    let options = Options {
        output: Some(output),
        ..Options::default()
    };
    download::run_torrent(&torrent, &options, &[]).map_err(|error| error.to_string())
}

/// Format a byte count with binary units.
fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}
