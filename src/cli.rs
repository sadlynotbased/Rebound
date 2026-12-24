//! Command-line parsing for the `reb` binary.

use std::path::PathBuf;

pub const USAGE: &str = concat!(
    "reb ",
    env!("CARGO_PKG_VERSION"),
    "\n",
    "A high-performance BitTorrent client in Rust.\n",
    "\n",
    "USAGE:\n",
    "    reb pull <magnet link | torrent file> [-o <path>] [--local-data <dir>]...\n",
    "    reb update <torrent file> [-o <path>]\n",
    "    reb rss <feed url> [-o <path>]\n",
    "    reb meta <magnet link | torrent file>\n",
    "\n",
    "COMMANDS:\n",
    "    pull    Download a torrent from a magnet link or .torrent file\n",
    "    update  Download the newest torrent advertised by a BEP 39 update feed\n",
    "    rss     List a BEP 36 torrent RSS feed, or with -o download its newest torrent\n",
    "    meta    Show all metadata of a magnet link or .torrent file\n",
    "\n",
    "OPTIONS:\n",
    "    -o, --output <path>    Output file (single-file torrents) or directory\n",
    "        --local-data <dir> Re-use files already present in <dir> (repeatable)\n",
    "        --no-dht           Do not use the DHT (trackers only)\n",
    "        --seed             Keep seeding after the download completes\n",
    "        --super-seed       Seed with BEP 16 superseeding (implies --seed)\n",
    "    -h, --help             Print help\n",
    "    -V, --version          Print version\n",
);

#[derive(Debug, PartialEq, Eq)]
pub struct PullArgs {
    pub source: String,
    pub output: Option<PathBuf>,
    /// Directories scanned for files the torrent can re-use (BEP 38).
    pub local_data: Vec<PathBuf>,
    pub no_dht: bool,
    pub seed: bool,
    pub super_seed: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct UpdateArgs {
    pub torrent: String,
    pub output: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RssArgs {
    pub feed: String,
    pub output: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MetaArgs {
    pub source: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Pull(PullArgs),
    Update(UpdateArgs),
    Rss(RssArgs),
    Meta(MetaArgs),
    Help,
    Version,
}

/// Parse arguments (without the program name).
pub fn parse(args: &[String]) -> Result<Command, String> {
    let Some(first) = args.first() else {
        return Ok(Command::Help);
    };
    match first.as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "-V" | "--version" | "version" => Ok(Command::Version),
        "pull" => parse_pull(&args[1..]),
        "update" => parse_update(&args[1..]),
        "rss" => parse_rss(&args[1..]),
        "meta" => parse_meta(&args[1..]),
        other => Err(format!("unknown command '{other}' (try 'reb --help')")),
    }
}

fn parse_pull(args: &[String]) -> Result<Command, String> {
    let mut source = None;
    let mut output = None;
    let mut local_data = Vec::new();
    let mut no_dht = false;
    let mut seed = false;
    let mut super_seed = false;
    let mut options_done = false;
    let mut index = 0;
    while index < args.len() {
        let argument = &args[index];
        if !options_done {
            match argument.as_str() {
                "--" => {
                    options_done = true;
                    index += 1;
                    continue;
                }
                "-h" | "--help" => return Ok(Command::Help),
                "--no-dht" => no_dht = true,
                "--seed" => seed = true,
                "--super-seed" => super_seed = true,
                "-o" | "--output" => {
                    index += 1;
                    output = Some(PathBuf::from(option_value(args, index, "-o/--output")?));
                }
                _ if argument.starts_with("--output=") => {
                    output = Some(PathBuf::from(&argument["--output=".len()..]));
                }
                "--local-data" => {
                    index += 1;
                    local_data.push(PathBuf::from(option_value(args, index, "--local-data")?));
                }
                _ if argument.starts_with("--local-data=") => {
                    local_data.push(PathBuf::from(&argument["--local-data=".len()..]));
                }
                _ if argument.starts_with('-') => {
                    return Err(format!("unknown option '{argument}'"));
                }
                _ => {
                    if source.is_some() {
                        return Err(format!("unexpected argument '{argument}'"));
                    }
                    source = Some(argument.clone());
                }
            }
        } else if source.is_none() {
            source = Some(argument.clone());
        } else {
            return Err(format!("unexpected argument '{argument}'"));
        }
        index += 1;
    }
    let source = source.ok_or("missing magnet link or torrent file (try 'reb --help')")?;
    Ok(Command::Pull(PullArgs {
        source,
        output,
        local_data,
        no_dht,
        seed,
        super_seed,
    }))
}

/// The value of an option at `index`, rejecting a following option.
fn option_value<'a>(args: &'a [String], index: usize, option: &str) -> Result<&'a str, String> {
    let value = args
        .get(index)
        .ok_or_else(|| format!("missing value for {option}"))?;
    if value.starts_with('-') {
        return Err(format!("missing value for {option}"));
    }
    Ok(value)
}

/// Parse `update <torrent file> [-o <path>]`.
fn parse_update(args: &[String]) -> Result<Command, String> {
    let mut torrent = None;
    let mut output = None;
    let mut options_done = false;
    let mut index = 0;
    while index < args.len() {
        let argument = &args[index];
        if !options_done {
            match argument.as_str() {
                "--" => {
                    options_done = true;
                    index += 1;
                    continue;
                }
                "-h" | "--help" => return Ok(Command::Help),
                "-o" | "--output" => {
                    index += 1;
                    output = Some(PathBuf::from(option_value(args, index, "-o/--output")?));
                }
                _ if argument.starts_with("--output=") => {
                    output = Some(PathBuf::from(&argument["--output=".len()..]));
                }
                _ if argument.starts_with('-') => {
                    return Err(format!("unknown option '{argument}'"));
                }
                _ => {
                    if torrent.is_some() {
                        return Err(format!("unexpected argument '{argument}'"));
                    }
                    torrent = Some(argument.clone());
                }
            }
        } else if torrent.is_none() {
            torrent = Some(argument.clone());
        } else {
            return Err(format!("unexpected argument '{argument}'"));
        }
        index += 1;
    }
    let torrent = torrent.ok_or("missing torrent file (try 'reb --help')")?;
    Ok(Command::Update(UpdateArgs { torrent, output }))
}

/// Parse `rss <feed url> [-o <path>]`.
fn parse_rss(args: &[String]) -> Result<Command, String> {
    let mut feed = None;
    let mut output = None;
    let mut options_done = false;
    let mut index = 0;
    while index < args.len() {
        let argument = &args[index];
        if !options_done {
            match argument.as_str() {
                "--" => {
                    options_done = true;
                    index += 1;
                    continue;
                }
                "-h" | "--help" => return Ok(Command::Help),
                "-o" | "--output" => {
                    index += 1;
                    output = Some(PathBuf::from(option_value(args, index, "-o/--output")?));
                }
                _ if argument.starts_with("--output=") => {
                    output = Some(PathBuf::from(&argument["--output=".len()..]));
                }
                _ if argument.starts_with('-') => {
                    return Err(format!("unknown option '{argument}'"));
                }
                _ => {
                    if feed.is_some() {
                        return Err(format!("unexpected argument '{argument}'"));
                    }
                    feed = Some(argument.clone());
                }
            }
        } else if feed.is_none() {
            feed = Some(argument.clone());
        } else {
            return Err(format!("unexpected argument '{argument}'"));
        }
        index += 1;
    }
    let feed = feed.ok_or("missing feed URL (try 'reb --help')")?;
    Ok(Command::Rss(RssArgs { feed, output }))
}

fn parse_meta(args: &[String]) -> Result<Command, String> {
    let mut source = None;
    let mut options_done = false;
    for argument in args {
        if !options_done {
            match argument.as_str() {
                "--" => {
                    options_done = true;
                    continue;
                }
                "-h" | "--help" => return Ok(Command::Help),
                _ if argument.starts_with('-') => {
                    return Err(format!("unknown option '{argument}'"));
                }
                _ => {}
            }
        }
        if source.is_some() {
            return Err(format!("unexpected argument '{argument}'"));
        }
        source = Some(argument.clone());
    }
    let source = source.ok_or("missing magnet link or torrent file (try 'reb --help')")?;
    Ok(Command::Meta(MetaArgs { source }))
}

#[cfg(test)]
mod tests;
