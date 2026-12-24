use super::*;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|value| value.to_string()).collect()
}

#[test]
fn parses_down_with_output() {
    let parsed = parse(&args(&["pull", "magnet:?xt=urn:btih:00", "-o", "out.bin"])).unwrap();
    assert_eq!(
        parsed,
        Command::Pull(PullArgs {
            source: "magnet:?xt=urn:btih:00".to_string(),
            output: Some(PathBuf::from("out.bin")),
            local_data: Vec::new(),
            no_dht: false,
            seed: false,
            super_seed: false,
        })
    );
}

#[test]
fn output_can_come_first_and_use_equals() {
    let parsed = parse(&args(&["pull", "--output=dir", "magnet:?xt=urn:btih:00"])).unwrap();
    assert_eq!(
        parsed,
        Command::Pull(PullArgs {
            source: "magnet:?xt=urn:btih:00".to_string(),
            output: Some(PathBuf::from("dir")),
            local_data: Vec::new(),
            no_dht: false,
            seed: false,
            super_seed: false,
        })
    );
}

#[test]
fn local_data_is_repeatable_and_accepts_equals() {
    let parsed = parse(&args(&[
        "pull",
        "--local-data",
        "one",
        "show.torrent",
        "--local-data=two",
    ]))
    .unwrap();
    match parsed {
        Command::Pull(pull) => {
            assert_eq!(
                pull.local_data,
                vec![PathBuf::from("one"), PathBuf::from("two")]
            );
        }
        other => panic!("unexpected command {other:?}"),
    }
}

#[test]
fn local_data_needs_a_value() {
    assert!(parse(&args(&["pull", "show.torrent", "--local-data"])).is_err());
}

#[test]
fn parses_super_seed() {
    let parsed = parse(&args(&["pull", "magnet:?xt=urn:btih:00", "--super-seed"])).unwrap();
    match parsed {
        Command::Pull(pull) => {
            assert!(pull.super_seed);
            // Superseeding alone does not imply --seed at parse time.
            assert!(!pull.seed);
        }
        other => panic!("unexpected command {other:?}"),
    }
}

#[test]
fn parses_update_with_output() {
    let parsed = parse(&args(&["update", "show.torrent", "-o", "out"])).unwrap();
    assert_eq!(
        parsed,
        Command::Update(UpdateArgs {
            torrent: "show.torrent".to_string(),
            output: Some(PathBuf::from("out")),
        })
    );
}

#[test]
fn update_output_is_optional_and_accepts_equals() {
    assert_eq!(
        parse(&args(&["update", "show.torrent"])).unwrap(),
        Command::Update(UpdateArgs {
            torrent: "show.torrent".to_string(),
            output: None,
        })
    );
    assert_eq!(
        parse(&args(&["update", "--output=dir", "show.torrent"])).unwrap(),
        Command::Update(UpdateArgs {
            torrent: "show.torrent".to_string(),
            output: Some(PathBuf::from("dir")),
        })
    );
}

#[test]
fn update_errors() {
    assert!(parse(&args(&["update"])).is_err());
    assert!(parse(&args(&["update", "a.torrent", "-o"])).is_err());
    assert!(parse(&args(&["update", "a.torrent", "--bogus"])).is_err());
    assert!(parse(&args(&["update", "a.torrent", "b.torrent"])).is_err());
    assert_eq!(parse(&args(&["update", "--help"])).unwrap(), Command::Help);
}

#[test]
fn parses_rss_with_and_without_output() {
    assert_eq!(
        parse(&args(&["rss", "http://example.com/feed.xml"])).unwrap(),
        Command::Rss(RssArgs {
            feed: "http://example.com/feed.xml".to_string(),
            output: None,
        })
    );
    assert_eq!(
        parse(&args(&["rss", "-o", "out", "http://example.com/feed.xml"])).unwrap(),
        Command::Rss(RssArgs {
            feed: "http://example.com/feed.xml".to_string(),
            output: Some(PathBuf::from("out")),
        })
    );
    assert_eq!(
        parse(&args(&[
            "rss",
            "http://example.com/feed.xml",
            "--output=dir"
        ]))
        .unwrap(),
        Command::Rss(RssArgs {
            feed: "http://example.com/feed.xml".to_string(),
            output: Some(PathBuf::from("dir")),
        })
    );
}

#[test]
fn rss_errors() {
    assert!(parse(&args(&["rss"])).is_err());
    assert!(parse(&args(&["rss", "feed", "-o"])).is_err());
    assert!(parse(&args(&["rss", "feed", "--bogus"])).is_err());
    assert!(parse(&args(&["rss", "a", "b"])).is_err());
    assert_eq!(parse(&args(&["rss", "--help"])).unwrap(), Command::Help);
}

#[test]
fn help_and_version() {
    assert_eq!(parse(&args(&[])).unwrap(), Command::Help);
    assert_eq!(parse(&args(&["--help"])).unwrap(), Command::Help);
    assert_eq!(parse(&args(&["pull", "--help"])).unwrap(), Command::Help);
    assert_eq!(parse(&args(&["-V"])).unwrap(), Command::Version);
}

#[test]
fn errors() {
    assert!(parse(&args(&["pull"])).is_err());
    assert!(parse(&args(&["pull", "magnet:x", "-o"])).is_err());
    assert!(parse(&args(&["pull", "magnet:x", "--bogus"])).is_err());
    assert!(parse(&args(&["pull", "magnet:x", "magnet:y"])).is_err());
    assert!(parse(&args(&["frobnicate"])).is_err());
}

#[test]
fn an_option_is_not_swallowed_as_another_options_value() {
    assert!(parse(&args(&["pull", "-o", "--seed", "magnet:x"])).is_err());
    assert!(parse(&args(&["pull", "magnet:x", "--local-data", "--no-dht"])).is_err());
    assert!(parse(&args(&["update", "-o", "--output=x", "a.torrent"])).is_err());
    assert!(parse(&args(&["rss", "-o", "--bogus", "feed"])).is_err());
    // The equals form still accepts a value that starts with '-'.
    assert!(parse(&args(&["pull", "--output=-dir", "magnet:x"])).is_ok());
}

#[test]
fn double_dash_ends_options() {
    let parsed = parse(&args(&["pull", "--", "-weird-name"])).unwrap();
    assert_eq!(
        parsed,
        Command::Pull(PullArgs {
            source: "-weird-name".to_string(),
            output: None,
            local_data: Vec::new(),
            no_dht: false,
            seed: false,
            super_seed: false,
        })
    );
    assert_eq!(
        parse(&args(&["meta", "--", "--help"])).unwrap(),
        Command::Meta(MetaArgs {
            source: "--help".to_string(),
        })
    );
    assert_eq!(
        parse(&args(&["rss", "--", "-feed"])).unwrap(),
        Command::Rss(RssArgs {
            feed: "-feed".to_string(),
            output: None,
        })
    );
    // After `--` an option is an ordinary (extra) argument.
    assert!(parse(&args(&["update", "--", "a.torrent", "-o"])).is_err());
    assert!(parse(&args(&["pull", "--"])).is_err());
}
