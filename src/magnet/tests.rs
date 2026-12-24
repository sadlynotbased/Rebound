use super::*;

const HEX: &str = "0123456789abcdef0123456789abcdef01234567";

#[test]
fn parses_hex_hash() {
    let magnet = parse(&format!(
        "magnet:?xt=urn:btih:{HEX}&dn=Some+Name&tr=udp%3A%2F%2Ftracker.example%3A6969"
    ))
    .unwrap();
    assert_eq!(util::hex_encode(&magnet.info_hash), HEX);
    assert_eq!(magnet.display_name.as_deref(), Some("Some Name"));
    assert_eq!(magnet.trackers, vec!["udp://tracker.example:6969"]);
}

#[test]
fn parses_base32_hash() {
    // base32 of 0x01..0x14 style bytes; compare against the hex decode.
    let raw = [0u8; 20];
    let hex = util::hex_encode(&raw);
    let base32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let magnet = parse(&format!("magnet:?xt=urn:btih:{base32}")).unwrap();
    assert_eq!(util::hex_encode(&magnet.info_hash), hex);
}

fn v2_multihash_hex(hash: &[u8; 32]) -> String {
    let mut multihash = vec![0x12, 0x20];
    multihash.extend_from_slice(hash);
    util::hex_encode(&multihash)
}

#[test]
fn parses_btmh_multihash() {
    let hash = [0x5au8; 32];
    let encoded = v2_multihash_hex(&hash);
    let magnet = parse(&format!("magnet:?xt=urn:btmh:{encoded}")).unwrap();
    assert_eq!(magnet.info_hash_v2, Some(hash));
    let mut truncated = [0u8; 20];
    truncated.copy_from_slice(&hash[..20]);
    assert_eq!(magnet.info_hash, truncated);
    assert_eq!(
        magnet.info_hash_v2_hex().as_deref(),
        Some(util::hex_encode(&hash).as_str())
    );
}

#[test]
fn keeps_btih_when_both_hashes_are_present() {
    let hash = [0x5au8; 32];
    let encoded = v2_multihash_hex(&hash);
    let magnet = parse(&format!("magnet:?xt=urn:btih:{HEX}&xt=urn:btmh:{encoded}")).unwrap();
    assert_eq!(util::hex_encode(&magnet.info_hash), HEX);
    assert_eq!(magnet.info_hash_v2, Some(hash));
}

#[test]
fn rejects_a_malformed_btmh() {
    assert!(matches!(
        parse("magnet:?xt=urn:btmh:1220ff"),
        Err(MagnetError::InvalidV2InfoHash(_))
    ));
}

#[test]
fn rejects_bad_links() {
    assert_eq!(parse("http://example.com"), Err(MagnetError::NotAMagnet));
    assert_eq!(parse("magnet:?dn=name"), Err(MagnetError::MissingInfoHash));
    assert_eq!(
        parse("magnet:?xt=urn:sha1:abc"),
        Err(MagnetError::MissingInfoHash)
    );
    assert!(matches!(
        parse("magnet:?xt=urn:btih:zz"),
        Err(MagnetError::InvalidInfoHash(_))
    ));
}

#[test]
fn hash_must_be_twenty_bytes() {
    assert!(matches!(
        parse("magnet:?xt=urn:btih:0000"),
        Err(MagnetError::InvalidInfoHash(_))
    ));
}

#[test]
fn parses_select_only_ranges() {
    let magnet = parse(&format!("magnet:?xt=urn:btih:{HEX}&so=0,2-4")).unwrap();
    assert_eq!(magnet.select_only, Some(vec![0, 2, 3, 4]));
}

#[test]
fn accumulates_web_seeds() {
    let magnet = parse(&format!(
        "magnet:?xt=urn:btih:{HEX}\
         &ws=http%3A%2F%2Fone.example%2Ffile\
         &ws=https%3A%2F%2Ftwo.example%2Ffile"
    ))
    .unwrap();
    assert_eq!(
        magnet.web_seeds,
        vec!["http://one.example/file", "https://two.example/file"]
    );
}

#[test]
fn ignores_malformed_select_only_items() {
    let magnet = parse(&format!("magnet:?xt=urn:btih:{HEX}&so=abc,-1,3-1,2-,4,2-3")).unwrap();
    assert_eq!(magnet.select_only, Some(vec![2, 3, 4]));
}

#[test]
fn select_only_ranges_are_capped() {
    // This used to try to materialize usize::MAX entries.
    let magnet = parse(&format!("magnet:?xt=urn:btih:{HEX}&so=0-{}", usize::MAX)).unwrap();
    let selection = magnet.select_only.unwrap();
    assert_eq!(selection.len(), MAX_SELECT_ONLY);
    assert_eq!(selection.first(), Some(&0));
    assert_eq!(selection.last(), Some(&(MAX_SELECT_ONLY - 1)));
}

#[test]
fn select_only_is_percent_decoded() {
    let magnet = parse(&format!("magnet:?xt=urn:btih:{HEX}&so=0%2C2-4")).unwrap();
    assert_eq!(magnet.select_only, Some(vec![0, 2, 3, 4]));
}

#[test]
fn a_fragment_is_not_part_of_the_last_parameter() {
    let magnet = parse(&format!(
        "magnet:?xt=urn:btih:{HEX}&so=0-2#fragment&tr=http%3A%2F%2Fevil.example"
    ))
    .unwrap();
    assert_eq!(magnet.select_only, Some(vec![0, 1, 2]));
    assert!(magnet.trackers.is_empty());
}

#[test]
fn recognizes_the_magnet_scheme_case_insensitively() {
    assert!(is_magnet("magnet:?xt=urn:btih:00"));
    assert!(is_magnet("  MAGNET:?xt=urn:btih:00"));
    assert!(!is_magnet("http://example.com/x.torrent"));
    assert!(!is_magnet("magnet"));
}
