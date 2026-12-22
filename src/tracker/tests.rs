use super::*;

#[test]
fn event_encodings() {
    assert_eq!(Event::Started.as_str(), Some("started"));
    assert_eq!(Event::None.as_str(), None);
    assert_eq!(Event::Started.as_u32(), 2);
    assert_eq!(Event::Completed.as_u32(), 1);
}

#[test]
fn host_port_splitting() {
    assert_eq!(
        split_host_port("example.com", 80).unwrap(),
        ("example.com".to_string(), 80)
    );
    assert_eq!(
        split_host_port("example.com:8080", 80).unwrap(),
        ("example.com".to_string(), 8080)
    );
    assert_eq!(
        split_host_port("[::1]:9000", 80).unwrap(),
        ("::1".to_string(), 9000)
    );
    assert_eq!(
        split_host_port("[::1]", 80).unwrap(),
        ("::1".to_string(), 80)
    );
    assert_eq!(
        split_host_port("user@host:1234", 80).unwrap(),
        ("host".to_string(), 1234)
    );
}

#[test]
fn derives_scrape_url_from_announce() {
    assert_eq!(
        scrape_url("http://tracker.example/announce").unwrap(),
        "http://tracker.example/scrape"
    );
    assert_eq!(
        scrape_url("https://tracker.example/foo/announce.php?passkey=abc").unwrap(),
        "https://tracker.example/foo/scrape.php?passkey=abc"
    );
    // Only the path is touched, not a query string that mentions announce.
    assert_eq!(
        scrape_url("http://tracker.example/announce?event=announce").unwrap(),
        "http://tracker.example/scrape?event=announce"
    );
}

#[test]
fn keeps_an_already_scrape_url() {
    assert_eq!(
        scrape_url("http://tracker.example/scrape?info_hash=abc").unwrap(),
        "http://tracker.example/scrape?info_hash=abc"
    );
}

#[test]
fn rejects_urls_without_announce() {
    assert!(matches!(
        scrape_url("http://tracker.example/foo"),
        Err(TrackerError::InvalidUrl(_))
    ));
    assert!(matches!(
        scrape_url("not a url"),
        Err(TrackerError::InvalidUrl(_))
    ));
}

#[test]
fn unsupported_schemes_are_reported() {
    let request = AnnounceRequest {
        info_hash: [0; 20],
        peer_id: [0; 20],
        port: 6881,
        uploaded: 0,
        downloaded: 0,
        left: 0,
        event: Event::Started,
    };
    assert!(matches!(
        announce("wss://tracker/announce", &request),
        Err(TrackerError::Unsupported(_))
    ));
    assert!(matches!(
        announce("nonsense", &request),
        Err(TrackerError::InvalidUrl(_))
    ));
}
