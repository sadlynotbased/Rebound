use super::codec::*;
use super::*;
use std::thread;
/// Encode a response that echoes `query`'s question and appends `answers`.
fn response_for(query: &[u8], answers: &[Vec<u8>]) -> Vec<u8> {
    let id = read_u16(query, 0).unwrap();
    let mut response = Vec::new();
    response.extend_from_slice(&id.to_be_bytes());
    response.extend_from_slice(&0x8180u16.to_be_bytes()); // QR, RD, RA, NOERROR
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&query[12..]);
    for answer in answers {
        response.extend_from_slice(answer);
    }
    response
}

/// One resource record whose owner is the question name (`0xc00c`).
fn rr(rtype: u16, rdata: &[u8]) -> Vec<u8> {
    let mut record = Vec::new();
    record.extend_from_slice(&[0xc0, 0x0c]);
    record.extend_from_slice(&rtype.to_be_bytes());
    record.extend_from_slice(&CLASS_IN.to_be_bytes());
    record.extend_from_slice(&300u32.to_be_bytes());
    record.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    record.extend_from_slice(rdata);
    record
}

fn a_answer(ip: Ipv4Addr) -> Vec<u8> {
    rr(TYPE_A, &ip.octets())
}

fn aaaa_answer(ip: Ipv6Addr) -> Vec<u8> {
    rr(TYPE_AAAA, &ip.octets())
}

fn txt_answer(strings: &[&[u8]]) -> Vec<u8> {
    let mut rdata = Vec::new();
    for string in strings {
        rdata.push(string.len() as u8);
        rdata.extend_from_slice(string);
    }
    rr(TYPE_TXT, &rdata)
}

fn srv_answer(priority: u16, weight: u16, port: u16, target: &[u8]) -> Vec<u8> {
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&priority.to_be_bytes());
    rdata.extend_from_slice(&weight.to_be_bytes());
    rdata.extend_from_slice(&port.to_be_bytes());
    rdata.extend_from_slice(target);
    rr(TYPE_SRV, &rdata)
}

/// The name and type of a single-question query.
fn question(query: &[u8]) -> (String, u16) {
    let (name, next) = read_name(query, 12).unwrap();
    (name, read_u16(query, next).unwrap())
}

/// Run a fake DNS server on 127.0.0.1 and return its address.
///
/// `handler` sees each query and returns the response to send (or `None`
/// to stay silent). The server answers at most `max_queries` requests and
/// then exits; the thread is detached.
fn fake_server(
    max_queries: usize,
    handler: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static,
) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    thread::spawn(move || {
        let mut buffer = [0u8; 512];
        for _ in 0..max_queries {
            let Ok((size, peer)) = socket.recv_from(&mut buffer) else {
                break;
            };
            if let Some(response) = handler(&buffer[..size]) {
                let _ = socket.send_to(&response, peer);
            }
        }
    });
    address
}

#[test]
fn encodes_a_query() {
    let query = build_query(0x1234, "tracker.example.com", TYPE_A).unwrap();
    assert_eq!(read_u16(&query, 0).unwrap(), 0x1234);
    assert_eq!(read_u16(&query, 2).unwrap(), FLAG_RD);
    assert_eq!(read_u16(&query, 4).unwrap(), 1);
    assert_eq!(
        question(&query),
        ("tracker.example.com".to_string(), TYPE_A)
    );
    assert_eq!(query[12], 7); // first label length
    assert_eq!(&query[13..20], b"tracker");
    let end = query.len();
    assert_eq!(read_u16(&query, end - 4).unwrap(), TYPE_A);
    assert_eq!(read_u16(&query, end - 2).unwrap(), CLASS_IN);
}

#[test]
fn encodes_the_root_name() {
    let mut out = Vec::new();
    encode_name(".", &mut out).unwrap();
    encode_name("", &mut out).unwrap();
    assert_eq!(out, vec![0, 0]);
}

#[test]
fn rejects_bad_query_names() {
    let long_label = "x".repeat(64);
    let long_name = vec!["aaaa"; 70].join(".");
    for name in ["a..b", ".leading", long_label.as_str(), long_name.as_str()] {
        assert!(
            build_query(1, name, TYPE_A).is_err(),
            "expected {name} to be rejected"
        );
    }
}

#[test]
fn parses_a_and_aaaa_answers_with_compressed_owner() {
    let query = build_query(7, "tracker.test", TYPE_A).unwrap();
    let v4 = Ipv4Addr::new(192, 0, 2, 5);
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5);
    let response = response_for(&query, &[a_answer(v4), aaaa_answer(v6)]);
    let message = parse_message(&response).unwrap();
    assert_eq!(message.id, 7);
    assert_eq!(message.answers, vec![Record::A(v4), Record::Aaaa(v6)]);
}

#[test]
fn parses_txt_character_strings() {
    let query = build_query(1, "tracker.test", TYPE_TXT).unwrap();
    let response = response_for(&query, &[txt_answer(&[b"BITTORRENT UDP:1337", b" TCP:80"])]);
    let records = check_response(1, &response).unwrap();
    assert_eq!(
        records,
        vec![Record::Txt(vec![
            b"BITTORRENT UDP:1337".to_vec(),
            b" TCP:80".to_vec(),
        ])]
    );
}

#[test]
fn parses_srv_with_compressed_target() {
    let query = build_query(1, "tracker.test", TYPE_SRV).unwrap();
    // The target points at the question name (offset 12).
    let response = response_for(&query, &[srv_answer(10, 20, 6969, &[0xc0, 0x0c])]);
    let records = check_response(1, &response).unwrap();
    assert_eq!(
        records,
        vec![Record::Srv(SrvRecord {
            priority: 10,
            weight: 20,
            port: 6969,
            target: "tracker.test".to_string(),
        })]
    );
}

#[test]
fn parses_srv_with_encoded_target() {
    let query = build_query(1, "tracker.test", TYPE_SRV).unwrap();
    let mut target = Vec::new();
    encode_name("backup.example.com", &mut target).unwrap();
    let response = response_for(&query, &[srv_answer(0, 0, 1337, &target)]);
    let records = check_response(1, &response).unwrap();
    match &records[0] {
        Record::Srv(srv) => {
            assert_eq!(srv.port, 1337);
            assert_eq!(srv.target, "backup.example.com");
        }
        other => panic!("expected an SRV record, got {other:?}"),
    }
}

#[test]
fn follows_a_forward_compression_pointer() {
    // Pointer to offset 2, where the root label ends the name.
    let data = [0xc0, 0x02, 0x00];
    assert_eq!(read_name(&data, 0).unwrap(), (".".to_string(), 2));
}

#[test]
fn rejects_compression_loops_and_bad_pointers() {
    // A pointer at offset 12 that points back at itself.
    let mut looped = vec![0u8; 12];
    looped.extend_from_slice(&[0xc0, 0x0c]);
    assert!(read_name(&looped, 12).is_err());

    // A pointer past the end of the message.
    assert!(read_name(&[0xc0, 0x10], 0).is_err());

    // Reserved label types 0x40 and 0x80.
    assert!(read_name(&[0x40, 0x00], 0).is_err());
    assert!(read_name(&[0x80, 0x00], 0).is_err());
}

#[test]
fn rejects_truncated_packets() {
    let query = build_query(1, "tracker.test", TYPE_A).unwrap();
    let response = response_for(
        &query,
        &[
            a_answer(Ipv4Addr::LOCALHOST),
            aaaa_answer(Ipv6Addr::LOCALHOST),
        ],
    );
    for length in 0..response.len() {
        assert!(
            parse_message(&response[..length]).is_err(),
            "expected a {length}-byte prefix to be rejected"
        );
    }
    assert!(parse_message(&response).is_ok());
}

#[test]
fn rejects_malformed_records() {
    let query = build_query(1, "tracker.test", TYPE_A).unwrap();
    // An A record with three bytes of RDATA.
    let response = response_for(&query, &[rr(TYPE_A, &[1, 2, 3])]);
    assert!(parse_message(&response).is_err());

    // A TXT character string that runs past the RDATA.
    let response = response_for(&query, &[rr(TYPE_TXT, &[5, b'a'])]);
    assert!(parse_message(&response).is_err());

    // An SRV record without a target.
    let response = response_for(&query, &[rr(TYPE_SRV, &[0, 1, 0, 2, 0, 3])]);
    assert!(parse_message(&response).is_err());
}

#[test]
fn skips_unknown_record_types() {
    let query = build_query(1, "tracker.test", TYPE_A).unwrap();
    let response = response_for(
        &query,
        &[rr(5, b"alias"), a_answer(Ipv4Addr::new(10, 0, 0, 1))],
    );
    let records = check_response(1, &response).unwrap();
    assert_eq!(records, vec![Record::A(Ipv4Addr::new(10, 0, 0, 1))]);
}

#[test]
fn fake_server_answers_a_query() {
    let server = fake_server(1, |query| {
        let (_, qtype) = question(query);
        (qtype == TYPE_A).then(|| response_for(query, &[a_answer(Ipv4Addr::LOCALHOST)]))
    });
    let resolver = Resolver::new(vec![server]);
    let records = resolver.query("tracker.test", TYPE_A).unwrap();
    assert_eq!(records, vec![Record::A(Ipv4Addr::LOCALHOST)]);
}

#[test]
fn fake_server_resolves_and_prefers_txt() {
    let server = fake_server(4, |query| {
        let (_, qtype) = question(query);
        match qtype {
            TYPE_A => Some(response_for(
                query,
                &[a_answer(Ipv4Addr::new(127, 0, 0, 1))],
            )),
            TYPE_AAAA => Some(response_for(query, &[])),
            TYPE_TXT => Some(response_for(
                query,
                &[txt_answer(&[b"BITTORRENT UDP:1337"])],
            )),
            _ => None,
        }
    });
    let resolver = Resolver::new(vec![server]);

    let addresses = resolve_with(&resolver, "tracker.test", 6881).unwrap();
    assert_eq!(addresses, vec!["127.0.0.1:6881".parse().unwrap()]);

    assert_eq!(
        preferred_tracker_url_with(&resolver, "http://tracker.test/announce?x=1"),
        Preference::Use("udp://tracker.test:1337/announce?x=1".to_string())
    );
}

#[test]
fn host_declaring_no_trackers_is_reported() {
    let server = fake_server(1, |query| {
        let (_, qtype) = question(query);
        (qtype == TYPE_TXT).then(|| response_for(query, &[txt_answer(&[b"BITTORRENT DENY ALL"])]))
    });
    let resolver = Resolver::new(vec![server]);
    assert_eq!(
        preferred_tracker_url_with(&resolver, "http://tracker.test/announce"),
        Preference::NoTracker
    );
}

#[test]
fn keeps_urls_without_a_preference_record() {
    let server = fake_server(1, |query| {
        let (_, qtype) = question(query);
        (qtype == TYPE_TXT).then(|| response_for(query, &[txt_answer(&[b"v=spf1 -all"])]))
    });
    let resolver = Resolver::new(vec![server]);
    assert_eq!(
        preferred_tracker_url_with(&resolver, "http://tracker.test/announce"),
        Preference::Keep
    );
}

#[test]
fn fake_server_errors_are_reported() {
    let server = fake_server(3, |query| {
        let (_, qtype) = question(query);
        let mut response = response_for(query, &[]);
        match qtype {
            // NXDOMAIN.
            TYPE_A => response[3] |= 3,
            // Truncated answer.
            TYPE_AAAA => response[2] |= 0x02,
            // Wrong transaction id.
            TYPE_TXT => response[0] ^= 0xff,
            _ => {}
        }
        Some(response)
    });
    let resolver = Resolver::new(vec![server]);

    assert!(matches!(
        resolver.query("tracker.test", TYPE_A),
        Err(DnsError::Rcode(3))
    ));
    assert!(matches!(
        resolver.query("tracker.test", TYPE_AAAA),
        Err(DnsError::Truncated)
    ));
    assert!(matches!(
        resolver.query("tracker.test", TYPE_TXT),
        Err(DnsError::Malformed(_))
    ));
}

#[test]
fn tries_the_next_nameserver_after_a_bad_response() {
    let corruptions: [fn(&mut Vec<u8>); 3] = [
        |response| response[3] |= 3,    // NXDOMAIN
        |response| response[2] |= 0x02, // truncated
        |response| response[0] ^= 0xff, // malformed: wrong transaction id
    ];
    for corrupt in corruptions {
        let bad = fake_server(1, move |query| {
            let mut response = response_for(query, &[]);
            corrupt(&mut response);
            Some(response)
        });
        let good = fake_server(1, |query| {
            Some(response_for(query, &[a_answer(Ipv4Addr::LOCALHOST)]))
        });
        let resolver = Resolver::new(vec![bad, good]);
        assert_eq!(
            resolver.query("tracker.test", TYPE_A).unwrap(),
            vec![Record::A(Ipv4Addr::LOCALHOST)]
        );
    }
}

#[test]
fn silent_server_times_out() {
    let server = fake_server(1, |_| None);
    let resolver = Resolver::new(vec![server]).with_timeout(Duration::from_millis(50));
    assert!(matches!(
        resolver.query("tracker.test", TYPE_A),
        Err(DnsError::Io(_))
    ));
}

#[test]
fn resolver_without_nameserver_fails_cleanly() {
    assert!(matches!(
        Resolver::new(Vec::new()).query("tracker.test", TYPE_A),
        Err(DnsError::NoNameserver)
    ));
}

#[test]
fn ip_literals_skip_dns() {
    let resolver = Resolver::new(Vec::new());
    assert_eq!(
        resolve_with(&resolver, "192.0.2.7", 80).unwrap(),
        vec!["192.0.2.7:80".parse().unwrap()]
    );
    assert!(resolve_with(&resolver, "2001:db8::1", 80)
        .unwrap()
        .contains(&"[2001:db8::1]:80".parse().unwrap()));
    assert_eq!(tracker_preferences_with(&resolver, "192.0.2.7"), None);
}

#[test]
fn parses_bep34_preferences() {
    assert_eq!(parse_preferences(b"BITTORRENT"), Some(Vec::new()));
    assert_eq!(parse_preferences(b"BITTORRENT DENY ALL"), Some(Vec::new()));
    assert_eq!(
        parse_preferences(b"BITTORRENT UDP:1337 TCP:80"),
        Some(vec![
            TrackerService {
                transport: TrackerTransport::Udp,
                port: 1337,
            },
            TrackerService {
                transport: TrackerTransport::Tcp,
                port: 80,
            },
        ])
    );
    // Unknown words are ignored, and the order is kept.
    assert_eq!(
        parse_preferences(b"BITTORRENT TCP:8080 FUTURE:1 UDP:6969"),
        Some(vec![
            TrackerService {
                transport: TrackerTransport::Tcp,
                port: 8080,
            },
            TrackerService {
                transport: TrackerTransport::Udp,
                port: 6969,
            },
        ])
    );
    // Ports must be valid and non-zero.
    assert_eq!(
        parse_preferences(b"BITTORRENT UDP:0 TCP:70000 TCP:abc"),
        Some(Vec::new())
    );
    // The words are case-sensitive, so this is not our record.
    assert_eq!(parse_preferences(b"bittorrent UDP:1337"), None);
    assert_eq!(parse_preferences(b"v=spf1 -all"), None);
    assert_eq!(parse_preferences(b""), None);
}

#[test]
fn finds_preferences_among_txt_records() {
    let records = vec![
        Record::Txt(vec![b"v=spf1 -all".to_vec()]),
        Record::A(Ipv4Addr::LOCALHOST),
        Record::Txt(vec![b"BITTORRENT".to_vec(), b" UDP:1337".to_vec()]),
        Record::Txt(vec![b"BITTORRENT TCP:80".to_vec()]),
    ];
    assert_eq!(
        preferences_from_records(&records),
        Some(vec![TrackerService {
            transport: TrackerTransport::Udp,
            port: 1337,
        }])
    );
    assert_eq!(preferences_from_records(&records[..2]), None);
}

#[test]
fn adjusts_url_to_the_first_preferred_tracker() {
    let services = [
        TrackerService {
            transport: TrackerTransport::Udp,
            port: 1337,
        },
        TrackerService {
            transport: TrackerTransport::Tcp,
            port: 80,
        },
    ];
    // The URL's port is not listed, so the preferred UDP tracker wins.
    assert_eq!(
        adjust_url("http://tracker.test/announce?passkey=abc", &services[..1]),
        Some("udp://tracker.test:1337/announce?passkey=abc".to_string())
    );
    // HTTPS stays HTTPS when switching to another TCP port.
    assert_eq!(
        adjust_url("https://tracker.test/announce", &services[1..]),
        Some("https://tracker.test:80/announce".to_string())
    );
    // User info is preserved.
    assert_eq!(
        adjust_url("http://user@tracker.test/announce", &services[..1]),
        Some("udp://user@tracker.test:1337/announce".to_string())
    );
}

#[test]
fn keeps_urls_that_already_point_at_a_listed_tracker() {
    let services = [
        TrackerService {
            transport: TrackerTransport::Udp,
            port: 1337,
        },
        TrackerService {
            transport: TrackerTransport::Tcp,
            port: 80,
        },
    ];
    // Explicit port, and the default HTTP port, both match TCP:80.
    assert_eq!(
        adjust_url("http://tracker.test:80/announce", &services),
        None
    );
    assert_eq!(adjust_url("http://tracker.test/announce", &services), None);
    assert_eq!(
        adjust_url("udp://tracker.test:1337/announce", &services),
        None
    );
    // Nothing to switch to.
    assert_eq!(adjust_url("http://tracker.test/announce", &[]), None);
    // A scheme we do not announce to is left alone.
    assert_eq!(adjust_url("wss://tracker.test/announce", &services), None);
}
