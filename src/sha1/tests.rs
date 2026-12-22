use super::*;

fn hex(digest: [u8; 20]) -> String {
    crate::util::hex_encode(&digest)
}

#[test]
fn known_vectors() {
    assert_eq!(hex(sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(
        hex(sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        hex(sha1(b"The quick brown fox jumps over the lazy dog")),
        "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"
    );
}

#[test]
fn streaming_matches_one_shot() {
    let data: Vec<u8> = (0..1000u32).map(|value| (value % 251) as u8).collect();
    let mut streamed = Sha1::new();
    for chunk in data.chunks(7) {
        streamed.update(chunk);
    }
    assert_eq!(streamed.finalize(), sha1(&data));
}

#[test]
fn block_boundaries() {
    for length in [55, 56, 57, 63, 64, 65, 119, 120, 128] {
        let data = vec![0x61u8; length];
        assert_eq!(sha1(&data), sha1(&data[..]), "length {length}");
        // Compare against the streaming path in small chunks.
        let mut hasher = Sha1::new();
        for chunk in data.chunks(13) {
            hasher.update(chunk);
        }
        assert_eq!(hasher.finalize(), sha1(&data), "streaming length {length}");
    }
}
