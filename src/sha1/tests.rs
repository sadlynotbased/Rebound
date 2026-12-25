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

    // A megabyte hashed in odd-sized chunks, compared against the one-shot
    // wrapper (which may take the hardware accelerated path).
    let large = vec![b'a'; 1_000_000];
    let mut streamed = Sha1::new();
    for chunk in large.chunks(4097) {
        streamed.update(chunk);
    }
    assert_eq!(streamed.finalize(), sha1(&large));
}

#[test]
fn throughput_16_mib() {
    let data = vec![0x5au8; 16 * 1024 * 1024];
    let start = std::time::Instant::now();
    let digest = sha1(&data);
    let elapsed = start.elapsed();
    let mib_per_second = data.len() as f64 / 1024.0 / 1024.0 / elapsed.as_secs_f64();
    println!("sha1 16 MiB in {elapsed:?} ({mib_per_second:.1} MiB/s)");
    assert_eq!(
        hex(digest),
        "3d2f944147e55118285aa27b67775aa8d91458ee",
        "0x5a repeated 16 MiB"
    );
}

#[test]
fn rfc_3174_vectors() {
    assert_eq!(
        hex(sha1(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
    let million = vec![b'a'; 1_000_000];
    assert_eq!(
        hex(sha1(&million)),
        "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
    );
}

#[test]
fn hardware_path_matches_scalar() {
    // The one-shot wrapper dispatches to the x86 SHA extensions when
    // available; cross-check it against the portable streaming
    // implementation across many block counts and tail sizes.
    let data: Vec<u8> = (0..100_000u32)
        .map(|value| (value * 7 % 256) as u8)
        .collect();
    for length in (0..600).chain([1024, 4096, 65_535, 100_000]) {
        let mut hasher = Sha1::new();
        hasher.update(&data[..length]);
        let expected = hasher.finalize();
        assert_eq!(sha1(&data[..length]), expected, "length {length}");
    }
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
