//! SHA-1 (RFC 3174), implemented with the standard library only.
//!
//! BitTorrent uses SHA-1 for piece hashes, the info hash and metadata
//! verification, so this is a core primitive rather than a crypto feature.

const INITIAL_STATE: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

/// SHA-1 round constants for each of the four 20-round phases.
const K0: u32 = 0x5a82_7999;
const K1: u32 = 0x6ed9_eba1;
const K2: u32 = 0x8f1b_bcdc;
const K3: u32 = 0xca62_c1d6;

/// One fully unrolled SHA-1 round for round `$t` in 16..80 (a literal, so all
/// schedule indices fold to constants at compile time).
///
/// The rolling window `$w` supplies the schedule word: slot `t & 0x0f` holds
/// the word for round `t - 16` and is overwritten in place with the expanded
/// word for round `t`.
macro_rules! sha1_round {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $w:expr, $t:literal, $f:expr, $k:expr) => {{
        let word =
            ($w[($t + 13) & 0x0f] ^ $w[($t + 8) & 0x0f] ^ $w[($t + 2) & 0x0f] ^ $w[$t & 0x0f])
                .rotate_left(1);
        $w[$t & 0x0f] = word;
        let temp = $a
            .rotate_left(5)
            .wrapping_add($f)
            .wrapping_add($e)
            .wrapping_add($k)
            .wrapping_add(word);
        $e = $d;
        $d = $c;
        $c = $b.rotate_left(30);
        $b = $a;
        $a = temp;
    }};
}

/// One fully unrolled SHA-1 round for round `$t` in 0..16 (a literal). The
/// schedule word is the raw big-endian message word, read without rewriting.
macro_rules! sha1_message_round {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $w:expr, $t:literal, $f:expr, $k:expr) => {{
        let word = $w[$t];
        let temp = $a
            .rotate_left(5)
            .wrapping_add($f)
            .wrapping_add($e)
            .wrapping_add($k)
            .wrapping_add(word);
        $e = $d;
        $d = $c;
        $c = $b.rotate_left(30);
        $b = $a;
        $a = temp;
    }};
}

/// Streaming SHA-1 hasher.
#[derive(Clone)]
pub struct Sha1 {
    state: [u32; 5],
    length: u64,
    buffer: [u8; 64],
    buffered: usize,
}

impl Sha1 {
    pub fn new() -> Self {
        Self {
            state: INITIAL_STATE,
            length: 0,
            buffer: [0; 64],
            buffered: 0,
        }
    }

    /// Feed more data into the hash.
    pub fn update(&mut self, mut data: &[u8]) {
        self.length = self.length.wrapping_add(data.len() as u64);

        if self.buffered > 0 {
            let needed = 64 - self.buffered;
            let take = needed.min(data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered == 64 {
                Self::compress(&mut self.state, &self.buffer);
                self.buffered = 0;
            }
        }

        // Whole blocks are compressed straight from the input slice with no
        // intermediate copy; only the tail is buffered.
        let (blocks, remainder) = data.as_chunks::<64>();
        for block in blocks {
            Self::compress(&mut self.state, block);
        }
        if !remainder.is_empty() {
            self.buffer[..remainder.len()].copy_from_slice(remainder);
            self.buffered = remainder.len();
        }
    }

    /// Finish the hash and return the 20-byte digest.
    pub fn finalize(mut self) -> [u8; 20] {
        let bit_length = self.length.wrapping_mul(8);

        // Pad directly in the buffer: 0x80, zeros up to byte 56, then the
        // 64-bit big-endian bit length. If fewer than nine bytes remain the
        // padding spans two blocks.
        self.buffer[self.buffered] = 0x80;
        self.buffered += 1;
        if self.buffered > 56 {
            self.buffer[self.buffered..].fill(0);
            Self::compress(&mut self.state, &self.buffer);
            self.buffered = 0;
        }
        self.buffer[self.buffered..56].fill(0);
        self.buffer[56..].copy_from_slice(&bit_length.to_be_bytes());
        Self::compress(&mut self.state, &self.buffer);

        let mut out = [0u8; 20];
        for (index, word) in self.state.iter().enumerate() {
            out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Compress one 64-byte block into `state`.
    ///
    /// The final round's schedule write (round 79) is dead but keeps the
    /// round macro uniform.
    #[allow(unused_assignments)]
    fn compress(state: &mut [u32; 5], block: &[u8]) {
        debug_assert_eq!(block.len(), 64);

        // Rolling 16-word message schedule: slot `t & 0x0f` holds the word
        // for round `t - 16` until round `t` overwrites it with the expanded
        // word.
        let mut words = [0u32; 16];
        for index in 0..16 {
            words[index] = u32::from_be_bytes([
                block[index * 4],
                block[index * 4 + 1],
                block[index * 4 + 2],
                block[index * 4 + 3],
            ]);
        }

        let [mut a, mut b, mut c, mut d, mut e] = *state;

        // Rounds 0..15 consume the message words directly.
        sha1_message_round!(a, b, c, d, e, words, 0, (b & c) | ((!b) & d), K0);
        sha1_message_round!(a, b, c, d, e, words, 1, (b & c) | ((!b) & d), K0);
        sha1_message_round!(a, b, c, d, e, words, 2, (b & c) | ((!b) & d), K0);
        sha1_message_round!(a, b, c, d, e, words, 3, (b & c) | ((!b) & d), K0);
        sha1_message_round!(a, b, c, d, e, words, 4, (b & c) | ((!b) & d), K0);
        sha1_message_round!(a, b, c, d, e, words, 5, (b & c) | ((!b) & d), K0);
        sha1_message_round!(a, b, c, d, e, words, 6, (b & c) | ((!b) & d), K0);
        sha1_message_round!(a, b, c, d, e, words, 7, (b & c) | ((!b) & d), K0);
        sha1_message_round!(a, b, c, d, e, words, 8, (b & c) | ((!b) & d), K0);
        sha1_message_round!(a, b, c, d, e, words, 9, (b & c) | ((!b) & d), K0);
        sha1_message_round!(a, b, c, d, e, words, 10, (b & c) | ((!b) & d), K0);
        sha1_message_round!(a, b, c, d, e, words, 11, (b & c) | ((!b) & d), K0);
        sha1_message_round!(a, b, c, d, e, words, 12, (b & c) | ((!b) & d), K0);
        sha1_message_round!(a, b, c, d, e, words, 13, (b & c) | ((!b) & d), K0);
        sha1_message_round!(a, b, c, d, e, words, 14, (b & c) | ((!b) & d), K0);
        sha1_message_round!(a, b, c, d, e, words, 15, (b & c) | ((!b) & d), K0);

        // Rounds 16..19 still use the Ch function and the first constant.
        sha1_round!(a, b, c, d, e, words, 16, (b & c) | ((!b) & d), K0);
        sha1_round!(a, b, c, d, e, words, 17, (b & c) | ((!b) & d), K0);
        sha1_round!(a, b, c, d, e, words, 18, (b & c) | ((!b) & d), K0);
        sha1_round!(a, b, c, d, e, words, 19, (b & c) | ((!b) & d), K0);

        // Rounds 20..39 use Parity and the second constant.
        sha1_round!(a, b, c, d, e, words, 20, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 21, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 22, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 23, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 24, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 25, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 26, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 27, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 28, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 29, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 30, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 31, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 32, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 33, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 34, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 35, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 36, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 37, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 38, b ^ c ^ d, K1);
        sha1_round!(a, b, c, d, e, words, 39, b ^ c ^ d, K1);

        // Rounds 40..59 use Maj and the third constant.
        sha1_round!(a, b, c, d, e, words, 40, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 41, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 42, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 43, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 44, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 45, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 46, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 47, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 48, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 49, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 50, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 51, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 52, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 53, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 54, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 55, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 56, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 57, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 58, (b & c) | (b & d) | (c & d), K2);
        sha1_round!(a, b, c, d, e, words, 59, (b & c) | (b & d) | (c & d), K2);

        // Rounds 60..79 use Parity and the fourth constant.
        sha1_round!(a, b, c, d, e, words, 60, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 61, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 62, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 63, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 64, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 65, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 66, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 67, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 68, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 69, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 70, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 71, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 72, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 73, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 74, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 75, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 76, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 77, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 78, b ^ c ^ d, K3);
        sha1_round!(a, b, c, d, e, words, 79, b ^ c ^ d, K3);

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

/// Convenience wrapper for hashing a single buffer.
///
/// This is the download hot path: every completed piece is verified with one
/// call over the whole piece buffer. On x86_64 processors with the SHA
/// extensions it dispatches to the hardware accelerated block compression;
/// otherwise the portable implementation below is used.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("sha") {
        return sha1_hardware(data);
    }

    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher.finalize()
}

/// One-shot SHA-1 using the x86 SHA extensions (SHA-NI).
///
/// Whole blocks are compressed in hardware; the sub-block tail (at most 63
/// bytes) is padded and finalized by the portable implementation seeded with
/// the hardware state.
#[cfg(target_arch = "x86_64")]
fn sha1_hardware(data: &[u8]) -> [u8; 20] {
    let (blocks, tail) = data.as_chunks::<64>();
    let mut state = INITIAL_STATE;
    // SAFETY: this function is only reached after
    // `std::arch::is_x86_feature_detected!("sha")` returned true, so the
    // target features required by `x86::compress` are available.
    unsafe { x86::compress(&mut state, blocks) };

    let mut hasher = Sha1 {
        state,
        length: (blocks.len() * 64) as u64,
        buffer: [0; 64],
        buffered: 0,
    };
    hasher.update(tail);
    hasher.finalize()
}

/// x86 SHA extensions (SHA-NI) acceleration for whole-block compression,
/// dispatched to on processors that support it.
#[cfg(target_arch = "x86_64")]
mod x86 {
    use core::arch::x86_64::*;

    /// Four SHA-1 rounds: mix the four message words in `$w` into the
    /// alternating state pair. `$phase` selects the round constants.
    macro_rules! rounds4 {
        ($h0:ident, $h1:ident, $w:expr, $phase:literal) => {
            _mm_sha1rnds4_epu32($h0, _mm_sha1nexte_epu32($h1, $w), $phase)
        };
    }

    /// Expand the message schedule one step and run four more rounds.
    macro_rules! schedule_rounds4 {
        ($h0:ident, $h1:ident, $w0:expr, $w1:expr, $w2:expr, $w3:expr, $w4:expr, $phase:literal) => {
            $w4 = _mm_sha1msg2_epu32(_mm_xor_si128(_mm_sha1msg1_epu32($w0, $w1), $w2), $w3);
            $h1 = rounds4!($h0, $h1, $w4, $phase);
        };
    }

    /// Compress every block in `blocks` into `state`.
    ///
    /// # Safety
    /// Requires the `sha`, `ssse3` and `sse4.1` target features, which the
    /// caller must have confirmed at runtime.
    #[target_feature(enable = "sha,sse4.1,ssse3")]
    #[allow(unsafe_op_in_unsafe_fn)]
    pub(super) unsafe fn compress(state: &mut [u32; 5], blocks: &[[u8; 64]]) {
        /// Big-endian word swap: reverses the bytes within each dword.
        macro_rules! byte_swap {
            () => {
                _mm_set_epi64x(0x0001_0203_0405_0607, 0x0809_0A0B_0C0D_0E0F)
            };
        }

        // SHA1RNDS4 expects a, b, c, d reversed with a in the high dword.
        let mut state_abcd = _mm_shuffle_epi32(_mm_loadu_si128(state.as_ptr().cast()), 0b00011011);
        // The running e value rides in the high dword as well.
        let mut state_e = _mm_set_epi32(state[4] as i32, 0, 0, 0);

        for block in blocks {
            let block_ptr: *const __m128i = block.as_ptr().cast();
            let byte_swap = byte_swap!();

            let mut w0 = _mm_shuffle_epi8(_mm_loadu_si128(block_ptr.offset(0)), byte_swap);
            let mut w1 = _mm_shuffle_epi8(_mm_loadu_si128(block_ptr.offset(1)), byte_swap);
            let mut w2 = _mm_shuffle_epi8(_mm_loadu_si128(block_ptr.offset(2)), byte_swap);
            let mut w3 = _mm_shuffle_epi8(_mm_loadu_si128(block_ptr.offset(3)), byte_swap);
            #[allow(clippy::needless_late_init)]
            let mut w4;

            let mut h0 = state_abcd;
            let mut h1 = _mm_add_epi32(state_e, w0);

            // Rounds 0..20
            h1 = _mm_sha1rnds4_epu32(h0, h1, 0);
            h0 = rounds4!(h1, h0, w1, 0);
            h1 = rounds4!(h0, h1, w2, 0);
            h0 = rounds4!(h1, h0, w3, 0);
            schedule_rounds4!(h0, h1, w0, w1, w2, w3, w4, 0);

            // Rounds 20..40
            schedule_rounds4!(h1, h0, w1, w2, w3, w4, w0, 1);
            schedule_rounds4!(h0, h1, w2, w3, w4, w0, w1, 1);
            schedule_rounds4!(h1, h0, w3, w4, w0, w1, w2, 1);
            schedule_rounds4!(h0, h1, w4, w0, w1, w2, w3, 1);
            schedule_rounds4!(h1, h0, w0, w1, w2, w3, w4, 1);

            // Rounds 40..60
            schedule_rounds4!(h0, h1, w1, w2, w3, w4, w0, 2);
            schedule_rounds4!(h1, h0, w2, w3, w4, w0, w1, 2);
            schedule_rounds4!(h0, h1, w3, w4, w0, w1, w2, 2);
            schedule_rounds4!(h1, h0, w4, w0, w1, w2, w3, 2);
            schedule_rounds4!(h0, h1, w0, w1, w2, w3, w4, 2);

            // Rounds 60..80
            schedule_rounds4!(h1, h0, w1, w2, w3, w4, w0, 3);
            schedule_rounds4!(h0, h1, w2, w3, w4, w0, w1, 3);
            schedule_rounds4!(h1, h0, w3, w4, w0, w1, w2, 3);
            schedule_rounds4!(h0, h1, w4, w0, w1, w2, w3, 3);
            schedule_rounds4!(h1, h0, w0, w1, w2, w3, w4, 3);

            state_abcd = _mm_add_epi32(state_abcd, h0);
            state_e = _mm_sha1nexte_epu32(h1, state_e);
        }

        state_abcd = _mm_shuffle_epi32(state_abcd, 0b00011011);
        _mm_storeu_si128(state.as_mut_ptr().cast(), state_abcd);
        state[4] = _mm_extract_epi32(state_e, 3) as u32;
    }
}

#[cfg(test)]
mod tests;
