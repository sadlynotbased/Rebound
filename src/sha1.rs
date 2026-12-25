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
                let block = self.buffer;
                self.compress(&block);
                self.buffered = 0;
            }
        }

        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffered = data.len();
        }
    }

    /// Finish the hash and return the 20-byte digest.
    pub fn finalize(mut self) -> [u8; 20] {
        let bit_length = self.length.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buffered != 56 {
            self.update(&[0]);
        }
        self.update(&bit_length.to_be_bytes());
        debug_assert_eq!(self.buffered, 0);

        let mut out = [0u8; 20];
        for (index, word) in self.state.iter().enumerate() {
            out[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut words = [0u32; 80];
        for index in 0..16 {
            words[index] = u32::from_be_bytes([
                block[index * 4],
                block[index * 4 + 1],
                block[index * 4 + 2],
                block[index * 4 + 3],
            ]);
        }
        for index in 16..80 {
            words[index] =
                (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                    .rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (index, word) in words.iter().enumerate() {
            let (function, constant) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(function)
                .wrapping_add(e)
                .wrapping_add(constant)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

/// Convenience wrapper for hashing a single buffer.
pub fn sha1(data: &[u8]) -> [u8; 20] {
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
