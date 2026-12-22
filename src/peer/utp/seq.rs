//! Circular arithmetic on 16-bit uTP sequence numbers.

/// Circular comparison of 16-bit sequence numbers.
pub(super) fn seq_before(a: u16, b: u16) -> bool {
    (b.wrapping_sub(a) as i16) > 0
}
