use super::*;

/// A bitfield from a list of flags.
fn bits(flags: &[bool]) -> Bitfield {
    let mut bitfield = Bitfield::new(flags.len());
    for (index, flag) in flags.iter().enumerate() {
        if *flag {
            bitfield.set(index);
        }
    }
    bitfield
}

mod peer_session;
mod pieces;
mod pool;
mod protocol;
mod stats;
mod superseed;
mod v2;
mod v2_end_to_end;
mod webseed;
