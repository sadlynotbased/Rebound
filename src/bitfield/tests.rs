use super::*;

#[test]
fn bit_order_is_msb_first() {
    let mut bitfield = Bitfield::new(10);
    bitfield.set(0);
    bitfield.set(7);
    bitfield.set(9);
    assert_eq!(bitfield.as_bytes(), &[0b1000_0001, 0b0100_0000]);
    assert!(bitfield.get(0));
    assert!(!bitfield.get(1));
    assert!(bitfield.get(7));
    assert!(bitfield.get(9));
    assert!(!bitfield.get(10));
    assert_eq!(bitfield.count(), 3);
    bitfield.clear(7);
    assert_eq!(bitfield.count(), 2);
}

#[test]
fn from_wire_bytes() {
    let bitfield = Bitfield::from_bytes(&[0xff, 0xff], 10).unwrap();
    assert_eq!(bitfield.count(), 10);
    assert!(bitfield.has_all());
    assert_eq!(bitfield.as_bytes(), &[0xff, 0b1100_0000]);
    assert!(Bitfield::from_bytes(&[0xff], 10).is_err());
}

#[test]
fn empty() {
    let bitfield = Bitfield::new(0);
    assert!(bitfield.is_empty());
    assert!(bitfield.has_all());
    assert_eq!(bitfield.as_bytes(), b"");
}
