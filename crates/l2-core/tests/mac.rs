use l2_core::{MacAddress, MacAddressError};

#[test]
fn unicast_mac_is_accepted_and_preserves_bytes() -> Result<(), MacAddressError> {
    for raw in [
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
    ] {
        let mac = MacAddress::new(raw)?;
        assert_eq!(mac.bytes(), raw);
        assert_eq!(mac.as_bytes(), &raw);
    }
    Ok(())
}

#[test]
fn zero_broadcast_and_multicast_macs_are_rejected() {
    assert_eq!(MacAddress::new([0; 6]), Err(MacAddressError::Zero));
    assert_eq!(MacAddress::new([0xff; 6]), Err(MacAddressError::Broadcast));
    assert_eq!(
        MacAddress::new([0x01, 0x80, 0xc2, 0x00, 0x00, 0x00]),
        Err(MacAddressError::Multicast)
    );
    assert_eq!(
        MacAddressError::Zero.to_string(),
        "endpoint MAC must not be all zeroes"
    );
    assert_eq!(
        MacAddressError::Broadcast.to_string(),
        "endpoint MAC must not be broadcast"
    );
    assert_eq!(
        MacAddressError::Multicast.to_string(),
        "endpoint MAC must be unicast"
    );
}
