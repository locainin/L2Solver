// Shared helpers included into `tests/all.rs::support` after `link.rs`

/// Build a locally administered unicast MAC `[2, 0, 0, 0, 0, last]`
///
/// # Errors
/// Returns an error if `last` produces an invalid MAC
pub fn mac(last: u8) -> Result<l2_core::MacAddress, Box<dyn Error>> {
    Ok(l2_core::MacAddress::new([2, 0, 0, 0, 0, last])?)
}

/// Build bounded `Limits` from a millisecond timeout and packet/byte ceilings
///
/// # Errors
/// Returns an error if any bound violates `Limits::new`
pub fn limits_ms(
    millis: u64,
    packets: u32,
    bytes: u64,
) -> Result<l2_active::Limits, Box<dyn Error>> {
    Ok(l2_active::Limits::new(
        std::time::Duration::from_millis(millis),
        packets,
        bytes,
    )?)
}

/// Wrap raw frame bytes as an inbound scoped `CapturedFrame`
///
/// # Errors
/// Returns an error if length or identity construction fails
pub fn capture(bytes: &[u8]) -> Result<CapturedFrame, Box<dyn Error>> {
    captured(bytes.to_vec(), Some(identity()?), u32::try_from(bytes.len())?)
}

/// Wrap raw frame bytes as an inbound scoped `ReceiveEvent::Frame`
///
/// # Errors
/// Returns an error if capture construction fails
pub fn event(bytes: &[u8]) -> Result<ReceiveEvent, Box<dyn Error>> {
    Ok(ReceiveEvent::Frame(capture(bytes)?))
}

/// Build an inbound captured frame with explicit Linux RX VLAN offload metadata
///
/// # Errors
/// Returns an error for inconsistent captured and original lengths
pub fn captured_with_vlan(
    bytes: Vec<u8>,
    source: Option<LinuxInterfaceIdentity>,
    original_len: u32,
    vlan: Option<l2_capture::VlanAuxData>,
) -> Result<CapturedFrame, Box<dyn Error>> {
    let mut metadata = CaptureMetadata::new(
        InterfaceId {
            section: 0,
            index: 5,
        },
        original_len,
        None,
        None,
        Direction::Inbound,
        vlan,
        FcsStatus::Absent,
    );
    if let Some(source) = source {
        metadata = metadata.with_linux_interface(source);
    }
    Ok(CapturedFrame::new(bytes, metadata)?)
}

/// Return a copy of `bytes` with a single byte modified at `offset`
///
/// # Errors
/// Returns an error when `offset` is out of bounds
pub fn change(bytes: &[u8], offset: usize, value: u8) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut result = bytes.to_vec();
    *result.get_mut(offset).ok_or("fixture offset missing")? = value;
    Ok(result)
}
