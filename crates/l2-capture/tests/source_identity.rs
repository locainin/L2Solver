use l2_capture::{CaptureMetadata, InterfaceId, LinuxInterfaceIdentity};

#[test]
fn linux_interface_identity_zero_component() -> Result<(), String> {
    use l2_capture::LinuxInterfaceIdentityField as Field;
    for (device, inode, link_device, link_inode, index, field) in [
        (0, 12, 13, 14, 15, Field::NamespaceDevice),
        (11, 0, 13, 14, 15, Field::NamespaceInode),
        (11, 12, 0, 14, 15, Field::InterfaceDevice),
        (11, 12, 13, 0, 15, Field::InterfaceInode),
        (11, 12, 13, 14, 0, Field::InterfaceIndex),
        // Report the first invalid component when several are missing
        (11, 0, 0, 0, 0, Field::NamespaceInode),
    ] {
        let result = LinuxInterfaceIdentity::new(device, inode, link_device, link_inode, index);
        let error = result
            .err()
            .ok_or_else(|| format!("accepted zero {field:?}"))?;
        assert_eq!(error.field(), field);
        assert_eq!(
            error.to_string(),
            format!("Linux interface identity has a zero {field:?} component")
        );
    }
    Ok(())
}

#[test]
fn metadata_exact_linux_interface_identity() -> Result<(), Box<dyn std::error::Error>> {
    let identity = LinuxInterfaceIdentity::new(11, 12, 13, 14, 15)?;
    let metadata = CaptureMetadata::unknown(
        InterfaceId {
            section: 0,
            index: 0,
        },
        64,
    );
    assert_eq!(metadata.linux_interface(), None);
    let metadata = metadata
        .with_linux_interface(identity)
        .with_link_type(l2_capture::LinkType::LinuxSll2);
    let replacement = LinuxInterfaceIdentity::new(11, 12, 13, 16, 15)?;
    let updated = metadata.clone().with_linux_interface(replacement);
    assert_eq!(updated.linux_interface(), Some(replacement));
    assert_eq!(updated.link_type(), l2_capture::LinkType::LinuxSll2);

    assert_eq!(metadata.linux_interface(), Some(identity));
    assert_eq!(identity.namespace_device(), 11);
    assert_eq!(identity.namespace_inode(), 12);
    assert_eq!(identity.interface_device(), 13);
    assert_eq!(identity.interface_inode(), 14);
    assert_eq!(identity.ifindex(), 15);
    Ok(())
}
