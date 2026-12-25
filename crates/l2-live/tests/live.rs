// Consolidated integration test binary for l2-live
#[path = "../src/budget.rs"]
mod budget_impl;
#[cfg(target_os = "linux")]
#[path = "receive/isolation.rs"]
mod isolation;
#[path = "../src/metadata.rs"]
mod metadata_impl;

const fn test_source()
-> Result<l2_capture::LinuxInterfaceIdentity, l2_capture::LinuxInterfaceIdentityError> {
    l2_capture::LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)
}

#[path = "live/budget.rs"]
mod budget;
#[path = "live/interfaces.rs"]
mod interfaces;
#[path = "live/link_type.rs"]
mod link_type;
#[path = "live/metadata.rs"]
mod metadata;
#[path = "live/packet.rs"]
mod packet;
#[path = "live/receive.rs"]
mod receive;
