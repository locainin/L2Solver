use std::{error::Error, os::unix::fs::MetadataExt};

pub const ENV: &str = "L2_ACTIVE_LINUX_TEST_CHILD";

pub fn selected(expected: &str) -> Result<bool, Box<dyn Error>> {
    match std::env::var_os(ENV) {
        None => Ok(false),
        Some(mode) if mode == expected => Ok(true),
        Some(_) => Err("unexpected namespace fixture child mode".into()),
    }
}

pub fn assert_owned() -> Result<(), Box<dyn Error>> {
    let parent = (
        std::env::var("L2_TEST_PARENT_NET_DEVICE")?.parse::<u64>()?,
        std::env::var("L2_TEST_PARENT_NET_INODE")?.parse::<u64>()?,
    );
    let namespace = std::fs::metadata("/proc/thread-self/ns/net")?;
    assert_ne!((namespace.dev(), namespace.ino()), parent);
    Ok(())
}
