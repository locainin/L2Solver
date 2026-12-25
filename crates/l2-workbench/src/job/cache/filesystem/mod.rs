//! Descriptor-anchored cache directories and OS advisory file locks

mod dir;
mod locks;

pub(super) use dir::HeldDirectory;
pub(super) use locks::LockGuard;
