//! Consolidated unprivileged integration tests

#[cfg(target_os = "linux")]
mod admission {
    include!("unprivileged/admission.rs");
}
#[cfg(target_os = "linux")]
mod discovery {
    include!("unprivileged/discovery.rs");
}
#[cfg(target_os = "linux")]
mod ndp {
    include!("unprivileged/ndp.rs");
}
mod selector {
    include!("unprivileged/selector.rs");
}
