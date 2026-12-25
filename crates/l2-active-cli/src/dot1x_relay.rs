//! Coordinate a finite EAP-only relay across two dedicated interfaces

use std::{
    io::{self, Write},
    sync::atomic::{AtomicBool, Ordering},
};

use crate::{ActiveOutcome, Dot1xRelayArgs, Error, OutputFormat};

const OPERATION: &str = "dot1x_relay";

pub fn run(
    options: &Dot1xRelayArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    validate_scope(options)?;
    if cancelled.load(Ordering::Acquire) {
        return crate::preflight::write_stopped(
            OPERATION,
            &options.authenticator_interface,
            None,
            format,
            output,
            crate::preflight::PreflightStop::Cancelled,
            crate::preflight::HelperStage::NotStarted,
        );
    }
    #[cfg(target_os = "linux")]
    {
        linux::run(options, format, cancelled, output)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (format, cancelled, output);
        Err(Error::Unsupported("802.1X relay"))
    }
}

fn validate_scope(options: &Dot1xRelayArgs) -> Result<(), Error> {
    if !options.allow_eap_relay || !options.dedicated_interfaces {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "802.1X relay requires explicit acknowledgement and two dedicated interfaces",
        )));
    }
    if options.authenticator_interface == options.supplicant_interface {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "authenticator and supplicant interfaces must be distinct",
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux;
