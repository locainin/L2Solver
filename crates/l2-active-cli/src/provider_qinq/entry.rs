//! Cross-platform entrypoint and option validation for provider-QinQ assessments

use std::{
    io::{self, Write},
    sync::atomic::{AtomicBool, Ordering},
};

use crate::{ActiveOutcome, Error, OutputFormat, ProviderQinQArgs};

pub(super) const OPERATION: &str = "provider_qinq_matrix";

pub fn run(
    options: &ProviderQinQArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    validate_options(options)?;
    if cancelled.load(Ordering::Acquire) {
        return crate::preflight::write_stopped(
            OPERATION,
            &options.source_interface,
            None,
            format,
            output,
            crate::preflight::PreflightStop::Cancelled,
            crate::preflight::HelperStage::NotStarted,
        );
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (options, format, cancelled, output);
        Err(Error::Unsupported(OPERATION))
    }

    #[cfg(target_os = "linux")]
    {
        super::execution::run(options, format, cancelled, output)
    }
}

fn validate_options(options: &ProviderQinQArgs) -> Result<(), Error> {
    if options.source_interface == options.receive_interface {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::InvalidInput,
            "provider-QinQ source and receive interfaces must be distinct",
        )));
    }
    if !options.allow_provider_qinq || !options.dedicated_interfaces {
        return Err(Error::Scope(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "provider-QinQ assessment requires disruption consent and two dedicated interfaces",
        )));
    }
    Ok(())
}
