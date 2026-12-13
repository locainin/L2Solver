//! Execute the fixed isolated ARP lab through the trusted native helper

use std::{io::Write, sync::atomic::AtomicBool, time::Duration};

use crate::{ActiveOutcome, ArpLabArgs, Error, OutputFormat, arp_lab_output, session_options};

pub fn run(
    options: &ArpLabArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let helper = session_options::helper(options.helper.as_deref())?;
    let run = l2_active_linux::run_arp_lab(
        &helper,
        Duration::from_millis(options.timeout_ms),
        cancelled,
    )
    .map_err(Error::ArpLab)?;
    arp_lab_output::write(run, format, output)
}
