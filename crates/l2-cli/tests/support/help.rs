//! In-process clap help and usage-error helpers avoiding OS process spawns

use clap::error::ErrorKind;
use l2_cli::arguments::parse_from;

/// Render clap help text in-process and verify exit kind is `DisplayHelp`
pub fn render_help(args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    let error = parse_from(std::iter::once("l2solver").chain(args.iter().copied()))
        .err()
        .ok_or_else(|| format!("help request unexpectedly parsed as a command: {args:?}"))?;
    assert_eq!(
        error.kind(),
        ErrorKind::DisplayHelp,
        "unexpected clap error for {args:?}: {error}"
    );
    Ok(error.to_string())
}

/// Parse an invalid CLI invocation in-process and assert usage exit status 2
pub fn parse_usage_error(args: &[&str]) -> Result<clap::Error, Box<dyn std::error::Error>> {
    let error = parse_from(std::iter::once("l2solver").chain(args.iter().copied()))
        .err()
        .ok_or_else(|| format!("invalid arguments unexpectedly parsed: {args:?}"))?;
    assert_eq!(
        error.exit_code(),
        2,
        "unexpected exit code for {args:?}: {error}"
    );
    Ok(error)
}
