use clap::error::ErrorKind;
use l2_cli::arguments::{Command, WorkbenchCommand, parse};
use std::{ffi::OsString, fmt::Display, process};

pub type TestResult = Result<(), Box<dyn std::error::Error>>;
pub type NumericDefault = (&'static str, String);

pub fn opt(flag: &'static str, value: impl Display) -> NumericDefault {
    (flag, value.to_string())
}

pub fn run_cli(args: &[&str]) -> Result<process::Output, Box<dyn std::error::Error>> {
    Ok(process::Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(args)
        .output()?)
}

fn arguments(values: &[&str]) -> Vec<OsString> {
    std::iter::once("workbench")
        .chain(values.iter().copied())
        .map(OsString::from)
        .collect()
}

pub fn workbench(values: &[&str]) -> Result<WorkbenchCommand, Box<dyn std::error::Error>> {
    let Command::Workbench(command) = parse(&arguments(values))? else {
        return Err("workbench command was not selected".into());
    };
    Ok(command)
}

pub fn verify_budget_command(
    values: &[&str],
    check: impl FnOnce(
        WorkbenchCommand,
    ) -> Result<Vec<(NumericDefault, String)>, Box<dyn std::error::Error>>,
) -> TestResult {
    let pairs = check(workbench(values)?)?;
    let defaults: Vec<NumericDefault> =
        pairs.iter().map(|(expected, _)| expected.clone()).collect();
    for ((option, expected), actual) in &pairs {
        assert_eq!(actual, expected, "default mismatch for {option}");
    }
    reject_zero(values, &defaults);
    help_defaults(values, &defaults)
}

pub fn reject_zero(values: &[&str], defaults: &[NumericDefault]) {
    for (option, _) in defaults {
        let mut values = values.to_vec();
        values.extend([*option, "0"]);
        assert!(
            parse(&arguments(&values)).is_err(),
            "accepted zero for {option} in {values:?}"
        );
    }
}

pub fn help_defaults(values: &[&str], defaults: &[NumericDefault]) -> TestResult {
    let mut values = values.to_vec();
    values.push("--help");
    let Err(error) = parse(&arguments(&values)) else {
        return Err("help request unexpectedly selected a command".into());
    };
    assert_eq!(error.kind(), ErrorKind::DisplayHelp);
    let help = error.to_string();

    for (option, value) in defaults {
        let mut lines = help
            .lines()
            .skip_while(|line| line.split_whitespace().next() != Some(*option));
        let Some(first) = lines.next() else {
            return Err(format!("help is missing {option}:\n{help}").into());
        };
        let block = std::iter::once(first)
            .chain(lines.take_while(|line| !line.trim_start().starts_with('-')))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            block.contains(&format!("[default: {value}]")),
            "wrong default for {option}: {block}"
        );
    }
    Ok(())
}
