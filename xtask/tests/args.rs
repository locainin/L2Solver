#[cfg(unix)]
use std::ffi::OsString;
use std::path::PathBuf;
use xtask::args::{Command, MAX_REVIEW_NUMBER, ParseError, parse, usage};

#[test]
fn parses_each_maintenance_command() {
    let cases = [
        (vec!["check"], Command::Check),
        (vec!["install"], Command::Install { root: None }),
        (
            vec!["install", "--root", "/tmp/l2solver-root"],
            Command::Install {
                root: Some(PathBuf::from("/tmp/l2solver-root")),
            },
        ),
        (
            vec!["install", "--root=/tmp/l2solver-root"],
            Command::Install {
                root: Some(PathBuf::from("/tmp/l2solver-root")),
            },
        ),
        (vec!["uninstall"], Command::Uninstall { root: None }),
        (
            vec!["uninstall", "--root", "/tmp/l2solver-root"],
            Command::Uninstall {
                root: Some(PathBuf::from("/tmp/l2solver-root")),
            },
        ),
        (
            vec!["uninstall", "--root=/tmp/l2solver-root"],
            Command::Uninstall {
                root: Some(PathBuf::from("/tmp/l2solver-root")),
            },
        ),
        (vec!["fuzz-smoke"], Command::FuzzSmoke),
        (vec!["fuzz-release"], Command::FuzzRelease),
        (vec!["mutate"], Command::Mutate),
        (vec!["profile"], Command::Profile),
        (vec!["corpus-minimize"], Command::CorpusMinimize),
        (
            vec!["package-review", "5"],
            Command::PackageReview { number: 5 },
        ),
    ];

    for (arguments, expected) in cases {
        assert_eq!(parse(arguments), Ok(expected));
    }
}

#[test]
fn package_requires_bounded_positive_number() {
    for arguments in [
        vec!["package-review"],
        vec!["package-review", "+1"],
        vec!["package-review", "0"],
        vec!["package-review", "10001"],
        vec!["package-review", "5", "extra"],
    ] {
        assert!(matches!(parse(arguments), Err(ParseError::Usage(_))));
    }
    assert_eq!(
        parse(["package-review", &MAX_REVIEW_NUMBER.to_string()]),
        Ok(Command::PackageReview {
            number: MAX_REVIEW_NUMBER,
        })
    );
}

#[cfg(unix)]
#[test]
fn unknown_nonunicode_args_panic_free() {
    assert!(matches!(parse(["unknown"]), Err(ParseError::Usage(_))));
    let invalid = OsString::from_vec(vec![0xff]);
    assert!(matches!(parse([invalid]), Err(ParseError::NonUnicode)));
}

#[test]
fn install_and_uninstall_reject_invalid_options() {
    for subcommand in ["install", "uninstall"] {
        for arguments in [
            vec![subcommand, "--root"],
            vec![subcommand, "--root", ""],
            vec![subcommand, "--root="],
            vec![subcommand, "--unknown"],
            vec![subcommand, "--other", "/tmp/example"],
            vec![subcommand, "/tmp/l2solver-root"],
            vec![subcommand, "--root", "/tmp/a", "extra"],
        ] {
            assert!(matches!(parse(arguments), Err(ParseError::Usage(_))));
        }
    }
}

#[test]
fn usage_describes_the_public_commands() {
    let text = usage();
    assert!(text.contains("cargo xtask check"));
    assert!(text.contains("cargo xtask install"));
    assert!(text.contains("cargo xtask uninstall"));
    assert!(text.contains("cargo xtask package-review <N>"));
}

#[cfg(unix)]
use std::os::unix::ffi::OsStringExt;

#[test]
fn help_and_usage_identify_the_invalid_command() -> Result<(), Box<dyn std::error::Error>> {
    for help in ["help", "-h", "--help"] {
        assert_eq!(parse([help]), Ok(Command::Help));
    }
    for (args, reason) in [
        (vec![], "a command is required"),
        (vec!["check", "5"], "do not accept positional arguments"),
        (vec!["package-review"], "requires a review number"),
        (
            vec!["package-review", "1", "2"],
            "exactly one review number",
        ),
    ] {
        let Err(error) = parse(args) else {
            return Err("invalid command succeeded".into());
        };
        let message = error.to_string();
        assert!(message.contains(reason), "{message}");
        assert!(message.contains(usage()));
    }
    Ok(())
}
