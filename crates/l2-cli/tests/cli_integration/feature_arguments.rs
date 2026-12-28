use clap::error::ErrorKind;
use l2_cli::arguments::{CompletionShell, command, generate_completions, parse_from};

const WORKBENCH: bool = cfg!(feature = "workbench");

#[test]
fn offline_commands_remain_available() -> Result<(), clap::Error> {
    for args in [
        &["inspect", "a.pcap"][..],
        &["assess", "a.pcap"],
        &["assess", "a.pcap", "--format", "json"],
        &["wifi", "assess", "a.pcap"],
        &[
            "capture",
            "compare",
            "a.pcap",
            "--left-packet",
            "1",
            "--right-packet",
            "2",
        ],
    ] {
        parse_from(std::iter::once("l2solver").chain(args.iter().copied()))?;
    }
    Ok(())
}

#[test]
fn recovery_commands_and_aliases_follow_feature() -> Result<(), clap::Error> {
    for args in [
        &["extract", "a.pcap", "--no-cache"][..],
        &["export", "a.pcap", "--jobs", "2"],
        &["refine", "a.bin", "--progress", "never"],
        &["cache", "stats"],
        &["workbench", "extract-node", "case", "--node", "1"],
        &["workbench", "export", "case", "--node", "1"],
        &[
            "capture",
            "tcp-range",
            "a.pcap",
            "--packet",
            "1",
            "--length",
            "8",
        ],
    ] {
        let result = parse_from(std::iter::once("l2solver").chain(args.iter().copied()));
        if WORKBENCH {
            result?;
        } else {
            assert_eq!(
                result.as_ref().err().map(clap::Error::kind),
                Some(ErrorKind::InvalidSubcommand),
                "{args:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn help_follows_feature() -> Result<(), &'static str> {
    let mut root = command();
    for help in [root.render_help(), root.render_long_help()] {
        let text = help.to_string();
        assert!(text.contains("l2solver version --features"));
        for word in [
            "extract",
            "export",
            "refine",
            "cache",
            "workbench",
            "artifact recovery",
        ] {
            assert_eq!(text.contains(word), WORKBENCH, "{word}: {text}");
        }
    }
    let capture = root
        .find_subcommand_mut("capture")
        .ok_or("missing capture command")?
        .render_long_help()
        .to_string();
    assert!(capture.contains("compare"));
    assert_eq!(capture.contains("tcp-range"), WORKBENCH);
    if let Some(workbench) = root.find_subcommand_mut("workbench") {
        assert_eq!(
            workbench.find_subcommand("image-reachability").is_some(),
            cfg!(feature = "image-analysis")
        );
    }
    Ok(())
}

#[test]
fn completions_follow_feature() -> Result<(), Box<dyn std::error::Error>> {
    for shell in [
        CompletionShell::Bash,
        CompletionShell::Fish,
        CompletionShell::Zsh,
    ] {
        let mut output = Vec::new();
        generate_completions(shell, &mut output)?;
        let script = String::from_utf8(output)?;
        assert!(script.contains("compare"));
        assert_eq!(
            script.contains("image-reachability"),
            cfg!(feature = "image-analysis")
        );
        // Fish declares long options with -l instead of a leading double dash
        for word in [
            "workbench",
            "refine",
            "no-cache",
            "require-tshark",
            "tcp-range",
        ] {
            assert_eq!(script.contains(word), WORKBENCH, "{shell:?}: {word}");
        }
    }
    Ok(())
}

#[test]
fn capture_paths_require_a_separator_for_option_names() -> Result<(), clap::Error> {
    for args in [
        &["inspect"][..],
        &["assess"],
        &["wifi", "assess"],
        &["capture", "dump"],
        &[
            "capture",
            "compare",
            "--left-packet",
            "1",
            "--right-packet",
            "2",
        ],
        #[cfg(feature = "workbench")]
        &["capture", "tcp-range", "--packet", "1", "--length", "8"],
        #[cfg(feature = "workbench")]
        &["workbench", "build"],
        #[cfg(feature = "workbench")]
        &["workbench", "tshark"],
    ] {
        let parse = |tail: &[&str]| {
            parse_from(std::iter::once("l2solver").chain(args.iter().chain(tail).copied()))
        };
        for typo in ["--formatt", "-z"] {
            assert_eq!(
                parse(&[typo]).err().map(|error| error.kind()),
                Some(ErrorKind::UnknownArgument),
                "{args:?} {typo}"
            );
            parse(&["--", typo])?;
        }
        parse(&["-"])?;
    }
    Ok(())
}

#[test]
fn command_tree_exposes_nested_options_before_help() -> Result<(), &'static str> {
    let root = command();
    let fields = root
        .find_subcommand("capture")
        .and_then(|parent| parent.find_subcommand("fields"))
        .ok_or("missing capture fields")?;
    assert!(
        fields
            .get_arguments()
            .any(|arg| arg.get_long() == Some("packet"))
    );
    for name in ["assess", "survey"] {
        let assessment = root.find_subcommand(name).ok_or("missing assessment")?;
        assert!(
            assessment
                .get_arguments()
                .any(|arg| arg.get_long() == Some("summary-only"))
        );
    }
    Ok(())
}
