//! Shell scripts should advertise the same root commands as help

use l2_cli::arguments::{CompletionShell, generate_completions};

#[test]
fn completions_keep_public_capture_commands() -> Result<(), Box<dyn std::error::Error>> {
    for shell in [
        CompletionShell::Bash,
        CompletionShell::Zsh,
        CompletionShell::Fish,
    ] {
        let mut output = Vec::new();
        generate_completions(shell, &mut output)?;
        let script = String::from_utf8(output)?;

        // Match command paths because some legacy names remain public under capture
        let offered = |nested: bool, name: &str| {
            let parent = if nested { "__subcmd__capture" } else { "" };
            match shell {
                CompletionShell::Bash => script.contains(&format!("l2solver{parent},{name})")),
                CompletionShell::Zsh => {
                    script.contains(&format!("_l2solver{parent}__subcmd__{name}_commands()"))
                }
                CompletionShell::Fish => {
                    let condition = if nested {
                        "__fish_l2solver_using_subcommand capture; and not __fish_seen_subcommand_from"
                    } else {
                        "__fish_l2solver_needs_command"
                    };
                    let option = format!("-a \"{name}\"");
                    script
                        .lines()
                        .any(|line| line.contains(condition) && line.contains(&option))
                }
            }
        };
        assert!(offered(false, "capture"), "{shell:?} missing capture");
        let hidden = [
            "dev",
            "survey",
            "observe",
            "json",
            "listen",
            "wifi-listen",
            "record",
            "inspect",
        ];
        for name in hidden {
            assert!(!offered(false, name), "{shell:?} offered {name}");
        }
        for name in ["inspect", "observe", "record"] {
            assert!(offered(true, name), "{shell:?} missing capture {name}");
        }
        let flags = match shell {
            CompletionShell::Bash => ["--packet ", "--version "],
            CompletionShell::Zsh => ["--packet=", "--version["],
            CompletionShell::Fish => [" -l packet ", " -l version "],
        };
        for flag in flags {
            assert!(script.contains(flag), "{shell:?} missing {flag}");
        }
    }
    Ok(())
}
