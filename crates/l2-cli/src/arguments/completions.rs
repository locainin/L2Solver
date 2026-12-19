//! Generate shell completion scripts from the active command grammar

use super::CompletionShell;
use clap_complete::Generator;
use std::io::{self, Write};

/// Write a completion script for one supported shell
///
/// # Errors
/// Returns an error when the output writer cannot accept the generated script
pub fn generate_completions(shell: CompletionShell, output: &mut impl Write) -> io::Result<()> {
    let mut parser = super::command();
    let shell = match shell {
        CompletionShell::Bash => clap_complete::Shell::Bash,
        CompletionShell::Zsh => clap_complete::Shell::Zsh,
        CompletionShell::Fish => clap_complete::Shell::Fish,
    };

    // Some shell generators ignore clap's hidden marker. Move whole public branches
    // to a fresh root before clap builds the automatic help subcommands
    let name = parser.get_name().to_owned();
    let mut command = clap::Command::new(name.clone())
        .bin_name(name)
        .args(parser.get_arguments().cloned())
        .subcommands(
            parser
                .get_subcommands_mut()
                .filter(|command| !command.is_hide_set())
                .map(std::mem::take),
        );
    if let Some(version) = parser.get_version() {
        command = command.version(version.to_owned());
    }
    command.build();
    shell.try_generate(&command, output)
}
