use clap::{Command, Subcommand};
use l2_active::{CapabilityId, EXTENDED_CAPABILITIES};
use l2_active_linux::EXTENDED_LINUX_CAPABILITIES;

use l2_active_cli::{ActiveCommand, EXTENDED_CLI_CAPABILITIES, cli_subcommand_paths};

fn assert_sorted_unique(layer: &str, capabilities: &[CapabilityId]) {
    assert!(
        capabilities
            .windows(2)
            .all(|pair| matches!(pair, [left, right] if left < right)),
        "{layer} extended-capability inventory must be sorted and unique: {capabilities:?}"
    );
}

fn has_subcommand_path(root: &Command, path: &[&str]) -> bool {
    let mut current = root;
    for segment in path {
        let Some(next) = current.find_subcommand(segment) else {
            return false;
        };
        current = next;
    }
    !path.is_empty()
}

#[test]
fn every_extended_core_capability_is_reachable_through_linux_and_cli() {
    assert_sorted_unique("core", EXTENDED_CAPABILITIES);
    assert_sorted_unique("linux", EXTENDED_LINUX_CAPABILITIES);
    assert_sorted_unique("cli", EXTENDED_CLI_CAPABILITIES);
    assert_eq!(
        EXTENDED_LINUX_CAPABILITIES, EXTENDED_CAPABILITIES,
        "typed Linux integration is incomplete"
    );
    assert_eq!(
        EXTENDED_CLI_CAPABILITIES, EXTENDED_CAPABILITIES,
        "packaged CLI integration is incomplete"
    );

    let root = ActiveCommand::augment_subcommands(Command::new("active"));
    #[cfg(target_os = "linux")]
    let mut seen_tags = std::collections::BTreeSet::new();
    for &capability in EXTENDED_CAPABILITIES {
        let paths = cli_subcommand_paths(capability);
        assert!(
            !paths.is_empty(),
            "missing packaged CLI subcommand path for {capability:?}"
        );
        for path in paths {
            assert!(
                has_subcommand_path(&root, path),
                "packaged CLI subcommand {path:?} for {capability:?} is not registered"
            );
        }
        #[cfg(target_os = "linux")]
        {
            let tags = l2_active_linux::extended_linux_tags(capability);
            assert!(
                !tags.is_empty(),
                "missing Linux helper wire tag for {capability:?}"
            );
            for &tag in tags {
                assert!(
                    seen_tags.insert(tag),
                    "duplicate Linux helper wire tag {tag} for {capability:?}"
                );
            }
        }
    }
}
