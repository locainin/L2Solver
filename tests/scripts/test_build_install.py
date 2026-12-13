"""Exercise installer command selection without running Cargo or sudo in a test."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def fake_tools(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("source installer must be invoked as an unprivileged user")
    commands = tmp_path / "commands"
    commands.mkdir()
    stub = commands / "tool-stub"
    stub.write_text(f"#!{sys.executable}\n" + r'''
import json
import os
from pathlib import Path
import sys

name = Path(sys.argv[0]).name
args = sys.argv[1:]
base = Path(os.environ["L2_TEST_STUB_ROOT"])
with (base / "calls.jsonl").open("a") as stream:
    stream.write(json.dumps([name, *args]) + "\n")
if name == "pkg-config":
    if "--variable=completionsdir" in args:
        print(base / "prefix/share/bash-completion/completions")
elif name == "cargo" and "--version" not in args:
    (base / "built").touch()
    target = Path(os.environ.get("CARGO_TARGET_DIR", base))
    (base / "target-dir.txt").write_text(os.environ.get("CARGO_TARGET_DIR", ""))
    (base / "build-dir.txt").write_text(os.environ.get("CARGO_BUILD_BUILD_DIR", ""))
    features = [item.split("/")[-1] for item in args[args.index("--features")+1].split(",")] if "--features" in args else []
    if os.environ.get("L2_TEST_FEATURE_DRIFT"):
        features.append("workbench")
    binaries = ("l2solver", "l2solver-active", "l2solver-active-helper")
    if "l2-helper" in args:
        binaries = ("l2-capture-helper",)
    for executable in binaries:
        binary = target / executable
        completion = ",".join(sorted(features))
        binary.write_text(f"#!{sys.executable}\nimport sys\nprint('fixture 1' if '--version' in sys.argv else sys.argv[-1] + ':{completion}')\n")
        binary.chmod(0o755)
        print(json.dumps({"reason": "compiler-artifact", "executable": str(binary), "features": features if executable == "l2solver" else [], "target": {"name": executable}}))
elif name in ("cargo", "rustc"):
    print(f"{name} fixture")
elif name == "git" and os.environ.get("L2_TEST_NO_CHECKOUT"):
    print("fatal: not a git repository", file=sys.stderr)
    sys.exit(128)
elif name == "git" and "rev-parse" in args:
    print("fixture-tree" if "HEAD^{tree}" in args else "fixture-source")
elif name == "git" and "status" in args:
    print(os.environ.get("L2_TEST_GIT_STATUS", ""))
    if os.environ.get("L2_TEST_DIRTY_AFTER_BUILD") and (base / "built").exists():
        print("?? crates/l2-cli/src/created_during_build.rs")
    if os.environ.get("L2_TEST_SWAP_AFTER_BUILD") and (base / "built").exists():
        binary = Path((base / "target-dir.txt").read_text() or base) / "l2solver"
        binary.write_text(f"#!{sys.executable}\nimport sys\nprint('replacement version' if '--version' in sys.argv else 'replacement completion')\n")
        binary.chmod(0o755)
elif name == "ldd" and os.environ.get("L2_TEST_MISSING_LIBRARY") == Path(args[0]).name:
    message = "libmissing.so.0 => not found" if os.environ.get("LC_ALL") == "C" else "libmissing.so.0 => missing (localized)"
    print(message, file=sys.stderr if os.environ.get("L2_TEST_MISSING_ON_STDERR") else sys.stdout)
elif name == "ldd" and os.environ.get("L2_TEST_DYNAMIC_SQLITE") == Path(args[0]).name:
    print("libsqlite3.so.0 => /usr/lib/libsqlite3.so.0 (0x0001)")
elif name == "ldd" and os.environ.get("L2_TEST_SWAP_DURING_COPY") and Path(args[0]).name == "l2solver-active":
    binary = Path((base / "target-dir.txt").read_text() or base) / "l2solver"
    binary.write_text(f"#!{sys.executable}\nimport sys\nprint('replacement version' if '--version' in sys.argv else 'replacement completion')\n")
    binary.chmod(0o755)
''')
    stub.chmod(0o755)
    for name in ("cargo", "rustc", "cc", "git", "sudo", "ldd", "pkg-config"):
        (commands / name).symlink_to(stub)
    return tmp_path, commands


def invoke_installer(fake_tools, *options, extra_env=None):
    base, commands = fake_tools
    environment = dict(os.environ, PATH=str(commands), L2_TEST_STUB_ROOT=str(base))
    environment.update(extra_env or {})
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts/build_install.py"), "--output", str(base / "output"), "--prefix", str(base / "prefix"), *options],
        env=environment, text=True, capture_output=True, timeout=20, check=False,
    )


def calls(base):
    path = base / "calls.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def test_completion_probe_is_optional(fake_tools):
    base, commands = fake_tools
    (commands / "pkg-config").unlink()
    result = invoke_installer(fake_tools)
    assert result.returncode == 0, result.stderr
    assert (base / "output/payload/bash").is_file()


def test_canonical_payload(fake_tools):
    base, _ = fake_tools
    result = invoke_installer(fake_tools)
    assert result.returncode == 0, result.stderr
    payload = base / "output/payload"
    assert sorted(path.name for path in payload.iterdir()) == sorted([
        "l2solver", "l2solver-active", "l2solver-active-helper", "l2-capture-helper",
        "bash", "zsh", "fish", "NOTICE-JEMALLOC", "receipt.json",
    ])
    assert (payload / "NOTICE-JEMALLOC").read_bytes() == (ROOT / "NOTICE-JEMALLOC").read_bytes()
    assert all(
        (payload / name).stat().st_mode & 0o777 == 0o644
        for name in ("l2solver", "l2solver-active", "l2solver-active-helper")
    )
    manifest = json.loads((base / "output/manifest.json").read_text())
    assert manifest == {"schema": 1, "files": {
        path.name: {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "size": path.stat().st_size}
        for path in payload.iterdir()
    }}
    recorded = calls(base)
    assert not any("libpcap" in command for command in recorded)
    build = next(command for command in recorded if command[:2] == ["cargo", "build"])
    assert "--release" in build and "--locked" in build and "--bins" in build
    assert all(package in build for package in ("l2-cli", "l2-active-cli", "l2-active-linux"))
    features = build.index("--features")
    assert build[features + 1] == "l2-cli/workbench,l2-cli/live,l2-cli/playbook,l2-cli/daemon"
    assert receipt_profile(payload) == ("production", ["daemon", "live", "playbook", "workbench"])
    assert "--all-features" not in build
    assert not any(command[0] == "sudo" for command in recorded)
    for directive in (
        "--completion-dir bash=share/bash-completion/completions",
        "--completion-dir zsh=share/zsh/site-functions",
        "--completion-dir fish=share/fish/vendor_completions.d",
    ):
        assert directive in result.stdout
    receipt = json.loads((base / "output/payload/receipt.json").read_text())
    assert receipt["profile"] == "release" and receipt["live"] is True
    assert receipt["command"] == build
    assert receipt["source"] == "fixture-source" and receipt["source_tree"] == "fixture-tree"
    assert receipt["source_dirty"] is False
    assert not Path((base / "target-dir.txt").read_text()).exists()
    assert (base / "build-dir.txt").read_text() == (base / "target-dir.txt").read_text()


@pytest.mark.parametrize("name", ["l2solver", "l2solver-active", "l2solver-active-helper", "l2-capture-helper"])
@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_installer_rejects_missing_library_even_when_ldd_returns_success(fake_tools, name, stream):
    base, _ = fake_tools
    env = {"L2_TEST_MISSING_LIBRARY": name}
    if stream == "stderr":
        env["L2_TEST_MISSING_ON_STDERR"] = "1"
    result = invoke_installer(fake_tools, extra_env=env)
    assert result.returncode != 0
    assert "libmissing.so.0 => not found" in result.stderr
    assert not any(command[0] == "sudo" and "--payload" in command for command in calls(base))


def test_installer_rejects_system_sqlite_dependency_even_if_installed(fake_tools):
    base, _ = fake_tools
    result = invoke_installer(fake_tools, extra_env={"L2_TEST_DYNAMIC_SQLITE": "l2solver"})
    assert result.returncode != 0
    assert "libsqlite3.so.0" in result.stderr
    assert not any(command[0] == "sudo" and "--payload" in command for command in calls(base))


@pytest.mark.parametrize("extra_env", [
    {"L2_TEST_GIT_STATUS": " M crates/l2-cli/src/main.rs"},
    {"L2_TEST_GIT_STATUS": "M  crates/l2-cli/src/main.rs"},
    {"L2_TEST_GIT_STATUS": "?? crates/l2-cli/src/new_module.rs"},
    {"L2_TEST_DIRTY_AFTER_BUILD": "1"},
], ids=["unstaged", "staged", "untracked", "created-during-build"])
def test_installer_marks_source_changes_dirty(fake_tools, extra_env):
    base, _ = fake_tools
    result = invoke_installer(fake_tools, extra_env=extra_env)
    assert result.returncode == 0, result.stderr
    assert json.loads((base / "output/payload/receipt.json").read_text())["source_dirty"] is True


@pytest.mark.parametrize("case,extra_env,expected_fragments", [
    ("no-checkout", {"L2_TEST_NO_CHECKOUT": "1"}, ("Git checkout", "clone")),
    ("existing-output", {}, ()),
])
def test_preflight_failures_stop_before_build_or_sudo(fake_tools, case, extra_env, expected_fragments):
    base, _ = fake_tools
    if case == "existing-output":
        output = base / "output"
        output.mkdir()
        (output / "keep").write_text("original")
    result = invoke_installer(fake_tools, extra_env=extra_env)
    assert result.returncode != 0
    for fragment in expected_fragments:
        assert fragment in result.stderr
    if case == "existing-output":
        assert (base / "output/keep").read_text() == "original"
    recorded = calls(base)
    assert not any(command[:2] == ["cargo", "build"] for command in recorded)
    assert not any(command[0] == "sudo" for command in recorded)


def test_staged_main_drives_receipt_and_completion(fake_tools):
    base, _ = fake_tools
    result = invoke_installer(fake_tools, extra_env={"L2_TEST_SWAP_DURING_COPY": "1"})
    assert result.returncode == 0, result.stderr
    assert (base / "output/payload/bash").read_text().strip() == "bash:daemon,live,playbook,workbench"
    assert json.loads((base / "output/payload/receipt.json").read_text())["version"] == "fixture 1"


def test_builder_does_not_require_sudo(fake_tools):
    base, commands = fake_tools
    (commands / "sudo").unlink()
    result = invoke_installer(fake_tools)
    assert result.returncode == 0, result.stderr
    assert not any(command[0] == "sudo" for command in calls(base))


def test_changed_artifact_stops_publication(fake_tools):
    base, _ = fake_tools
    result = invoke_installer(fake_tools, extra_env={"L2_TEST_SWAP_AFTER_BUILD": "1"})
    assert result.returncode != 0
    assert not any(command[0] == "sudo" and "--payload" in command for command in calls(base))


def test_proposed_manifest_keeps_cargo_artifact_identities(script_loader, tmp_path):
    builder = script_loader("build_install_test", "scripts/build_install.py")
    for name in builder.system_install.PAYLOAD_FILES:
        (tmp_path / name).write_text("fixture")
    artifacts = {name: {"sha256": "a" * 64, "size": 123} for name in builder.BINARIES}
    manifest = builder.payload_manifest(tmp_path, artifacts)
    assert {name: manifest["files"][name] for name in builder.BINARIES} == artifacts
    assert manifest["files"]["fish"] == {
        "sha256": hashlib.sha256(b"fixture").hexdigest(), "size": len(b"fixture"),
    }


def test_builder_help_requires_independent_review():
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/build_install.py"), "--help"],
        text=True, capture_output=True, check=True,
    )
    help_text = " ".join(result.stdout.split())
    assert "independently verify" in help_text and "trusted" in help_text
    assert "--live" not in help_text


def receipt_profile(directory):
    receipt = json.loads((directory / "receipt.json").read_text())
    return receipt["install_profile"], receipt["features"]


def test_profile_round_trip(fake_tools, installer, fake_capabilities):
    base, _ = fake_tools
    prefix = base / "prefix"
    generations = {}
    for profile, features in (("reporting", []), ("lean", ["live"]), ("production", ["daemon", "live", "playbook", "workbench"])):
        result = invoke_installer(fake_tools, "--profile", profile)
        assert result.returncode == 0, result.stderr
        output = (base / "output").rename(base / profile)
        expected = installer.validate_expected_manifest(json.loads((output / "manifest.json").read_text()))
        with installer.verified_payload(output / "payload", expected) as staged:
            installer.install(staged, prefix, False)
        current = (prefix / "bin/l2solver").resolve().parent
        generations[profile] = current
        assert receipt_profile(current) == (profile, features)
        receipt = json.loads((current / "receipt.json").read_text())
        assert "--no-default-features" in receipt["command"]
        assert receipt["live"] == ("live" in features)
        helper = current / "l2-capture-helper"
        if "live" in features:
            assert helper.stat().st_mode & 0o7777 == 0o755
            assert (output / "payload" / helper.name).stat().st_mode & 0o7777 == 0o644
            assert receipt["helper_command"] in calls(base)
            assert receipt["helper_command"][2:6] == ["-p", "l2-helper", "--bin", helper.name]
        else:
            assert not helper.exists()
            assert not any("l2-helper" in command for command in calls(base))
        for shell in ("bash", "zsh", "fish"):
            assert (current / shell).read_text() == f"{shell}:{','.join(features)}\n"
        for link in installer.links(prefix):
            assert (prefix / link).resolve().parent == current

    # Reapply the original approved payload to roll back the whole generation
    installer.install(base / "reporting/payload", prefix, False)
    assert (prefix / "bin/l2solver").resolve().parent == generations["reporting"]
    assert not fake_capabilities.enabled
    installer.uninstall(prefix)
    assert not (prefix / "share/l2solver").exists()


def test_unknown_profile_stops_before_build(fake_tools):
    result = invoke_installer(fake_tools, "--profile", "unknown")
    assert "invalid choice" in result.stderr
    assert not calls(fake_tools[0])


def test_feature_drift_stops_publication(fake_tools):
    result = invoke_installer(fake_tools, "--profile", "lean", extra_env={"L2_TEST_FEATURE_DRIFT": "1"})
    assert "features differ" in result.stderr
    assert not (fake_tools[0] / "output").exists()


@pytest.mark.parametrize("profile", ["lean", "reporting"])
def test_small_profile_dependency_tree(script_loader, profile):
    builder = script_loader("build_install_test", "scripts/build_install.py")
    command = ["cargo", "tree", "--locked", "-p", "l2-cli", "--no-default-features",
               "--edges", "normal,build", "--prefix", "none"]
    if builder.PROFILES[profile]:
        command.extend(["--features", ",".join(builder.PROFILES[profile])])
    packages = {line.split()[0] for line in builder.output(*command).splitlines()}
    assert "l2-cli" in packages
    assert ("l2-live" in packages) == (profile == "lean")
    if profile == "reporting":
        assert packages.isdisjoint({"l2-active-cli", "l2-active-linux", "l2-active", "wifi-linux"})
    assert packages.isdisjoint({"l2-workbench", "rusqlite", "libsqlite3-sys", "tikv-jemallocator",
                                "tikv-jemalloc-sys", "rayon", "indicatif", "ratatui"})
