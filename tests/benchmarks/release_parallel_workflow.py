"""Check the release workflow's parallel gates and evidence handling."""

import re
import shlex
import tomllib
from collections import Counter
from itertools import pairwise
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
NEXTEST = ROOT / ".config/nextest.toml"
UPDATE = ["bash", "scripts/ci/update-ubuntu-apt.sh"]
INSTALLER_TESTS = (
    "tests/scripts/ci_update_ubuntu_apt.sh",
    "tests/scripts/ci_install_bubblewrap.sh",
    "tests/scripts/ci_install_tshark.sh",
)
TAG_CONDITION = "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"
CACHE_SAVE = "actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
CACHE_RESTORE = "actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
APPROVED_ACTIONS = {
    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1": 8,
    CACHE_SAVE: 2,
    CACHE_RESTORE: 2,
    "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9": 4,
    "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0": 1,
    "./.github/actions/cache-rust-build": 5,
    "./.github/actions/prepare-test-runner": 3,
}
RUNNER_PACKAGES = {
    "apparmor", "binutils", "build-essential", "curl", "dbus-user-session",
    "ethtool", "fish", "gnupg", "iproute2", "iputils-ping", "libcap-dev",
    "libcap2-bin", "lsb-release", "meson", "ninja-build",
    "pkg-config", "procps", "python3-pytest", "python3-pytest-subtests",
    "python3-scapy", "python3-yaml", "ripgrep", "strace", "tcpdump",
    "time", "xz-utils", "zsh",
}

# Match each redirect with its target so 2>&1>/dev/null stays two redirects
SHELL_WORD = r"""(?:[^\s;&|()<>'"\\]|'[^']*'|"(?:[^"\\]|\\.)*"|\\.)+"""
SHELL_TOKEN = re.compile(
    rf"""(?P<comment>\#.*)
      | (?P<redirect>(?:[0-9]*(?:>[>&|]?|<<<|<<-?|<[>&]?)|&>>?)\s*{SHELL_WORD})
      | (?P<separator>[;&|()])
      | (?P<word>{SHELL_WORD})
    """,
    re.VERBOSE,
)

# Only these options consume a separate argument before the next command or verb
VALUE_OPTIONS = {
    "sudo": {"-C", "--close-from", "-D", "--chdir", "-g", "--group", "-h", "--host",
             "-p", "--prompt", "-R", "--chroot", "-T", "--command-timeout", "-u", "--user"},
    "env": {"-C", "--chdir", "-S", "--split-string", "-u", "--unset"},
    "apt-get": {"-c", "--config-file", "-o", "--option", "-t", "--target-release",
                "--default-release", "-a", "--host-architecture"},
}


def shell_segments(script):
    for line in script.replace("\\\n", " ").splitlines():
        segment = []
        for token in SHELL_TOKEN.finditer(line):
            if token.lastgroup == "comment":
                break
            if token.lastgroup == "word":
                segment.append(shlex.split(token.group())[0])
            elif token.lastgroup == "separator" and segment:
                yield segment
                segment = []
        if segment:
            yield segment


def is_direct_apt_update(words):
    tokens = iter(words)
    wrapper = None
    for word in tokens:
        if wrapper and word in VALUE_OPTIONS.get(wrapper, ()):
            next(tokens, None)
        elif wrapper and word.startswith("-"):
            continue
        elif wrapper == "apt-get":
            # Only the first positional argument is the verb
            return word == "update"
        elif word in {"!", "{", "if", "then", "elif", "else", "while", "until", "do"}:
            continue
        elif not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", word):
            wrapper = word.rsplit("/", 1)[-1]
            if wrapper == "apt":
                wrapper = "apt-get"
            if wrapper not in VALUE_OPTIONS and wrapper not in {"command", "time"}:
                return False
    return False


def assert_cache_transfer(save_step, restore_step, prefix):
    save, restore = save_step["with"], restore_step["with"]
    expected = f"{prefix}-${{{{ runner.os }}}}-${{{{ github.run_id }}}}"
    assert save_step["uses"] == CACHE_SAVE
    assert restore_step["uses"] == CACHE_RESTORE
    # A failed-job rerun must reuse the successful producer from the same run
    assert save["key"] == restore["key"] == expected
    path = (
        "${{ runner.temp }}/l2solver-tests.tar.zst"
        if prefix == "nextest" else
        "${{ runner.temp }}/l2solver-dist/\n${{ runner.temp }}/l2solver-qualification/\n"
    )
    assert save["path"] == restore["path"] == path
    assert restore["fail-on-cache-miss"] is True
    assert "restore-keys" not in restore


@pytest.mark.parametrize("producer, consumer, save_name, restore_name, prefix", [
    ("prepare_tests", "tests", "Save the shared test archive", "Restore the shared test archive", "nextest"),
    ("package", "review", "Save the checked tag candidate for final review", "Restore the checked tag candidate", "candidate"),
])
def test_cache_pair(workflow_doc, step_named, producer, consumer, save_name, restore_name, prefix):
    jobs = workflow_doc["jobs"]
    save_step = step_named(jobs[producer]["steps"], save_name)
    restore_step = step_named(jobs[consumer]["steps"], restore_name)
    assert_cache_transfer(save_step, restore_step, prefix)
    assert save_step.get("if") == (TAG_CONDITION if prefix == "candidate" else None)
    assert "if" not in restore_step
    if prefix == "candidate":
        assert jobs[consumer]["if"] == TAG_CONDITION and producer in jobs[consumer]["needs"]
    else:
        assert jobs[consumer]["needs"] == producer


@pytest.mark.parametrize("both", [False, True], ids=["different-keys", "rerun-key"])
def test_cache_key_drift(workflow_doc, both):
    jobs = workflow_doc["jobs"]
    save = next(step for step in jobs["prepare_tests"]["steps"] if step.get("uses") == CACHE_SAVE)
    restore = next(step for step in jobs["tests"]["steps"] if step.get("uses") == CACHE_RESTORE)
    restore["with"]["key"] += "-${{ github.run_attempt }}"
    if both:
        save["with"]["key"] = restore["with"]["key"]
    with pytest.raises(AssertionError):
        assert_cache_transfer(save, restore, "nextest")


def test_runner_install(runner_doc, step_named, step_commands):
    install_step = step_named(runner_doc["runs"]["steps"], "Install candidate check tools")
    assert "if" not in install_step
    install = step_commands(install_step)
    assert len(install) == 2 and install[0] == UPDATE
    assert install[1][:6] == [
        "sudo", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-install-recommends",
    ]
    assert sorted(install[1][6:]) == sorted(RUNNER_PACKAGES)


def test_namespace_preflight(runner_doc, step_named, step_commands):
    steps = runner_doc["runs"]["steps"]
    probe = step_named(steps, "Permit isolated test namespaces")
    assert "if" not in probe
    active = step_commands(probe)
    load = ["sudo", "apparmor_parser", "--replace", "$namespace_profile"]
    namespace = ["unshare", "--user", "--map-root-user", "--net", "--mount", "--pid", "--mount-proc", "--fork", "true"]
    assert load in active and namespace in active and active.index(load) < active.index(namespace)
    assert any(command[0] == "/proc/self/fd/3" and "--bind-fd" in command for command in active)
    services = step_named(steps, "Prepare isolated-test user services")
    assert "if" not in services
    assert ["sudo", "systemctl", "start", "user@$test_uid.service"] in step_commands(services)


def test_build_dependencies(workflow_doc, step_commands):
    for role in ("prepare_tests", "quality", "compatibility", "fuzz"):
        steps = workflow_doc["jobs"][role]["steps"]
        install = next(step for step in steps if "compiler" in step.get("name", "") and step["name"].startswith("Install"))
        active = step_commands(install)
        assert "if" not in install
        assert active[0][:3] == ["rustup", "toolchain", "install"]
        assert active[1][:2] == ["rustup", "default"]
        # Only the quality job needs additional packages for installer tests
        assert active[2:] == ([
            UPDATE, ["sudo", "apt-get", "install", "-y", "--no-install-recommends", "xz-utils"]
        ] if role == "quality" else [])


def test_merge_revision(workflow_doc, all_steps):
    assert set(workflow_doc["on"]["pull_request"]["branches"]) == {"dev", "master"}
    # The checkout default uses GitHub's synthetic merge revision for pull requests
    checkouts = [step for step in all_steps(workflow_doc) if step.get("uses", "").startswith("actions/checkout@")]
    assert checkouts
    for checkout in checkouts:
        assert "ref" not in checkout.get("with", {})
        assert checkout.get("with", {}).get("persist-credentials") is False
    assert workflow_doc["permissions"] == {"contents": "read"}


def test_shared_archive(workflow_doc, step_named):
    jobs = workflow_doc["jobs"]
    archive_run = step_named(jobs["prepare_tests"]["steps"], "Archive all workspace test targets")["run"]
    assert "cargo nextest archive --workspace --all-targets --all-features --locked" in archive_run
    assert "--build-jobs" not in archive_run

    tests = jobs["tests"]
    assert tests["needs"] == "prepare_tests"
    assert tests["strategy"] == {"fail-fast": False, "matrix": {"shard": list(range(1, 9))}}
    nextest_run = step_named(tests["steps"], "Run workspace tests with Nextest")["run"]
    for flag in (
        "--archive-file", '--extract-to "$GITHUB_WORKSPACE"', "--partition hash:${{ matrix.shard }}/8",
        "--test-threads 2", "--no-fail-fast", "--no-tests fail",
        "--status-level slow", "--final-status-level slow",
    ):
        assert flag in nextest_run
    upload = step_named(tests["steps"], "Upload test results")
    assert upload.get("if") == "always()" and "junit.xml" in upload["with"]["path"]


def test_checkpoint_priority(workflow_doc, step_named):
    with NEXTEST.open("rb") as config:
        profile = tomllib.load(config)["profile"]["ci"]
    assert "--profile ci" in step_named(workflow_doc["jobs"]["tests"]["steps"], "Run workspace tests with Nextest")["run"]
    assert profile["overrides"] == [{"filter": "test(::relational_interrupt::)", "priority": 100}]


def test_scoped_runner_fixture(workflow_doc, step_named):
    for role, step, payload in (
        ("tests", "Run workspace tests with Nextest", "cargo nextest run"),
        ("package", "Check packaged executable and record blocked release work", "/usr/bin/python3 -m benchmarks.qualification"),
    ):
        command = step_named(workflow_doc["jobs"][role]["steps"], step)["run"]
        assert "systemd-run --user --scope --quiet" in command
        for control in ("TasksMax", "MemoryMax", "MemoryHigh", "MemorySwapMax"):
            assert f"--property={control}=infinity" in command
        assert "--wait" not in command.split()
        assert command.index("systemd-run") < command.index(payload)


def test_independent_python_job(workflow_doc, workflow_text, step_named):
    python = workflow_doc["jobs"]["python"]
    assert "needs" not in python and python["runs-on"] == "ubuntu-24.04"
    assert python["env"]["CARGO_INCREMENTAL"] == "0"
    assert any(step.get("uses") == "./.github/actions/prepare-test-runner" for step in python["steps"])
    compiler_run = step_named(python["steps"], "Install the qualified compiler")["run"]
    assert "rustup toolchain install 1.99.1 --profile minimal" in compiler_run
    assert "rustup default 1.99.1" in compiler_run

    command = (
        "/usr/bin/python3 -m pytest -q tests/benchmarks tests/scripts tests/lab/linux "
        '-p subtests --junitxml="$RUNNER_TEMP/python-regressions.xml"'
    )
    discovery = step_named(python["steps"], "Check Rust benchmark discovery")
    assert discovery["run"] == "cargo test --locked -p xtask --test offline -- --ignored"
    run_step = step_named(python["steps"], "Run Python benchmark regressions")["run"]
    assert command in " ".join(run_step.split())
    assert " ".join(workflow_text.split()).count(command) == 1

    upload = step_named(python["steps"], "Upload Python test results")
    assert upload.get("if") == "always()"
    assert upload["uses"].startswith("actions/upload-artifact@")
    assert "python-regressions.xml" in upload["with"]["path"]
    assert upload["with"]["if-no-files-found"] == "ignore"


def test_delegated_cgroup_cases(workflow_doc, step_named):
    run = step_named(workflow_doc["jobs"]["package"]["steps"], "Qualify delegated-scope Python cases")["run"]
    for fragment in (
        "for variant in explicit default; do",
        "test_owned_scope_records_resolved_working_directory[$variant]",
        "L2_TEST_DELEGATED_SCOPE=1",
        "test_real_runner_samples_live_unlinked_spool_and_process",
    ):
        assert fragment in run


def test_source_bound_candidate(workflow_doc, step_named, step_index):
    steps = workflow_doc["jobs"]["package"]["steps"]
    assert (
        step_index(steps, "Build Linux release candidate")
        < step_index(steps, "Qualify real executable installation privately")
        < step_index(steps, "Check generated completion syntax")
    )
    build_run = step_named(steps, "Build Linux release candidate")["run"]
    assert "/usr/bin/python3 -m benchmarks.package_release" in build_run
    assert '--output-directory "$RUNNER_TEMP/l2solver-dist"' in build_run
    assert "--binary" not in build_run
    assert 'tar -xzf "$RUNNER_TEMP/l2solver-dist/l2solver-x86_64-unknown-linux-gnu.tar.gz"' in build_run
    assert all(step.get("name") != "Package build provenance and checksum" for step in steps)

    install = step_named(steps, "Qualify real executable installation privately")
    assert "runner.temp }}/l2solver-candidate" in install["env"]["L2_TEST_INSTALL_BINARIES"]
    for fragment in (
        "test_real_binaries_install_run_upgrade_and_uninstall_in_private_namespace",
        '--junitxml="$INSTALLER_JUNIT"',
        'case.find("skipped")',
        "installer qualification must execute exactly one passing case",
    ):
        assert fragment in install["run"]
    assert "real-installer.xml" in step_named(steps, "Upload diagnostic receipts")["with"]["path"]


def test_tag_review_gates(workflow_doc, step_named):
    jobs = workflow_doc["jobs"]
    review = jobs["review"]
    assert review["needs"] == ["tests", "python", "quality", "compatibility", "dependencies", "fuzz", "package"]
    assert review["if"] == TAG_CONDITION
    upload = step_named(review["steps"], "Upload unqualified review candidate")
    assert "unqualified-review" in upload["with"]["name"]

    # Failed package checks must still leave any reports already produced
    receipts = step_named(jobs["package"]["steps"], "Upload diagnostic receipts")
    assert receipts.get("if") == "always()"
    assert receipts["with"]["if-no-files-found"] == "ignore"
    paths = [line.strip() for line in receipts["with"]["path"].splitlines() if line.strip()]
    assert any("qualification.json" in line for line in paths)
    assert all("python-regressions.xml" not in line for line in paths)
    assert "${{ runner.temp }}/l2solver-qualification/" not in paths


def test_compiler_matrix(workflow_doc, step_named):
    jobs = workflow_doc["jobs"]
    for name in ("prepare_tests", "python", "quality", "dependencies", "package"):
        assert any("rustup toolchain install 1.99.1" in step.get("run", "") for step in jobs[name]["steps"])
    compat = jobs["compatibility"]
    assert compat["strategy"]["matrix"]["toolchain"] == ["1.96.0", "stable"]
    assert any("cargo check --workspace --all-targets --all-features --locked" in step.get("run", "") for step in compat["steps"])
    fuzz = jobs["fuzz"]
    assert any("nightly-2026-08-01" in step.get("run", "") for step in fuzz["steps"])
    assert any("cargo test --manifest-path fuzz/Cargo.toml --tests --locked" in step.get("run", "") for step in fuzz["steps"])


def test_cache_scope_and_timeouts(workflow_doc, cache_text):
    # The pinned action keys by compiler, host, manifests and both lockfiles
    for fragment in (
        "shared-key: ${{ inputs.role }}",
        "cache-targets: ${{ inputs.role != 'package' }}",
        'cache-bin: "false"',
        "save-if: ${{ github.ref == 'refs/heads/dev' }}",
    ):
        assert fragment in cache_text
    jobs = workflow_doc["jobs"]
    for name in ("prepare_tests", "quality", "compatibility", "fuzz", "package"):
        assert any(step.get("uses") == "./.github/actions/cache-rust-build" for step in jobs[name]["steps"])
    fuzz_cache = next(step for step in jobs["fuzz"]["steps"] if step.get("uses") == "./.github/actions/cache-rust-build")
    assert fuzz_cache["with"]["workspace"] == "fuzz -> target"
    for name in ("prepare_tests", "tests", "python", "quality", "compatibility", "dependencies", "fuzz", "package", "review"):
        assert jobs[name]["timeout-minutes"] == 20


def test_debug_profiles(workflow_doc, workflow_text):
    jobs = workflow_doc["jobs"]
    for name in ("prepare_tests", "tests", "quality"):
        env = jobs[name]["env"]
        assert env["CARGO_PROFILE_DEV_DEBUG"] == "0"
        assert env["CARGO_PROFILE_TEST_DEBUG"] == "0"
        assert env["CARGO_INCREMENTAL"] == "0"
    # The shipping build keeps the release profile declared by the workspace
    assert "CARGO_PROFILE_RELEASE_DEBUG" not in workflow_text
    assert "CARGO_PROFILE_DEV_DEBUG" not in jobs["package"].get("env", {})


def test_runner_preflight(workflow_doc, runner_doc, runner_text, step_named, step_commands):
    for role, consumer in (
        ("tests", "Run workspace tests with Nextest"),
        ("python", "Run Python benchmark regressions"),
        ("package", "Qualify delegated-scope Python cases"),
    ):
        steps = workflow_doc["jobs"][role]["steps"]
        setup = next(step for step in steps if step.get("uses") == "./.github/actions/prepare-test-runner")
        assert "if" not in setup and steps.index(setup) < steps.index(step_named(steps, consumer))
    steps = runner_doc["runs"]["steps"]
    for name, script in (
        ("Install Bubblewrap", "scripts/ci/install-bubblewrap.sh"),
        ("Install TShark", "scripts/ci/install-tshark.sh"),
    ):
        install = step_named(steps, name)
        assert "if" not in install and step_commands(install) == [["bash", script]]
    assert "apparmor_restrict_unprivileged_userns" not in runner_text


def test_ubuntu_apt_updates(workflow_doc, runner_doc, all_steps):
    for step in all_steps(workflow_doc, runner_doc):
        for command in shell_segments(step.get("run", "")):
            assert not is_direct_apt_update(command)


def test_installer_tests_run_once(workflow_doc, runner_doc, step_named, step_commands, all_steps):
    step = step_named(workflow_doc["jobs"]["quality"]["steps"], "Test CI installers")
    assert "if" not in workflow_doc["jobs"]["quality"] and "if" not in step
    assert "quality" in workflow_doc["jobs"]["review"]["needs"]
    assert step_commands(step) == [["bash", script] for script in INSTALLER_TESTS]
    # Other jobs and the composite action install real tools without rerunning mocks
    for candidate in all_steps(workflow_doc, runner_doc):
        if candidate is not step:
            for command in shell_segments(candidate.get("run", "")):
                assert not set(INSTALLER_TESTS).intersection(command)


@pytest.mark.parametrize("script", [
    "# sudo apt-get update",
    "echo apt-get update",
    "printf '%s' 'apt-get update'",
    "echo '{ sudo apt-get update>/dev/null; }'",
    "2>/dev/null echo sudo apt-get update",
    "sudo apt-get '>' log update",
    "sudo apt-get 2 >/dev/null update",
    "sudo apt-get >update install",
    "echo ';' sudo apt-get update",
    "sudo apt-get -t noble install update",
])
def test_apt_decoys(script):
    assert not any(map(is_direct_apt_update, shell_segments(script)))


@pytest.mark.parametrize("script", [
    "sudo apt update",
    "sudo apt-get update",
    "sudo apt-get update; build",
    "sudo apt-get update>/dev/null",
    "2>/dev/null sudo apt-get update",
    "sudo apt-get 2>/dev/null update",
    "sudo apt-get 2>&1>/dev/null update",
    'sudo >>"build log" apt-get 2>&1 update',
    "true && </dev/null sudo apt-get update",
    "{ sudo apt-get update; }",
    "sudo apt-get -t noble update",
    "sudo apt-get -q update",
    "sudo -u root apt-get update",
    "/usr/bin/env sudo /usr/bin/apt-get -q update",
    "if sudo apt-get update; then true; fi",
])
def test_direct_apt_updates(script):
    assert any(map(is_direct_apt_update, shell_segments(script)))


def test_action_pins(workflow_doc, workflow_text, runner_doc, cache_doc, all_steps):
    def count_pins(doc):
        return Counter(step["uses"] for step in all_steps(doc, runner_doc, cache_doc) if "uses" in step)

    assert count_pins(workflow_doc) == APPROVED_ACTIONS
    checkout = next(pin for pin in APPROVED_ACTIONS if pin.startswith("actions/checkout@"))
    decoy = workflow_text.replace(f"uses: {checkout}", f"uses: actions/checkout@main # uses: {checkout}", 1)
    assert count_pins(yaml.safe_load(decoy)) != APPROVED_ACTIONS


def test_release_candidate_exercises_passive_sibling(workflow_doc, step_named):
    steps = workflow_doc["jobs"]["package"]["steps"]
    smoke = step_named(steps, "Check packaged passive capture and reports")
    assert "tests/lab/namespace.sh" in smoke["run"]
    assert "l2-capture-helper" in smoke["run"]
    assert "report_shell_terminal.py" in smoke["run"]
    assert "benchmarks.cli_resources" in smoke["run"]
    assert steps.index(step_named(steps, "Build Linux release candidate")) < steps.index(smoke)


def test_offline_cli_gate_covers_saved_histories(workflow_doc, step_named):
    steps = workflow_doc["jobs"]["quality"]["steps"]
    gate = step_named(steps, "Check CLI without the recovery workbench")
    args = shlex.split(gate["run"])
    assert "--no-default-features" in args
    suites = {name for flag, name in pairwise(args) if flag == "--test"}
    assert {"cli", "history", "dhcp_history", "change_history", "air_history"} <= suites


def test_workbench_without_image_analysis(workflow_doc, step_named):
    steps = workflow_doc["jobs"]["quality"]["steps"]
    gate = step_named(steps, "Test workbench without image analysis")
    assert "if" not in gate and not gate.get("continue-on-error")
    # The shared test archive enables every feature, including the optional PNG decoder
    assert shlex.split(gate["run"]) == [
        "cargo", "test", "--locked", "-p", "l2-workbench", "--no-default-features",
        "--lib", "--test", "artifact",
    ]
