"""Check the release workflow's parallel gates and evidence handling."""

import re
import shlex
import tomllib
from collections import Counter
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/release-linux.yml"
RUNNER_SETUP = ROOT / ".github/actions/prepare-test-runner/action.yml"
CACHE_SETUP = ROOT / ".github/actions/cache-rust-build/action.yml"
NEXTTEST = ROOT / ".config/nextest.toml"
UPDATE = ["bash", "scripts/ci/update-ubuntu-apt.sh"]
INSTALLER_TESTS = (
    "tests/scripts/test_ci_update_ubuntu_apt.sh",
    "tests/scripts/test_ci_install_bubblewrap.sh",
    "tests/scripts/test_ci_install_tshark.sh",
)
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
    "libcap2-bin", "libpcap-dev", "lsb-release", "meson", "ninja-build",
    "pkg-config", "procps", "python3-pytest", "python3-pytest-subtests",
    "python3-scapy", "python3-yaml", "ripgrep", "strace", "tcpdump",
    "xz-utils", "zsh",
}


def load_yaml(path):
    return yaml.safe_load(path.read_text())


def step_named(steps, name):
    matches = [step for step in steps if step.get("name") == name]
    assert len(matches) == 1, f"expected one step named {name}"
    return matches[0]


def commands(step):
    # The checked install steps contain simple commands, not shell control flow
    lines = step["run"].replace("\\\n", " ").splitlines()
    return [words for line in lines if (words := shlex.split(line, comments=True))]


def all_steps(*documents):
    for document in documents:
        if "jobs" in document:
            for job in document["jobs"].values():
                yield from job["steps"]
        else:
            yield from document["runs"]["steps"]


# Match each redirect with its target so 2>&1>/dev/null stays two redirects
SHELL_WORD = r"""(?:[^\s;&|()<>'"\\]|'[^']*'|"(?:[^"\\]|\\.)*"|\\.)+"""
SHELL_TOKEN = re.compile(
    rf"""(?P<comment>\#.*)
      | (?P<redirect>(?:[0-9]*(?:>[>&|]?|<<<|<<-?|<[>&]?)|&>>?)\s*{SHELL_WORD})
      | (?P<separator>[;&|()])
      | (?P<word>{SHELL_WORD})
    """, re.VERBOSE,
)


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


# Only these options consume a separate argument before the next command or verb
VALUE_OPTIONS = {
    "sudo": {"-C", "--close-from", "-D", "--chdir", "-g", "--group", "-h", "--host",
             "-p", "--prompt", "-R", "--chroot", "-T", "--command-timeout", "-u", "--user"},
    "env": {"-C", "--chdir", "-S", "--split-string", "-u", "--unset"},
    "apt-get": {"-c", "--config-file", "-o", "--option", "-t", "--target-release",
                "--default-release", "-a", "--host-architecture"},
}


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


@pytest.mark.parametrize("producer, consumer, save_name, restore_name, prefix", [
    ("prepare_tests", "tests", "Save the shared test archive", "Restore the shared test archive", "nextest"),
    ("package", "review", "Save the checked tag candidate for final review", "Restore the checked tag candidate", "candidate"),
])
def test_cache_pair(producer, consumer, save_name, restore_name, prefix):
    jobs = load_yaml(WORKFLOW)["jobs"]
    save_step = step_named(jobs[producer]["steps"], save_name)
    restore_step = step_named(jobs[consumer]["steps"], restore_name)
    assert_cache_transfer(save_step, restore_step, prefix)
    condition = "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"
    assert save_step.get("if") == (condition if prefix == "candidate" else None)
    assert "if" not in restore_step
    if prefix == "candidate":
        assert jobs[consumer]["if"] == condition and producer in jobs[consumer]["needs"]
    else:
        assert jobs[consumer]["needs"] == producer


def assert_cache_transfer(save_step, restore_step, prefix):
    save = save_step["with"]
    restore = restore_step["with"]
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


@pytest.mark.parametrize("both", [False, True], ids=["different-keys", "rerun-key"])
def test_cache_key_drift(both):
    jobs = load_yaml(WORKFLOW)["jobs"]
    save = next(step for step in jobs["prepare_tests"]["steps"] if step.get("uses") == CACHE_SAVE)
    restore = next(step for step in jobs["tests"]["steps"] if step.get("uses") == CACHE_RESTORE)
    restore["with"]["key"] += "-${{ github.run_attempt }}"
    if both:
        save["with"]["key"] = restore["with"]["key"]
    with pytest.raises(AssertionError):
        assert_cache_transfer(save, restore, "nextest")


def test_runner_install():
    runner = load_yaml(RUNNER_SETUP)
    steps = runner["runs"]["steps"]
    install_step = step_named(steps, "Install candidate check tools")
    assert "if" not in install_step
    install = commands(install_step)
    assert len(install) == 2 and install[0] == UPDATE
    assert install[1][:6] == [
        "sudo", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y",
        "--no-install-recommends",
    ]
    assert sorted(install[1][6:]) == sorted(RUNNER_PACKAGES)


def test_namespace_preflight():
    runner = load_yaml(RUNNER_SETUP)
    steps = runner["runs"]["steps"]
    probe = step_named(steps, "Permit isolated test namespaces")
    assert "if" not in probe
    active = commands(probe)
    load = ["sudo", "apparmor_parser", "--replace", "$namespace_profile"]
    namespace = ["unshare", "--user", "--map-root-user", "--net", "--mount", "--pid", "--mount-proc", "--fork", "true"]
    assert load in active and namespace in active
    assert active.index(load) < active.index(namespace)
    assert any(command[0] == "/proc/self/fd/3" and "--bind-fd" in command for command in active)
    services = step_named(steps, "Prepare isolated-test user services")
    assert "if" not in services
    assert ["sudo", "systemctl", "start", "user@$test_uid.service"] in commands(services)


def test_build_dependencies():
    workflow = load_yaml(WORKFLOW)
    for role in ("prepare_tests", "quality", "compatibility", "fuzz"):
        steps = workflow["jobs"][role]["steps"]
        install = next(step for step in steps if step.get("name", "").endswith("and build dependencies"))
        active = commands(install)
        assert "if" not in install and len(active) == 4
        assert active[0][:3] == ["rustup", "toolchain", "install"]
        assert active[1][:2] == ["rustup", "default"]
        assert active[2] == UPDATE
        assert active[3][:3] == ["sudo", "apt-get", "install"]
        assert "libpcap-dev" in active[3]


def job(name):
    workflow = WORKFLOW.read_text()
    match = re.search(rf"(?ms)^  {name}:\n(.*?)(?=^  [a-z_]+:\n|\Z)", workflow)
    assert match, f"missing {name} job"
    return match.group(1)


def test_merge_revision():
    workflow = WORKFLOW.read_text()
    pull_request = re.search(
        r"(?ms)^  pull_request:\n(.*?)(?=^  [a-z_]+:|^permissions:)",
        workflow,
    )
    assert pull_request, "integration checks require the pull_request event"
    targets = re.findall(r'^      - "([^"]+)"$', pull_request.group(1), re.MULTILINE)
    assert set(targets) == {"dev", "master"}
    # The checkout default uses GitHub's synthetic merge revision for pull requests
    for checkout in re.finditer(
        r"(?ms)^      - name: Check out the requested commit\n(.*?)(?=^      -|\Z)",
        workflow,
    ):
        assert not re.search(r"(?m)^\s+ref:", checkout.group(1))
    assert "permissions:\n  contents: read" in workflow


def test_shared_archive():
    build = job("prepare_tests")
    tests = job("tests")
    assert "cargo nextest archive --workspace --all-targets --all-features --locked" in build
    assert "--build-jobs" not in build
    assert "needs: prepare_tests" in tests
    assert "shard: [1, 2, 3, 4, 5, 6, 7, 8]" in tests
    assert "fail-fast: false" in tests
    assert "--archive-file" in tests
    assert '--extract-to "$GITHUB_WORKSPACE"' in tests
    assert "--partition hash:${{ matrix.shard }}/8" in tests
    assert "--test-threads 2" in tests
    assert "--no-fail-fast" in tests
    assert "--no-tests fail" in tests
    assert "--status-level slow" in tests
    assert "--final-status-level slow" in tests
    assert "if: always()" in tests
    assert "junit.xml" in tests


def test_checkpoint_priority():
    with NEXTTEST.open("rb") as config:
        profile = tomllib.load(config)["profile"]["ci"]
    assert "--profile ci" in job("tests")
    assert profile["overrides"] == [
        {"filter": "test(::relational_interrupt::)", "priority": 100}
    ]


def test_scoped_runner_fixture():
    for role, step, payload in (
        ("tests", "Run workspace tests with Nextest", "cargo nextest run"),
        ("package", "Check packaged executable and record blocked release work", "/usr/bin/python3 -m benchmarks.qualification"),
    ):
        commands = job(role)
        command = commands[commands.index(f"- name: {step}"):]
        command = command.split("\n      - name:", 1)[0]
        assert "systemd-run --user --scope --quiet" in command
        for control in ("TasksMax", "MemoryMax", "MemoryHigh", "MemorySwapMax"):
            assert f"--property={control}=infinity" in command
        assert "--wait" not in command.split()
        assert command.index("systemd-run") < command.index(payload)


def test_independent_python_job():
    python = job("python")
    assert "needs:" not in python
    assert "runs-on: ubuntu-24.04" in python
    assert "Check out the requested commit" in python
    assert "persist-credentials: false" in python
    assert "rustup toolchain install 1.99.1 --profile minimal" in python
    assert "rustup default 1.99.1" in python
    assert "uses: ./.github/actions/prepare-test-runner" in python
    assert 'CARGO_INCREMENTAL: "0"' in python

    command = (
        "/usr/bin/python3 -m pytest -q tests/benchmarks tests/scripts tests/crates "
        '-p subtests --junitxml="$RUNNER_TEMP/python-regressions.xml"'
    )
    assert command in " ".join(python.split())
    assert " ".join(WORKFLOW.read_text().split()).count(command) == 1

    receipt_step = python.split("- name: Upload Python test results", 1)[1]
    assert "if: always()" in receipt_step
    assert "actions/upload-artifact@" in receipt_step
    assert "python-regressions.xml" in receipt_step
    assert "if-no-files-found: ignore" in receipt_step


def test_delegated_cgroup_cases():
    package = job("package")
    assert "for variant in explicit default; do" in package
    assert "test_owned_scope_records_resolved_working_directory[$variant]" in package
    assert "L2_TEST_DELEGATED_SCOPE=1" in package
    assert "test_real_runner_samples_live_unlinked_spool_and_process" in package


def test_source_bound_candidate():
    package = job("package")
    build = package.index("- name: Build Linux release candidate")
    install = package.index("- name: Qualify real executable installation privately")
    completions = package.index("- name: Check generated completion syntax")
    assert build < install < completions
    build_step = package[build:install]
    assert "/usr/bin/python3 -m benchmarks.package_release" in build_step
    assert '--output-directory "$RUNNER_TEMP/l2solver-dist"' in build_step
    assert "--binary" not in build_step
    assert 'tar -xzf "$RUNNER_TEMP/l2solver-dist/l2solver-x86_64-unknown-linux-gnu.tar.gz"' in build_step
    assert "Package build provenance and checksum" not in package
    step = package[install:completions]
    assert "L2_TEST_INSTALL_BINARIES:" in step
    assert "runner.temp }}/l2solver-candidate" in step
    assert "test_real_binaries_install_run_upgrade_and_uninstall_in_private_namespace" in step
    assert '--junitxml="$INSTALLER_JUNIT"' in step
    assert 'case.find("skipped")' in step
    assert "installer qualification must execute exactly one passing case" in step
    receipts = package.split("- name: Upload diagnostic receipts", 1)[1]
    assert "real-installer.xml" in receipts


def test_tag_review_gates():
    review = job("review")
    assert "needs: [tests, python, quality, compatibility, dependencies, fuzz, package]" in review
    assert "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')" in review
    assert "Upload unqualified review candidate" in review
    assert "unqualified-review" in review
    # Failed package checks must still leave any reports already produced
    package = job("package")
    receipt_step = package.split("- name: Upload diagnostic receipts", 1)[1].split("\n      - name:", 1)[0]
    assert "if: always()" in receipt_step
    assert "qualification.json" in receipt_step
    assert "python-regressions.xml" not in receipt_step
    assert not re.search(r"(?m)^\s*\$\{\{ runner.temp \}\}/l2solver-qualification/$", receipt_step)
    assert "if-no-files-found: ignore" in receipt_step


def test_compiler_matrix():
    for name in ("prepare_tests", "python", "quality", "dependencies", "package"):
        assert "rustup toolchain install 1.99.1" in job(name)
    compatibility = job("compatibility")
    assert "toolchain: [1.96.0, stable]" in compatibility
    assert "cargo check --workspace --all-targets --all-features --locked" in compatibility
    fuzz = job("fuzz")
    assert "nightly-2026-08-01" in fuzz
    assert "cargo test --manifest-path fuzz/Cargo.toml --tests --locked" in fuzz


def test_cache_scope_and_timeouts():
    cache = CACHE_SETUP.read_text()
    # The pinned action keys by compiler, host, manifests and both lockfiles
    assert "shared-key: ${{ inputs.role }}" in cache
    assert "cache-targets: ${{ inputs.role != 'package' }}" in cache
    assert 'cache-bin: "false"' in cache
    assert "save-if: ${{ github.ref == 'refs/heads/dev' }}" in cache
    for name in ("prepare_tests", "quality", "compatibility", "fuzz", "package"):
        assert "uses: ./.github/actions/cache-rust-build" in job(name)
    assert 'workspace: "fuzz -> target"' in job("fuzz")
    for name in ("prepare_tests", "tests", "python", "quality", "compatibility", "dependencies", "fuzz", "package", "review"):
        assert "timeout-minutes: 20" in job(name)


def test_debug_profiles():
    for name in ("prepare_tests", "tests", "quality"):
        selected_job = job(name)
        assert 'CARGO_PROFILE_DEV_DEBUG: "0"' in selected_job
        assert 'CARGO_PROFILE_TEST_DEBUG: "0"' in selected_job
        assert 'CARGO_INCREMENTAL: "0"' in selected_job
    # The shipping build keeps the release profile declared by the workspace
    assert "CARGO_PROFILE_RELEASE_DEBUG" not in WORKFLOW.read_text()
    assert "CARGO_PROFILE_DEV_DEBUG" not in job("package")


def test_runner_preflight():
    workflow = load_yaml(WORKFLOW)
    for role, consumer in (
        ("tests", "Run workspace tests with Nextest"),
        ("python", "Run Python benchmark regressions"),
        ("package", "Qualify delegated-scope Python cases"),
    ):
        steps = workflow["jobs"][role]["steps"]
        setup = next(step for step in steps if step.get("uses") == "./.github/actions/prepare-test-runner")
        assert "if" not in setup
        assert steps.index(setup) < steps.index(step_named(steps, consumer))
    runner = load_yaml(RUNNER_SETUP)
    steps = runner["runs"]["steps"]
    for name, script in (
        ("Install Bubblewrap", "scripts/ci/install-bubblewrap.sh"),
        ("Install TShark", "scripts/ci/install-tshark.sh"),
    ):
        install = step_named(steps, name)
        assert "if" not in install and commands(install) == [["bash", script]]
    assert "apparmor_restrict_unprivileged_userns" not in RUNNER_SETUP.read_text()


def test_ubuntu_apt_updates():
    workflow = load_yaml(WORKFLOW)
    runner = load_yaml(RUNNER_SETUP)
    for step in all_steps(workflow, runner):
        for command in shell_segments(step.get("run", "")):
            assert not is_direct_apt_update(command)


def test_installer_tests_run_once():
    workflow = load_yaml(WORKFLOW)
    step = step_named(workflow["jobs"]["quality"]["steps"], "Test CI installers")
    assert "if" not in workflow["jobs"]["quality"] and "if" not in step
    assert "quality" in workflow["jobs"]["review"]["needs"]
    assert commands(step) == [["bash", script] for script in INSTALLER_TESTS]
    # Other jobs and the composite action install real tools without rerunning mocks
    for candidate in all_steps(workflow, load_yaml(RUNNER_SETUP)):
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


def action_pins(workflow):
    steps = all_steps(workflow, load_yaml(RUNNER_SETUP), load_yaml(CACHE_SETUP))
    return Counter(step["uses"] for step in steps if "uses" in step)


def test_action_pins():
    assert action_pins(load_yaml(WORKFLOW)) == APPROVED_ACTIONS


def test_commented_pin():
    checkout = next(pin for pin in APPROVED_ACTIONS if pin.startswith("actions/checkout@"))
    decoy = WORKFLOW.read_text().replace(f"uses: {checkout}", f"uses: actions/checkout@main # uses: {checkout}", 1)
    assert action_pins(yaml.safe_load(decoy)) != APPROVED_ACTIONS
