"""Verify release workflow security, caching, and consolidated test contracts."""

import re
import shlex
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
NEXTEST = ROOT / ".config/nextest.toml"
PASSIVE_CODECS = ROOT / ".github/workflows/passive-codecs.yml"
TAG_CONDITION = "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"
CACHE_SAVE = "actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
CACHE_RESTORE = "actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
APPROVED_ACTIONS = {
    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    CACHE_SAVE,
    CACHE_RESTORE,
    "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0",
    "./.github/actions/cache-rust-build",
    "./.github/actions/prepare-test-runner",
}
INSTALLER_TESTS = (
    "tests/scripts/ci_update_ubuntu_apt.sh",
    "tests/scripts/ci_install_apt_packages.sh",
    "tests/scripts/ci_install_bubblewrap.sh",
    "tests/scripts/ci_install_tshark.sh",
)


def assert_cache_transfer(save_step, restore_step, prefix):
    save, restore = save_step["with"], restore_step["with"]
    expected = f"{prefix}-${{{{ runner.os }}}}-${{{{ github.run_id }}}}"
    assert save_step["uses"] == CACHE_SAVE
    assert restore_step["uses"] == CACHE_RESTORE
    # A failed-job rerun must reuse the successful producer from the same run
    assert save["key"] == restore["key"] == expected
    paths = (
        ["${{ runner.temp }}/l2solver-tests.tar.zst"]
        if prefix == "nextest"
        else ["${{ runner.temp }}/l2solver-dist/"]
    )
    assert save["path"].splitlines() == restore["path"].splitlines() == paths
    assert restore["fail-on-cache-miss"] is True
    assert "restore-keys" not in restore


@pytest.mark.parametrize(
    "producer, consumer, save_name, restore_name, prefix",
    [
        ("prepare_tests", "tests", "Save the shared test archive", "Restore the shared test archive", "nextest"),
        ("package", "review", "Save the checked tag candidate for final review", "Restore the checked tag candidate", "candidate"),
    ],
)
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
        assert producer in jobs[consumer]["needs"]


def test_action_pins_and_permissions(workflow_doc, runner_doc, cache_doc, all_steps):
    assert workflow_doc["permissions"] == {"contents": "read"}
    assert set(workflow_doc["on"]["pull_request"]["branches"]) == {"dev", "master"}
    uses = [step["uses"] for step in all_steps(workflow_doc, runner_doc, cache_doc) if "uses" in step]
    assert uses and set(uses) <= APPROVED_ACTIONS
    for step in all_steps(workflow_doc):
        if step.get("uses", "").startswith("actions/checkout@"):
            assert "ref" not in step.get("with", {})
            assert step.get("with", {}).get("persist-credentials") is False


def test_runner_caches_bubblewrap_and_configures_namespaces(runner_doc, runner_text, step_named):
    steps = runner_doc["runs"]["steps"]
    restore = step_named(steps, "Restore cached Bubblewrap binary")
    save = step_named(steps, "Save cached Bubblewrap binary")
    install = step_named(steps, "Install Bubblewrap")
    assert restore["uses"] == CACHE_RESTORE and save["uses"] == CACHE_SAVE
    # Key must include version and source SHA-256; only dev saves cache entries
    assert "0.13.1" in restore["with"]["key"] and "0e85c8702248b8dd64144f594147553650cdd0e4c951690345faace79c217c4d" in restore["with"]["key"]
    assert restore["with"]["key"] == save["with"]["key"]
    assert "refs/heads/dev" in save["if"]
    assert "scripts/ci/install-bubblewrap.sh" in install["run"]
    assert "apparmor_restrict_unprivileged_userns" not in runner_text
    probe = step_named(steps, "Permit isolated test namespaces")["run"]
    assert "apparmor_parser --replace" in probe and "--bind-fd" in probe
    services = step_named(steps, "Prepare isolated-test user services")["run"]
    assert "systemctl start" in services


def test_no_direct_apt_update(workflow_doc, runner_doc, all_steps):
    direct_update = re.compile(r"(?m)^[^#\n]*\bapt(?:-get)?\b[^\n;#|&]*\bupdate\b")
    for step in all_steps(workflow_doc, runner_doc):
        assert not direct_update.search(step.get("run", ""))


def test_runner_installs_tools_for_each_suite(workflow_doc, runner_doc, step_named, tmp_path):
    steps = runner_doc["runs"]["steps"]
    setup = step_named(steps, "Install candidate check tools")
    install = step_named(steps, "Install TShark")
    assert install["if"] == "inputs.suite == 'tests' || inputs.suite == 'package'"
    assert install["run"] == "bash scripts/ci/install-tshark.sh"
    assert setup["env"]["TEST_SUITE"] == "${{ inputs.suite }}"
    scripts = tmp_path / "scripts" / "ci"
    scripts.mkdir(parents=True)
    (scripts / "update-ubuntu-apt.sh").write_text("exit 0\n")
    (scripts / "install-apt-packages.sh").write_text('printf "%s\\n" "$@"\n')
    # Record the install arguments without touching the host package database
    command = "set -eu\nsudo() { exit 98; }\n" + setup["run"]
    extras = {
        "tests": {"strace"},
        "active": {"strace"},
        "package": {"fish", "zsh"},
        "python": {"python3-pytest", "python3-pytest-subtests", "python3-yaml", "heaptrack"},
    }
    for suite, required in extras.items():
        if suite != "active":
            job = workflow_doc["jobs"][suite]["steps"]
            (runner,) = (step for step in job if step.get("uses") == "./.github/actions/prepare-test-runner")
            expected = "${{ matrix.shard == 8 && 'active' || 'tests' }}" if suite == "tests" else suite
            assert runner["with"]["suite"] == expected
        run = subprocess.run(["bash", "-c", command], cwd=tmp_path, env={"TEST_SUITE": suite},
                             check=True, capture_output=True, text=True)
        packages = set(run.stdout.splitlines())
        assert packages & set.union(*extras.values()) == required
        assert {"apparmor", "dbus-user-session", "build-essential", "python3-scapy"} <= packages
        assert packages.isdisjoint({"libcap-dev", "meson", "ninja-build"})
    assert subprocess.run(["bash", "-c", command], cwd=tmp_path, env={"TEST_SUITE": "unknown"}, check=False).returncode != 0
    fallback = step_named(steps, "Install Bubblewrap")["run"].split("else", 1)[1]
    assert "libcap-dev meson ninja-build pkg-config" in fallback


def test_shared_nextest_archive_and_scoped_runner(workflow_doc, step_named):
    jobs = workflow_doc["jobs"]
    archive_run = step_named(jobs["prepare_tests"]["steps"], "Archive all workspace test targets")["run"]
    assert "cargo nextest archive --workspace --all-targets --all-features --locked" in archive_run
    assert "--build-jobs" not in archive_run

    tests = jobs["tests"]
    assert tests["needs"] == ["prepare_tests", "prepare_qualification"]
    assert tests["strategy"] == {"fail-fast": False, "matrix": {"shard": list(range(1, 9))}}
    nextest_run = step_named(tests["steps"], "Run workspace tests with Nextest")["run"]
    for fragment in (
        "systemd-run --user --scope --quiet",
        "--property=TasksMax=infinity",
        "--property=MemoryMax=infinity",
        "--archive-file",
        "--profile ci",
        "--no-tests fail",
        "--no-fail-fast",
    ):
        assert fragment in nextest_run
    with NEXTEST.open("rb") as config:
        overrides = tomllib.load(config)["profile"]["ci"]["overrides"]
    early = (
        "test(::relational_interrupt::) | test(::default_executor_checkpoint_) | "
        "test(export::relational::anchored::)"
    )
    long_cases = (
        "test(::default_recovery_retains_) | test(::clear_record_headers_do_not_admit_) | "
        "test(::widened_search_still_retains_) | test(::deep_recovery_preserves_normal_exact_artifact_)"
    )
    assert overrides == [
        {"filter": early, "priority": 100},
        {"filter": long_cases, "priority": 50},
    ]


def test_shards_cover_both_sides_of_one_filter(workflow_doc, step_named, tmp_path):
    job = workflow_doc["jobs"]["tests"]
    step = step_named(job["steps"], "Run workspace tests with Nextest")
    assert step["env"]["SHARD"] == "${{ matrix.shard }}"
    # Exercise the actual shell selection with a harmless substitute for systemd-run
    command = "set -eu\nsystemd-run() { printf '%s\\n' \"$@\"; }\n" + step["run"]
    helper = tmp_path / "qualification/l2solver-active-helper"
    helper.parent.mkdir()
    helper.symlink_to("/bin/true")
    for shard in job["strategy"]["matrix"]["shard"]:
        env = {"SHARD": str(shard), "RUNNER_TEMP": str(tmp_path), "GITHUB_WORKSPACE": "."}
        args = subprocess.check_output(["bash", "-c", command], env=env, text=True).splitlines()
        assert args.count("-E") == 1
        selector = args[args.index("-E") + 1]
        assert args[args.index("--test-threads") + 1] == ("2" if shard == 8 else "3")
        if shard == 8:
            assert selector == "package(/^l2-active(-|$)/)" and "--partition" not in args
        else:
            assert selector == "not package(/^l2-active(-|$)/)"
            assert args[args.index("--partition") + 1] == f"hash:{shard}/7"


def test_active_shard_reuses_the_default_feature_helper(workflow_doc, step_named, step_index, step_commands):
    jobs = workflow_doc["jobs"]
    steps = jobs["prepare_qualification"]["steps"]
    build = "Build the CLI test helper"
    save = "Save the qualification tests"
    assert step_index(steps, "Archive the qualification tests") < step_index(steps, build) < step_index(steps, save)
    assert step_commands(step_named(steps, build)) == [
        ["cargo", "build", "--locked", "--package", "l2-active-linux", "--bin", "l2solver-active-helper"],
        ["install", "-m", "0755", "$CARGO_TARGET_DIR/debug/l2solver-active-helper",
         "$RUNNER_TEMP/qualification/l2solver-active-helper"],
    ]
    tests = jobs["tests"]["steps"]
    restore = step_named(tests, "Restore the CLI test helper")
    assert restore["if"] == "matrix.shard == 8" and restore["uses"] == CACHE_RESTORE
    assert restore["with"] == {**step_named(steps, save)["with"], "fail-on-cache-miss": True}
    run = step_named(tests, "Run workspace tests with Nextest")
    assert 'export L2_TEST_ACTIVE_HELPER="$RUNNER_TEMP/qualification/l2solver-active-helper"' in run["run"]
    assert run["run"].index('test -x "$L2_TEST_ACTIVE_HELPER"') < run["run"].index("systemd-run ")


def test_benchmark_discovery_reuses_the_workspace_build(workflow_doc, step_named, step_index):
    jobs = workflow_doc["jobs"]
    quality = jobs["quality"]["steps"]
    discovery = "Check Rust benchmark discovery"
    assert step_index(quality, "Run documentation tests") < step_index(quality, discovery)
    benchmark = step_named(quality, discovery)
    # An unrelated Clippy or documentation failure must not suppress discovery
    assert benchmark["if"] == "${{ !cancelled() }}"
    assert benchmark["run"] == (
        "cargo test --locked -p xtask --test xtask offline::benchmark_discovery -- --ignored"
    )
    assert all(step.get("name") != discovery for step in jobs["python"]["steps"])


def test_python_uses_the_system_allocator_cli(workflow_doc, step_named, step_index, step_commands):
    jobs = workflow_doc["jobs"]
    python = jobs["python"]
    steps = python["steps"]
    assert "needs" not in python and python["env"]["CARGO_INCREMENTAL"] == "0"
    assert "rustup default 1.99.1" in step_named(steps, "Install the qualified compiler")["run"]
    uses = [step.get("uses") for step in steps]
    assert "./.github/actions/cache-rust-build" not in uses
    assert "./.github/actions/prepare-test-runner" in uses
    build = "Check CLI without the recovery workbench"
    run = "Run Python benchmark regressions"
    assert step_index(steps, build) < step_index(steps, run)
    assert all(step.get("name") != build for step in jobs["quality"]["steps"])
    # The workbench allocator bypasses Heaptrack
    assert shlex.split(step_named(steps, build)["run"]) == [
        "cargo", "test", "--locked", "-p", "l2-cli", "--no-default-features",
        "--features", "playbook,daemon", "--bin", "l2solver",
        "--test", "cli_integration", "--test", "playbook_integration",
    ]
    assert ["command", "-v", "heaptrack"] in step_commands(step_named(steps, run))
    assert ["command", "-v", "heaptrack_print"] in step_commands(step_named(steps, run))
    regressions = step_named(steps, run)
    assert regressions["env"]["L2SOLVER_BENCH_BINARY"] == "${{ github.workspace }}/target/debug/l2solver"
    assert regressions["if"] == "${{ !cancelled() }}"
    assert "pytest -q tests/benchmarks tests/scripts tests/lab/linux" in regressions["run"]


def test_lean_checks_follow_the_system_allocator_tests(workflow_doc, step_named, step_commands):
    job = workflow_doc["jobs"]["python"]
    steps = job["steps"]
    lean = step_named(steps, "Check reporting and lean build profiles")
    # Run the Python consumers before Cargo replaces target/debug/l2solver
    assert steps.index(step_named(steps, "Run Python benchmark regressions")) < steps.index(lean)
    assert lean["if"] == "${{ !cancelled() }}"
    assert job["env"]["CARGO_PROFILE_DEV_DEBUG"] == job["env"]["CARGO_PROFILE_TEST_DEBUG"] == "0"
    assert step_commands(lean) == [
        ["cargo", "test", "--locked", "-p", "l2-cli", "--no-default-features", "--test", "cli_integration"],
        ["cargo", "build", "--locked", "-p", "l2-helper", "--bin", "l2-capture-helper"],
        ["cargo", "test", "--locked", "-p", "l2-cli", "--no-default-features", "--features", "live",
         "--test", "cli_integration", "--test", "live_integration", "--", "--skip", "live_namespace"],
    ]


def test_consolidated_quality_and_codec_gates(workflow_doc, step_named):
    steps = workflow_doc["jobs"]["quality"]["steps"]
    setup = step_named(steps, "Install the qualified compiler")["run"]
    assert "if ! command -v xz" in setup
    assert "bash scripts/ci/update-ubuntu-apt.sh" in setup
    assert "sudo apt-get install -y --no-install-recommends xz-utils" in setup
    installer_run = step_named(steps, "Test CI installers")["run"]
    for script in INSTALLER_TESTS:
        assert f"bash {script}" in installer_run

    wb_args = shlex.split(step_named(steps, "Test workbench without image analysis")["run"])
    assert wb_args == [
        "cargo", "test", "--locked", "-p", "l2-workbench", "--no-default-features",
        "--lib", "--test", "workbench", "artifact::",
    ]

    passive_doc = yaml.safe_load(PASSIVE_CODECS.read_text())
    miri_run = passive_doc["jobs"]["miri"]["steps"][-1]["run"]
    assert miri_run == "cargo miri test --locked -j2 -p l2-codecs --test codecs"


def test_excluded_workspace_keeps_the_full_debug_test_suite(workflow_doc, step_named):
    job = workflow_doc["jobs"]["fuzz"]
    assert job.get("env", {}) == {
        "CARGO_PROFILE_DEV_DEBUG": "0",
        "CARGO_PROFILE_TEST_DEBUG": "0",
    }
    run = step_named(job["steps"], "Run excluded-workspace regression tests")
    assert run["run"] == "cargo test --manifest-path fuzz/Cargo.toml --tests --locked"


def test_qualification_archives_build_independently(workflow_doc, step_named, step_commands):
    jobs = workflow_doc["jobs"]
    producer, consumer = jobs["prepare_qualification"], jobs["package"]
    assert "needs" not in producer and "needs" not in consumer
    assert producer["runs-on"] == consumer["runs-on"]
    assert "prepare_qualification" in jobs["review"]["needs"]
    build = step_named(producer["steps"], "Archive the qualification tests")
    root = "$RUNNER_TEMP/qualification"
    assert step_commands(build) == [
        ["mkdir", "-p", root],
        ["cargo", "nextest", "archive", "--locked", "--package", "l2-cli", "--features", "live",
         "--test", "live_integration", "--archive-file", f"{root}/live.tar.zst"],
        ["cargo", "nextest", "archive", "--locked", "--package", "l2-active-cli",
         "--test", "cli", "--archive-file", f"{root}/cli.tar.zst"],
    ]
    save = step_named(producer["steps"], "Save the qualification tests")
    restore = step_named(consumer["steps"], "Restore the qualification tests")
    assert save["uses"] == CACHE_SAVE and restore["uses"] == CACHE_RESTORE
    assert save["with"] == restore["with"] == {
        "path": "${{ runner.temp }}/qualification/",
        "key": "qualification-${{ runner.os }}-${{ github.run_id }}-${{ github.sha }}",
    }
    assert restore["id"] == "qualification"
    gate = step_named(consumer["steps"], "Check the extracted active application in isolated networks")
    assert consumer["steps"].index(restore) < consumer["steps"].index(gate)
    assert "if" not in gate
    assert gate["env"]["L2_QUALIFICATION_DIR"] == (
        "${{ steps.qualification.outputs.cache-hit == 'true' && "
        "format('{0}/qualification', runner.temp) || '' }}"
    )


def test_qualification_cache_is_separate_from_the_release_build(workflow_doc, cache_doc, step_named):
    package = workflow_doc["jobs"]["package"]
    steps = package["steps"]
    producer = workflow_doc["jobs"]["prepare_qualification"]
    cache = next(step for step in producer["steps"] if step.get("uses") == "./.github/actions/cache-rust-build")
    assert cache["with"] == {"role": "package-tests", "workspace": ". -> target/qualification"}
    options = step_named(cache_doc["runs"]["steps"], "Cache Cargo dependencies")["with"]
    assert options["workspaces"] == "${{ inputs.workspace }}"
    assert options["cache-workspace-crates"] == "false"
    candidate = step_named(steps, "Build Linux release candidate")
    for scope in (workflow_doc, package, candidate):
        assert "CARGO_TARGET_DIR" not in scope.get("env", {})
        assert "CARGO_BUILD_BUILD_DIR" not in scope.get("env", {})
    qualification = step_named(steps, "Check the extracted active application in isolated networks")
    assert {k: v for k, v in qualification["env"].items() if k != "L2_QUALIFICATION_DIR"} == producer["env"] == {
        "CARGO_TARGET_DIR": "target/qualification",
        "CARGO_PROFILE_DEV_DEBUG": "0",
        "CARGO_PROFILE_TEST_DEBUG": "0",
        "CARGO_INCREMENTAL": "0",
    }


def test_only_superseded_pull_request_runs_are_cancelled(workflow_doc):
    passive = yaml.safe_load(PASSIVE_CODECS.read_text())
    assert workflow_doc["on"]["push"] == {"branches": ["dev"], "tags": ["v*"]}
    assert passive["on"]["push"]["branches"] == ["dev", "master"]
    assert "pull_request" in passive["on"]
    assert workflow_doc["concurrency"]["group"] == "linux-release-${{ github.ref }}"
    assert passive["concurrency"]["group"] == (
        "passive-codecs-${{ github.event.pull_request.number || github.run_id }}"
    )
    for workflow in (workflow_doc, passive):
        assert workflow["concurrency"]["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}"
        assert "workflow_dispatch" in workflow["on"]


def test_cache_scope_profiles_and_tag_review_gates(workflow_doc, workflow_text, cache_text, step_named):
    for fragment in (
        "shared-key: ${{ inputs.role }}",
        'cache-bin: "false"',
        "save-if: ${{ github.ref == 'refs/heads/dev' }}",
    ):
        assert fragment in cache_text
    jobs = workflow_doc["jobs"]
    for name in ("prepare_tests", "quality", "compatibility", "fuzz", "package"):
        assert any(step.get("uses") == "./.github/actions/cache-rust-build" for step in jobs[name]["steps"])
    for job in jobs.values():
        assert job["timeout-minutes"] == 20
    assert "CARGO_PROFILE_RELEASE_DEBUG" not in workflow_text
    assert jobs["review"]["needs"] == [
        "tests", "python", "quality", "compatibility", "dependencies", "fuzz", "prepare_qualification", "package",
    ]
    assert jobs["review"]["if"] == TAG_CONDITION
    upload = step_named(jobs["review"]["steps"], "Upload unqualified review candidate")
    assert "unqualified-review" in upload["with"]["name"]
    pkg_steps = jobs["package"]["steps"]
    assert "benchmarks.package_release" in step_named(pkg_steps, "Build Linux release candidate")["run"]
    smoke = step_named(pkg_steps, "Check packaged passive capture and reports")["run"]
    for marker in ("tests/lab/namespace.sh", "l2-capture-helper", "benchmarks.check_packaged_extract", "benchmarks.cli_resources"):
        assert marker in smoke


def test_release_cache_keeps_tags_clean(workflow_doc, step_named):
    steps = workflow_doc["jobs"]["package"]["steps"]
    cache = next(s for s in steps if s.get("uses") == "./.github/actions/cache-rust-build")
    assert cache["if"] == "github.ref_type != 'tag'"
    assert cache["with"] == {"role": "release-deps", "workspace": ". -> target/release-deps"}
    build = step_named(steps, "Build Linux release candidate")
    assert build["env"]["L2_CI_RELEASE_DEPS"] == (
        "${{ github.ref_type != 'tag' && 'target/release-deps' || '' }}"
    )


def test_runner_shares_verified_downloads(runner_doc, step_named, step_index):
    steps = runner_doc["runs"]["steps"]
    restore = step_named(steps, "Restore APT downloads")
    save = step_named(steps, "Save APT downloads")
    assert restore["uses"] == CACHE_RESTORE and save["uses"] == CACHE_SAVE
    assert restore["with"] == save["with"]
    assert restore["with"]["path"] == "${{ runner.temp }}/apt-downloads/"
    assert "hashFiles(" in restore["with"]["key"] and "noble" in restore["with"]["key"]
    assert "inputs.suite == 'package'" in save["if"] and "refs/heads/dev" in save["if"]
    assert restore["if"] == "inputs.suite == 'tests' || inputs.suite == 'active' || inputs.suite == 'package'"
    assert steps.index(restore) < step_index(steps, "Install candidate check tools")
    assert step_index(steps, "Install TShark") < steps.index(save)
