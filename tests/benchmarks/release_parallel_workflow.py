"""Verify release workflow security, caching, and consolidated test contracts."""

import re
import shlex
import tomllib
from itertools import pairwise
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
    path = (
        "${{ runner.temp }}/l2solver-tests.tar.zst"
        if prefix == "nextest"
        else "${{ runner.temp }}/l2solver-dist/"
    )
    assert save["path"] == restore["path"] == path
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
        assert jobs[consumer]["needs"] == producer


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


def test_shared_nextest_archive_and_scoped_runner(workflow_doc, step_named):
    jobs = workflow_doc["jobs"]
    archive_run = step_named(jobs["prepare_tests"]["steps"], "Archive all workspace test targets")["run"]
    assert "cargo nextest archive --workspace --all-targets --all-features --locked" in archive_run
    assert "--build-jobs" not in archive_run

    tests = jobs["tests"]
    assert tests["needs"] == "prepare_tests"
    assert tests["strategy"] == {"fail-fast": False, "matrix": {"shard": list(range(1, 9))}}
    nextest_run = step_named(tests["steps"], "Run workspace tests with Nextest")["run"]
    for fragment in (
        "systemd-run --user --scope --quiet",
        "--property=TasksMax=infinity",
        "--property=MemoryMax=infinity",
        "--archive-file",
        "--profile ci",
        "--partition hash:${{ matrix.shard }}/8",
        "--no-tests fail",
    ):
        assert fragment in nextest_run
    with NEXTEST.open("rb") as config:
        assert tomllib.load(config)["profile"]["ci"]["overrides"] == [
            {"filter": "test(::relational_interrupt::)", "priority": 100}
        ]


def test_python_job_caches_rust_and_checks_xtask_offline(workflow_doc, step_named):
    python = workflow_doc["jobs"]["python"]
    assert "needs" not in python and python["env"]["CARGO_INCREMENTAL"] == "0"
    uses = [step.get("uses") for step in python["steps"]]
    assert "./.github/actions/cache-rust-build" in uses
    assert "./.github/actions/prepare-test-runner" in uses
    discovery = step_named(python["steps"], "Check Rust benchmark discovery")["run"]
    assert discovery == "cargo test --locked -p xtask --test xtask offline::benchmark_discovery -- --ignored"
    pytest_run = step_named(python["steps"], "Run Python benchmark regressions")["run"]
    assert "pytest -q tests/benchmarks tests/scripts tests/lab/linux" in " ".join(pytest_run.split())


def test_consolidated_quality_and_codec_gates(workflow_doc, step_named):
    steps = workflow_doc["jobs"]["quality"]["steps"]
    installer_run = step_named(steps, "Test CI installers")["run"]
    for script in INSTALLER_TESTS:
        assert f"bash {script}" in installer_run

    wb_args = shlex.split(step_named(steps, "Test workbench without image analysis")["run"])
    assert wb_args == [
        "cargo", "test", "--locked", "-p", "l2-workbench", "--no-default-features",
        "--lib", "--test", "workbench", "artifact::",
    ]

    lean_run = step_named(steps, "Check reporting and lean build profiles")["run"]
    assert "--test cli_integration" in lean_run
    assert "--features live --test cli_integration --test live_integration -- --skip live_namespace" in lean_run

    no_wb_args = shlex.split(step_named(steps, "Check CLI without the recovery workbench")["run"])
    assert "--no-default-features" in no_wb_args
    suites = {name for flag, name in pairwise(no_wb_args) if flag == "--test"}
    assert suites == {"cli_integration", "playbook_integration"}

    passive_doc = yaml.safe_load(PASSIVE_CODECS.read_text())
    miri_run = passive_doc["jobs"]["miri"]["steps"][-1]["run"]
    assert miri_run == "cargo miri test --locked -j2 -p l2-codecs --test codecs"


def test_cache_scope_profiles_and_tag_review_gates(workflow_doc, workflow_text, cache_text, step_named):
    for fragment in (
        "shared-key: ${{ inputs.role }}",
        "cache-targets: ${{ inputs.role != 'package' }}",
        'cache-bin: "false"',
        "save-if: ${{ github.ref == 'refs/heads/dev' }}",
    ):
        assert fragment in cache_text
    jobs = workflow_doc["jobs"]
    for name in ("prepare_tests", "python", "quality", "compatibility", "fuzz", "package"):
        assert any(step.get("uses") == "./.github/actions/cache-rust-build" for step in jobs[name]["steps"])
    for job in jobs.values():
        assert job["timeout-minutes"] == 20
    assert "CARGO_PROFILE_RELEASE_DEBUG" not in workflow_text
    assert jobs["review"]["needs"] == [
        "tests", "python", "quality", "compatibility", "dependencies", "fuzz", "package",
    ]
    assert jobs["review"]["if"] == TAG_CONDITION
    upload = step_named(jobs["review"]["steps"], "Upload unqualified review candidate")
    assert "unqualified-review" in upload["with"]["name"]
    pkg_steps = jobs["package"]["steps"]
    assert "benchmarks.package_release" in step_named(pkg_steps, "Build Linux release candidate")["run"]
    smoke = step_named(pkg_steps, "Check packaged passive capture and reports")["run"]
    for marker in ("tests/lab/namespace.sh", "l2-capture-helper", "benchmarks.check_packaged_extract", "benchmarks.cli_resources"):
        assert marker in smoke
