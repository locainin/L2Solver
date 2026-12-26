"""The release artifact must include and exercise the native active helper."""

import io
import os
import subprocess
import tarfile
from pathlib import Path

import pytest

from benchmarks.cli_build import PROFILES
from benchmarks.package_release import OBSERVED_BUILD_COMMAND

ROOT = Path(__file__).resolve().parents[2]
GATE_SCRIPT = ROOT / "benchmarks/check_active_release.sh"
PASSIVE_PARENT = "live_namespace"
STANDALONE_PARENT = "dhcp::dhcp_cli_observes_owned_veth_offer_and_confirms_helper_cleanup"

REQUIRED_PARENTS = (
    STANDALONE_PARENT,
    "ndp::ndp_cli_observes_owned_veth_advertisement_and_confirms_cleanup",
    "ndp::global_ndp_cli_requires_a_direct_route_and_observes_the_reply",
    "listen::receive_only_cli_commands_observe_owned_veth_frames_and_release_memberships",
    "dot1x::dot1x_cli_observes_owned_veth_request_and_confirms_cleanup",
    "first_hop::vrrp_disclosure",
    "first_hop::hsrp_disclosure",
    "switching::real_dtp_cli_observes_claims_without_transmission_or_raw_disclosure",
    "switching::real_vtp_cli_observes_claims_without_transmission_or_raw_disclosure",
    "switching::real_isl_cli_observes_claims_without_transmission_or_raw_disclosure",
    "mpls::owned_veth_mpls_cli_observes_scoped_frames_and_honors_raw_opt_in",
    "namespace_tests::real_vlan_canary_assessment_observes_forwarding_and_keeps_silence_inconclusive",
)


def create_candidate_archive(
    tmp_path,
    *,
    main=None,
    names=("l2solver", "l2solver-active", "l2solver-active-helper", "l2-capture-helper"),
):
    archive = tmp_path / "candidate.tar.gz"
    main = main if main is not None else (
        b"#!/bin/sh\n"
        b'[ "$1" = interfaces ] || exit 99\n'
        b"printf 'NAME\\tTYPE\\tMODE\\tPHY\\tMONITOR\\tINJECTION\\n'\n"
    )
    with tarfile.open(archive, "w:gz") as package:
        for name in names:
            contents = main if name == "l2solver" else b"#!/bin/sh\nexit 99\n"
            entry = tarfile.TarInfo(name)
            entry.mode = 0o750 if len(names) > 1 else 0o755
            entry.size = len(contents)
            package.addfile(entry, io.BytesIO(contents))
    return archive


def create_nextest_stubs(tmp_path):
    commands = tmp_path / "commands"
    commands.mkdir()
    # Keep packet tests offline while checking how the gate invokes Nextest
    cargo = commands / "cargo"
    cargo.write_text(
        "#!/bin/sh\n"
        'printf \'%s|%s|%s|%s\\n\' "${L2_TEST_MAIN_BINARY:-}" "${L2_TEST_ACTIVE_BINARY:-}" "$L2_TEST_ACTIVE_HELPER" "$*" >> "$CARGO_CALLS"\n'
        '[ "$1 $2" = \'nextest run\' ] || exit 91\n'
        'case " $* " in *\' --no-run \'*) exit 0;; *\' --no-tests fail \'*) ;; *) exit 92;; esac\n'
        'if [ -n "${MISSING_PARENT:-}" ]; then\n'
        '  case "$*" in *"test(=$MISSING_PARENT)"*) echo \'no tests to run\' >&2; exit 4;; esac\n'
        "fi\n"
    )
    cargo.chmod(0o755)
    python = commands / "python3"
    python.write_text('#!/bin/sh\nprintf \'%s|%s|%s\\n\' "$1" "$2" "$3" > "$PYTHON_CALLS"\n')
    python.chmod(0o755)
    return commands


def run_gate(tmp_path=None, archive=None, *, stub=False, extra_env=None):
    command = ["bash", str(GATE_SCRIPT)] + ([str(archive)] if archive is not None else [])
    env = dict(os.environ)
    env.pop("L2_QUALIFICATION_DIR", None)
    if stub:
        commands = create_nextest_stubs(tmp_path)
        env.update({
            "PATH": f"{commands}{os.pathsep}{os.environ['PATH']}",
            "CARGO_CALLS": str(tmp_path / "calls.log"),
            "PYTHON_CALLS": str(tmp_path / "python.log"),
        })
    if extra_env:
        env.update(extra_env)
    return subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, timeout=10, check=False)


def test_release_build_inputs():
    features = ",".join(f"l2-cli/{name}" for name in PROFILES["production"])
    assert OBSERVED_BUILD_COMMAND == (
        "cargo", "build", "--locked", "--release", "--package", "l2-cli",
        "--package", "l2-active-cli", "--package", "l2-active-linux",
        "--package", "l2-helper", "--no-default-features",
        "--features", features,
        "--bin", "l2solver", "--bin",
        "l2solver-active", "--bin", "l2solver-active-helper", "--bin", "l2-capture-helper", "--target",
        "x86_64-unknown-linux-gnu", "--message-format=json-render-diagnostics",
    )


def test_extracted_application(workflow_doc, step_named, step_index):
    steps = workflow_doc["jobs"]["package"]["steps"]
    active = step_named(steps, "Check the extracted active application in isolated networks")
    assert "bash benchmarks/check_active_release.sh" in active["run"]
    assert step_index(steps, "Build Linux release candidate") < steps.index(active)


def test_release_gate_rejects_bad_invocations_and_cleans_scratch(tmp_path):
    assert run_gate().returncode == 2
    archive = create_candidate_archive(tmp_path, main=b"#!/bin/sh\nexit 99\n", names=("l2solver",))
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    result = run_gate(archive=archive, extra_env={"TMPDIR": str(scratch)})
    assert result.returncode != 0 and "l2solver-active-helper" in result.stderr
    assert list(scratch.iterdir()) == []

    bad_live = create_candidate_archive(
        tmp_path, main=b"#!/bin/sh\nprintf 'live capture is optional\\n' >&2\nexit 1\n",
    )
    live_result = run_gate(tmp_path, bad_live, stub=True)
    assert live_result.returncode != 0 and "live capture is optional" in live_result.stderr


def test_release_gate_prebuilds_and_runs_every_exact_parent(tmp_path):
    archive = create_candidate_archive(tmp_path)
    result = run_gate(tmp_path, archive, stub=True)
    assert result.returncode == 0, result.stderr
    entries = (tmp_path / "calls.log").read_text().splitlines()
    # 2 local builds (--no-run) + 1 passive + 12 active + 1 standalone active
    assert len(entries) == len(REQUIRED_PARENTS) + 4
    assert "--no-run" in entries[0] and "--test live_integration" in entries[0]
    assert "--no-run" in entries[1] and "--test cli" in entries[1]

    python_args = (tmp_path / "python.log").read_text().strip().split("|")
    assert python_args[0] == "crates/l2-active-cli/tests/vlan/namespace.py"

    main, active, helper, args = entries[2].split("|", 3)
    assert Path(main).name == "l2solver" and not active and Path(helper).name == "l2solver-active-helper"
    assert all(part in args for part in ("--package l2-cli", "--features live", "--test live_integration", f"test(={PASSIVE_PARENT})"))

    for parent, entry in zip(REQUIRED_PARENTS, entries[3:-1], strict=True):
        main, active, helper, args = entry.split("|", 3)
        assert Path(main).name == "l2solver" and not active and Path(helper).name == "l2solver-active-helper"
        assert Path(main).parent == Path(helper).parent and python_args[1:] == [main, helper]
        assert "--test cli" in args and "--test-threads 1" in args and "--run-ignored" not in args
        assert f"test(={parent})" in args

    main, active, helper, args = entries[-1].split("|", 3)
    assert not main and Path(active).name == "l2solver-active" and Path(helper).name == "l2solver-active-helper"
    assert Path(active).parent == Path(helper).parent and f"test(={STANDALONE_PARENT})" in args


def test_prebuilt_gate_runs_the_same_parents_without_cargo_builds(tmp_path):
    archive = create_candidate_archive(tmp_path)
    harnesses = tmp_path / "prebuilt tests"
    harnesses.mkdir()
    for name in ("live", "cli"):
        (harnesses / f"{name}.tar.zst").touch()
    result = run_gate(tmp_path, archive, stub=True, extra_env={"L2_QUALIFICATION_DIR": str(harnesses)})
    assert result.returncode == 0, result.stderr
    entries = (tmp_path / "calls.log").read_text().splitlines()
    parents = [PASSIVE_PARENT, *REQUIRED_PARENTS, STANDALONE_PARENT]
    for i, (entry, parent) in enumerate(zip(entries, parents, strict=True)):
        main, active, helper, args = entry.split("|", 3)
        assert bool(main) == (i < len(parents) - 1) and bool(active) != bool(main)
        assert Path(helper).name == "l2solver-active-helper"
        harness = "live" if i == 0 else "cli"
        assert f"--archive-file {harnesses}/{harness}.tar.zst" in args
        assert f"test(={parent})" in args and "--no-tests fail --test-threads 1" in args
        assert "--no-run" not in args and "--package" not in args


@pytest.mark.parametrize("prebuilt", [False, True])
def test_release_gate_stops_when_any_exact_parent_is_missing(tmp_path, prebuilt):
    archive = create_candidate_archive(tmp_path)
    env = {"MISSING_PARENT": REQUIRED_PARENTS[3]}
    if prebuilt:
        env["L2_QUALIFICATION_DIR"] = str(tmp_path)
    result = run_gate(tmp_path, archive, stub=True, extra_env=env)
    assert result.returncode != 0 and "no tests to run" in result.stderr
    # The missing fourth parent must stop all subsequent calls in both modes
    calls = (tmp_path / "calls.log").read_text().splitlines()
    assert len(calls) == (5 if prebuilt else 7)
    assert f"test(={REQUIRED_PARENTS[3]})" in calls[-1]
