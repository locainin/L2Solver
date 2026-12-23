"""The memory matrix binds runs to recorded inputs and never starts work."""

import hashlib
import json
import subprocess
import sys

import pytest

import benchmarks.memory_qualification as qualification
from benchmarks.runner.catalogue import read_json_bytes
from tests.benchmarks.recovery_support import oracle_artifact, provenance, write_export
from tests.benchmarks.runner.memory_qualification import make_memory_trial


def digest(data):
    return hashlib.sha256(data).hexdigest()


def mutate_json(path, mutator):
    document = json.loads(path.read_text())
    mutator(document)
    path.write_text(json.dumps(document))


def cpu_hierarchy(scope, quota, *, parent_quota=None):
    limits = [
        {"path": f"{scope}/workload", "quota_us": None, "period_us": None},
        {"path": scope, "quota_us": quota, "period_us": 100000},
    ]
    if parent_quota is not None:
        limits.append({"path": "/slice", "quota_us": parent_quota, "period_us": 100000})
    limits.append({"path": "/", "quota_us": None, "period_us": None})
    return {
        "limits_complete": False,
        "effective_visible_quota": {"quota_us": parent_quota or quota, "period_us": 100000},
        "limits": limits,
    }


def sample_artifacts():
    archive = b"synthetic archive"
    members = [("first.txt", b"first member"), ("second.bin", b"second member")]
    rows = [{"file": "archive.zip", "bytes": archive, "provenance": [provenance("case-1", 1, "record_candidate")]}]
    rows.extend(
        {
            "file": f"artifact-{index}", "bytes": data,
            "provenance": [provenance("case-1", index, "archive_member", archive_node=1, utf8_name=name)],
        }
        for index, (name, data) in enumerate(members, start=2)
    )
    return rows, oracle_artifact(archive, members)


def test_prepare_help_describes_the_required_reference_schema():
    result = subprocess.run(
        [sys.executable, "-m", "benchmarks.memory_qualification", "prepare", "--help"],
        check=True, capture_output=True, text=True,
    )
    for field in ("schema_version=2", "capture=", "sha256", "byte_length", "expected_cases", "artifacts="):
        assert field in result.stdout


@pytest.fixture
def matrix_inputs(tmp_path, monkeypatch):
    source = tmp_path / "source"
    (source / "fuzz").mkdir(parents=True)
    (source / "Cargo.lock").write_bytes(b"workspace lock")
    (source / "fuzz" / "Cargo.lock").write_bytes(b"fuzz lock")
    binary = tmp_path / "l2solver"
    binary.write_bytes(b"candidate executable")
    binary.chmod(0o700)
    capture = tmp_path / "workload.pcap"
    capture.write_bytes(b"workload bytes")
    monkeypatch.setattr(qualification, "_git_state", lambda _root: ("a" * 40, False))
    rows, artifact_oracle = sample_artifacts()
    artifacts = [{"sha256": digest(row["bytes"]), "byte_length": len(row["bytes"])} for row in rows]
    reference = tmp_path / "reference.json"
    reference.write_text(json.dumps({
        "schema_version": 2,
        "capture": {"sha256": digest(capture.read_bytes()), "byte_length": capture.stat().st_size},
        "expected_cases": 3,
        "artifacts": artifacts,
    }))
    oracle = tmp_path / "oracle.json"
    oracle.write_text(json.dumps({"schema_version": 1, "artifacts": [artifact_oracle]}))
    package = tmp_path / "package.json"
    package.write_text(json.dumps({
        "schema_version": 1,
        "identity": {
            "source_commit": "a" * 40,
            "lock_sha256": digest(b"workspace lock"),
            "fuzz_lock_sha256": digest(b"fuzz lock"),
        },
        "candidate_checks": {"package": {"status": "passed", "binary_sha256": digest(binary.read_bytes())}},
    }))
    return {
        "directory": tmp_path / "matrix", "source_root": source, "binary": binary,
        "capture": capture, "oracle": oracle, "reference": reference, "package_receipt": package,
        "cpu_quota_percent": 200, "max_log_bytes": 16 * 1024 * 1024,
    }


def test_preparation_produces_six_scoped_commands_without_running_them(matrix_inputs):
    plan = qualification.prepare_matrix(**matrix_inputs, timeout=180)
    scenarios = plan["scenarios"]
    assert set(scenarios) == {
        f"memory-{profile}-jobs-{jobs}" for profile in ("normal", "deep") for jobs in (1, 2, 4)
    }
    for name, scenario in scenarios.items():
        assert scenario["command"][0] == str(matrix_inputs["binary"].resolve())
        assert "--no-cache" in scenario["command"]
        assert scenario["scope_command"][:2] == ["systemd-run", "--user"]
        assert "CPUQuota=200%" in scenario["scope_command"]
        assert scenario["scope_command"][scenario["scope_command"].index("--max-log-bytes") + 1] == str(matrix_inputs["max_log_bytes"])
        assert scenario["scope_command"][-len(scenario["command"]):] == scenario["command"]
        assert not (matrix_inputs["directory"] / name / "cgroup.json").exists()


def test_collect_legacy_matrix_directories(matrix_inputs):
    directory = matrix_inputs["directory"]
    plan = qualification.prepare_matrix(**matrix_inputs, timeout=180)
    # Earlier plans used a different prefix in both paths and saved commands
    legacy = json.dumps(plan)
    for name in plan["scenarios"]:
        legacy_name = name.replace("memory-", "challenge-")
        legacy = legacy.replace(name, legacy_name)
        (directory / name).rename(directory / legacy_name)
    (directory / "plan.json").write_text(legacy)

    result = qualification.collect_matrix(directory)
    assert result["scenarios"].keys() == json.loads(legacy)["scenarios"].keys()
    assert all(row["failures"] == ["cgroup_receipt_missing"] for row in result["scenarios"].values())


def test_collect_rejects_mixed_scenario_names(matrix_inputs):
    directory = matrix_inputs["directory"]
    plan = qualification.prepare_matrix(**matrix_inputs, timeout=180)
    scenarios = plan["scenarios"]
    scenarios["challenge-normal-jobs-1"] = scenarios.pop("memory-normal-jobs-1")
    (directory / "plan.json").write_text(json.dumps(plan))
    result = qualification.collect_matrix(directory)
    assert result["failures"] == ["plan"]


def test_unrun_matrix_is_blocked_and_never_claims_gate_completion(matrix_inputs):
    qualification.prepare_matrix(**matrix_inputs, timeout=180)
    result = qualification.collect_matrix(matrix_inputs["directory"])
    assert result["status"] == "blocked"
    assert all(scenario["status"] == "blocked" for scenario in result["scenarios"].values())
    assert result["memory_gate"] == "incomplete"


@pytest.mark.parametrize("target", ["binary", "capture", "reference", "oracle"])
def test_modified_input_after_preparation_invalidates_matrix(matrix_inputs, target):
    qualification.prepare_matrix(**matrix_inputs, timeout=180)
    if target == "binary":
        matrix_inputs["binary"].write_bytes(b"different executable")
    elif target == "capture":
        capture = matrix_inputs["capture"]
        capture.write_bytes(b"x" * capture.stat().st_size)
    elif target == "reference":
        mutate_json(matrix_inputs["reference"], lambda doc: doc.__setitem__("expected_cases", 2))
    else:
        mutate_json(matrix_inputs["oracle"], lambda doc: doc["artifacts"][0]["members"].pop())
    result = qualification.collect_matrix(matrix_inputs["directory"])
    assert result["status"] == "failed"
    assert "identity" in result["failures"]


def test_recorded_command_cannot_claim_another_workload(matrix_inputs):
    qualification.prepare_matrix(**matrix_inputs, timeout=180)
    scenario = matrix_inputs["directory"] / "memory-normal-jobs-1"
    (scenario / "cgroup.json").write_text(json.dumps({"command": ["different-binary"]}))
    result = qualification.collect_matrix(matrix_inputs["directory"])
    assert result["scenarios"][scenario.name]["status"] == "failed"
    assert "command" in result["scenarios"][scenario.name]["failures"]


EXPECTATION_TAMPER_CASES = [
    ("package_receipt", lambda d: d["candidate_checks"]["package"].__setitem__("binary_sha256", "0" * 64), "package"),
    ("package_receipt", lambda d: d["identity"].__setitem__("source_commit", "f" * 40), "package identity"),
    ("package_receipt", lambda d: d["identity"].__setitem__("lock_sha256", "f" * 64), "package identity"),
    ("package_receipt", lambda d: d["identity"].__setitem__("fuzz_lock_sha256", "f" * 64), "package identity"),
    ("reference", lambda d: d["artifacts"][0].__setitem__("byte_length", 1 << 40), "artifact identities"),
    ("reference", lambda d: d.__setitem__("artifacts", d["artifacts"] * 2000), "artifact identities"),
    ("reference", lambda d: d["capture"].__setitem__("sha256", "0" * 64), "capture"),
    ("reference", lambda d: d["capture"].__setitem__("sha256", "not-a-hash"), "capture"),
    ("reference", lambda d: d["capture"].__setitem__("byte_length", 1), "capture"),
    ("reference", lambda d: d["capture"].__setitem__("byte_length", True), "capture"),
    ("reference", lambda d: d["capture"].__setitem__("byte_length", 0), "capture"),
    ("reference", lambda d: (d.__setitem__("schema_version", 1), d.pop("capture"), d.pop("expected_cases")), "reference"),
    ("reference", lambda d: d.__setitem__("expected_cases", None), "case"),
    ("reference", lambda d: d.__setitem__("expected_cases", True), "case"),
    ("reference", lambda d: d.__setitem__("expected_cases", 0), "case"),
    ("reference", lambda d: d.__setitem__("expected_cases", -1), "case"),
    ("reference", lambda d: d.__setitem__("expected_cases", 1.5), "case"),
    ("reference", lambda d: d["artifacts"].pop(0), "oracle"),
    ("reference", lambda d: d["artifacts"].pop(1), "oracle"),
]


@pytest.mark.parametrize("input_name,mutator,pattern", EXPECTATION_TAMPER_CASES)
def test_preparation_rejects_invalid_expectations(matrix_inputs, input_name, mutator, pattern):
    mutate_json(matrix_inputs[input_name], mutator)
    with pytest.raises(ValueError, match=pattern):
        qualification.prepare_matrix(**matrix_inputs, timeout=180)
    assert not matrix_inputs["directory"].exists()


def test_preparation_rejects_a_dirty_source_tree(matrix_inputs, monkeypatch):
    monkeypatch.setattr(qualification, "_git_state", lambda _root: ("a" * 40, True))
    with pytest.raises(ValueError, match="source tree is not clean"):
        qualification.prepare_matrix(**matrix_inputs, timeout=180)
    assert not matrix_inputs["directory"].exists()


@pytest.mark.parametrize("input_name,replace_dir,pattern", [
    ("reference", False, "changed"),
    ("oracle", False, "changed"),
    ("package_receipt", False, "changed"),
    ("reference", True, "regular file"),
])
def test_preparation_rejects_input_changed_while_reading(matrix_inputs, monkeypatch, input_name, replace_dir, pattern):
    target = matrix_inputs[input_name]

    def tamper_after_read(path, maximum):
        raw = read_json_bytes(path, maximum)
        if path == target:
            if replace_dir:
                target.unlink()
                target.mkdir()
            else:
                document = json.loads(raw)
                if input_name == "reference":
                    document["expected_cases"] = 4
                elif input_name == "oracle":
                    document["artifacts"][0]["members"][0]["member_name"] = "other.txt"
                else:
                    document["identity"]["source_commit"] = "b" * 40
                target.write_text(json.dumps(document))
        return raw

    monkeypatch.setattr(qualification, "read_json_bytes", tamper_after_read, raising=False)
    with pytest.raises(ValueError, match=pattern):
        qualification.prepare_matrix(**matrix_inputs, timeout=180)
    assert not matrix_inputs["directory"].exists()


def test_preparation_never_reuses_or_cleans_an_existing_directory(matrix_inputs):
    matrix_inputs["directory"].mkdir()
    marker = matrix_inputs["directory"] / "keep"
    marker.write_text("unchanged")
    with pytest.raises(FileExistsError):
        qualification.prepare_matrix(**matrix_inputs, timeout=180)
    assert marker.read_text() == "unchanged"


def test_cpu_scope_limit_observation():
    hierarchy = cpu_hierarchy("/slice/run-owned.scope", 200000, parent_quota=100000)
    receipt = {"cgroup": {
        "hierarchy": {"limits": [{"path": "/slice/run-owned.scope/workload"}]},
        "cpu_hierarchy": hierarchy, "cpu_hierarchy_after": hierarchy,
    }}
    assert qualification._cpu_scope_status(receipt, 200) == "observed"
    # An unlimited child still inherits the stricter parent quota
    hierarchy["limits"][0].update(quota_us="max", period_us=0)
    assert qualification._cpu_scope_status(receipt, 200) == "failed"
    hierarchy["limits"][0]["period_us"] = 100000
    assert qualification._cpu_scope_status(receipt, 200) == "observed"
    hierarchy["limits"][1]["quota_us"] = 100000
    assert qualification._cpu_scope_status(receipt, 200) == "failed"
    assert qualification._cpu_scope_status({"cgroup": {}}, 200) == "blocked"

    other_cpu = cpu_hierarchy("/run-other.scope", 200000)
    mismatched = {"cgroup": {
        "hierarchy": {"limits": [{"path": "/run-current.scope/workload"}]},
        "cpu_hierarchy": other_cpu, "cpu_hierarchy_after": other_cpu,
    }}
    assert qualification._cpu_scope_status(mismatched, 200) == "failed"


def test_collector_checks_real_trial_files_and_keeps_other_trials_blocked(matrix_inputs):
    plan = qualification.prepare_matrix(**matrix_inputs, timeout=180)
    name = "memory-normal-jobs-4"
    trial = matrix_inputs["directory"] / name
    rows, _ = sample_artifacts()
    write_export(trial / "output", artifact_rows=rows)
    manifest_path = trial / "output" / "manifest.json"
    mutate_json(manifest_path, lambda doc: (
        doc.update({
            "export_status": "partial", "full_source_coverage": {"omitted_frames": 2},
            "discovery_coverage": {"recovery": {"record_learning_frames_not_sampled": 1}},
            "omitted_artifact_references": {"details": [], "unidentified": 0},
            "incomplete_components": [{"component": "capture", "reason": "missing frames"}],
        }),
        doc["evidence"]["coverage"].update({"selected_cases": 3, "retained_cases": 3, "omitted_cases": 0}),
    ))
    manifest = json.loads(manifest_path.read_text())

    observed = make_memory_trial()
    receipt = observed["cgroup_receipt"]
    receipt["command"] = plan["scenarios"][name]["command"]
    receipt["max_log_bytes"] = matrix_inputs["max_log_bytes"]
    cpu = cpu_hierarchy("/run-owned.scope", 200000)
    receipt["cgroup"]["cpu_hierarchy"] = cpu
    receipt["cgroup"]["cpu_hierarchy_after"] = cpu
    memory_hierarchy = receipt["cgroup"]["hierarchy"]
    memory_hierarchy["limits"][0]["path"] = "/run-owned.scope/workload"
    memory_hierarchy["limits"].insert(1, {"path": "/run-owned.scope", "max": "max", "high": "max"})
    receipt["cgroup"]["hierarchy_after"] = memory_hierarchy
    (trial / "cgroup.json").write_text(json.dumps(receipt))
    (trial / "stdout.log").write_bytes(b"")

    memory = observed["progress"]["memory_admission"]
    event = {
        "created_at_unix_ms": 123,
        "phases": [{"phase": "expansion", "message": "Analyzing capture with up to 2 recovery worker(s)"}],
        "counters": {},
        "memory_admission": {
            "limit_bytes": memory["limit_bytes"], "peak_bytes": memory["peak_charged_bytes"],
            "working_sets": {"peak_active_cases": memory["peak_active_cases"], "admitted_cases": memory["admitted_cases"]},
        },
    }
    (trial / "stderr.log").write_text(json.dumps(event) + "\n")

    result = qualification.collect_matrix(matrix_inputs["directory"])
    assert result["status"] == "blocked"
    assert result["scenarios"][name]["status"] == "passed"
    assert result["scenarios"][name]["oracle"]["accepted"] is True
    assert result["scenarios"][name]["progress"]["recovery_worker_pool_size"] == 2
    assert result["scenarios"][name]["output"]["coverage"]["discovery"] == manifest["discovery_coverage"]
    assert result["memory_gate"] == "incomplete"
