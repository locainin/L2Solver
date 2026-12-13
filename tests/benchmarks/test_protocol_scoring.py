"""Post-freeze protocol scores use explicit identities and fabricated truth."""

import hashlib
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import pytest
from recovery_support import write_export

from benchmarks import protocol_scoring
from benchmarks.protocol_scoring import FrozenIdentities, main, score_protocol_run
from benchmarks.runner.catalogue import hash_file
from benchmarks.runner.recovery import build_extract_command, validate_export_output


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True) + "\n", encoding="utf-8")


def mutate_json(path, mutator):
    document = json.loads(path.read_text(encoding="utf-8"))
    mutator(document)
    write_json(path, document)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ProtocolEnv:
    def __init__(self, root: Path):
        self.root = root
        self.public = root / "public"
        self.private = root / "private"
        self.run = root / "run"
        for directory in (self.public, self.private, self.run):
            directory.mkdir()
        self.binary = root / "binary"
        self.binary.write_bytes(b"frozen test binary")
        self.manifest = self.public / "manifest.json"
        self.oracle = self.private / "oracle.json"
        self.ledger = self.private / "ledger.json"
        self.commit = "a" * 40
        self.expected = b"independently expected bytes"
        (self.private / "expected.bin").write_bytes(self.expected)
        expected = [{"file": "expected.bin", "bytes": len(self.expected), "sha256": digest(self.expected)}]
        cases = [
            ("positive", "heldout", expected, [self.expected], 0, None),
            ("control", "negative", [], [], 0, None),
            ("unsupported", "negative", [], [b"unsupported output"], 0, None),
            ("unknown", "negative", [], [b"unclassified output"], 0, None),
            ("partial-control", "negative", [], [b"partial output"], 3, None),
            ("timeout-positive", "validation", expected, [], None, "timeout"),
        ]
        manifest_cases, truth, rows = [], [], []
        for index, (name, split, wanted, artifacts, code, failure) in enumerate(cases):
            capture = self.public / f"{name}.pcap"
            capture.write_bytes(f"capture-{name}".encode())
            manifest_cases.append({
                "case_id": name, "capture_file": capture.name,
                "capture_sha256": hash_file(capture), "capture_bytes": capture.stat().st_size,
                "message_count": None if split == "negative" else 2, "split": split,
                "grammar_family_id": None if split == "negative" else f"family-{name}",
                "capture_group_id": f"group-{name}",
            })
            truth.append({"case_id": name, "expected": wanted})
            case_root = self.run / f"case-{index:03d}"
            case_root.mkdir()
            output = case_root / "output"
            row = {
                "case_id": name, "split": split, "capture_sha256": hash_file(capture),
                "command": build_extract_command(self.binary, capture, output, profile="normal", jobs=1),
                "exit_code": code, "process_failure": failure, "process_error": None,
                "metrics": {}, "progress": {}, "elapsed_seconds": 0.1,
            }
            if failure is None:
                write_export(output, artifact_rows=[
                    {"file": f"artifact-{i}.bin", "bytes": value, "provenance": []}
                    for i, value in enumerate(artifacts)
                ])
                if name == "positive":
                    mutate_json(output / "manifest.json", lambda doc: doc.__setitem__("l2solver_result", {
                        "job": {"recovery_transitions": {
                            "funnel_stages": [{"stage": "observed", "count": 1}],
                            "funnel_omission_reasons": {"memory_admission": 2},
                        }}
                    }))
                if code == 3:
                    mutate_json(output / "manifest.json", lambda doc: doc.__setitem__("export_status", "partial"))
                row["output"] = validate_export_output(output, exit_code=code)
            write_json(case_root / "case.json", row)
            rows.append(row)
        write_json(self.manifest, {"schema_version": 1, "corpus_id": "fabricated", "cases": manifest_cases})
        write_json(self.oracle, {"corpus_id": "fabricated", "cases": truth})
        write_json(self.ledger, {"schema_version": 1, "corpus_id": "fabricated", "cases": [
            {"case_id": "positive", "category": "supported"},
            {"case_id": "control", "category": "negative_control"},
            {"case_id": "unsupported", "category": "unsupported"},
            {"case_id": "partial-control", "category": "negative_control"},
        ]})
        self.receipt = self.run / "blind.json"
        self.blind = {
            "schema_version": 1, "source_commit": self.commit,
            "binary_sha256": hash_file(self.binary), "binary_sha256_after": hash_file(self.binary),
            "manifest_sha256": hash_file(self.manifest), "manifest_sha256_after": hash_file(self.manifest),
            "private_oracle_read": False, "workers": 1, "cases": rows,
        }
        write_json(self.receipt, self.blind)

    def identities(self, *, ledger=True):
        return FrozenIdentities(
            source_commit=self.commit, binary_sha256=hash_file(self.binary),
            manifest_sha256=hash_file(self.manifest), run_sha256=hash_file(self.receipt),
            oracle_sha256=hash_file(self.oracle),
            ledger_sha256=hash_file(self.ledger) if ledger else None,
        )

    def score(self, *, ledger=True, identities=None):
        return score_protocol_run(
            self.manifest, self.run, self.binary, self.oracle,
            identities or self.identities(ledger=ledger),
            ledger_path=self.ledger if ledger else None,
        )

    def save_case(self, index):
        write_json(self.run / f"case-{index:03d}" / "case.json", self.blind["cases"][index])
        write_json(self.receipt, self.blind)


@pytest.fixture
def env(tmp_path):
    return ProtocolEnv(tmp_path)


def test_classifications_partial_and_runtime_limits_are_not_negative_controls(env):
    result = env.score()
    total = result["totals"]
    assert {
        key: total[key]
        for key in (
            "expected_artifacts", "matched_artifacts", "unassessed_expected_artifacts",
            "negative_controls_total", "negative_controls_assessed", "negative_control_promotions",
            "negative_control_partial_promotions_observed", "unsupported_cases",
            "unclassified_cases", "partial_cases", "unassessed_cases",
        )
    } == {
        "expected_artifacts": 2, "matched_artifacts": 1, "unassessed_expected_artifacts": 1,
        "negative_controls_total": 2, "negative_controls_assessed": 1, "negative_control_promotions": 0,
        "negative_control_partial_promotions_observed": 1, "unsupported_cases": 1,
        "unclassified_cases": 1, "partial_cases": 1, "unassessed_cases": 2,
    }
    by_id = {row["case_id"]: row for row in result["cases"]}
    assert by_id["control"]["outcome"] == "assessed_negative"
    assert by_id["partial-control"]["outcome"] == "unassessed_partial"
    assert by_id["timeout-positive"]["outcome"] == "unassessed_runtime"
    assert by_id["timeout-positive"]["matched_artifacts"] is None
    assert by_id["unsupported"]["category"] == "unsupported"
    assert by_id["unknown"]["category"] == "unclassified"
    positive = by_id["positive"]
    assert positive["funnel"]["funnel_stages"] == [{"stage": "observed", "count": 1}]
    assert positive["funnel"]["cohorts"] is None
    assert positive["output"]["artifacts"][0]["sha256"] == digest(env.expected)
    assert positive["output"]["artifacts"][0]["byte_length"] == len(env.expected)


def test_legacy_empty_truth_is_unknown_without_explicit_classification(env):
    result = env.score(ledger=False)
    assert result["totals"]["negative_controls_total"] == 0
    assert result["totals"]["negative_controls_assessed"] == 0
    assert result["totals"]["unclassified_cases"] == 4
    assert result["totals"]["matched_artifacts"] == 1


@pytest.mark.parametrize("kind,pattern", [
    ("incompatible", "categor"),
    ("duplicate", "categor|duplicate"),
])
def test_incompatible_or_duplicate_categories_are_rejected(env, kind, pattern):
    if kind == "incompatible":
        mutate_json(env.ledger, lambda doc: doc["cases"][0].__setitem__("category", "negative_control"))
    else:
        mutate_json(env.ledger, lambda doc: doc["cases"].append(doc["cases"][0]))
    with pytest.raises(ValueError, match=pattern):
        env.score()


@pytest.mark.parametrize("tamper,pattern", [
    ("binary", "binary"),
    ("capture", "capture"),
    ("output_artifact", "output|artifact"),
    ("receipt", "run|receipt"),
    ("binary_before_private", "binary"),
    ("output_before_private", "output|artifact"),
    ("oracle", "oracle"),
    ("ledger", "ledger"),
    ("expected_reference", "oracle artifact bytes do not match its identity"),
])
def test_tampered_frozen_inputs_are_rejected(env, tamper, pattern):
    frozen = env.identities()
    if tamper in ("binary", "binary_before_private"):
        env.binary.write_bytes(b"different binary")
        if tamper == "binary_before_private":
            env.oracle.unlink()
    elif tamper == "capture":
        (env.public / "positive.pcap").write_bytes(b"changed")
    elif tamper in ("output_artifact", "output_before_private"):
        (env.run / "case-000" / "output" / "artifact-0.bin").write_bytes(b"x" * len(env.expected))
        if tamper == "output_before_private":
            env.oracle.unlink()
    elif tamper == "receipt":
        env.receipt.write_text(env.receipt.read_text() + " ")
    elif tamper == "oracle":
        env.oracle.write_text(env.oracle.read_text() + " ")
    elif tamper == "ledger":
        env.ledger.write_text(env.ledger.read_text() + " ")
    else:
        (env.private / "expected.bin").write_bytes(b"x" * len(env.expected))
    with pytest.raises(ValueError, match=pattern):
        env.score(identities=frozen)


def test_progress_failure_is_unassessed_and_never_a_true_negative(env):
    env.blind["cases"][1]["progress_error"] = "progress log was unavailable"
    env.save_case(1)
    result = env.score()
    assert result["totals"]["negative_controls_assessed"] == 0
    control = next(case for case in result["cases"] if case["case_id"] == "control")
    assert control["outcome"] == "unassessed_runtime"
    assert control["unassessed_reason"] == "progress_unavailable"


def test_complete_control_promotion_and_missing_output_are_distinct(env):
    root = env.run / "case-001" / "output"
    (root / "unexpected.bin").write_bytes(b"unexpected")
    mutate_json(root / "manifest.json", lambda doc: doc.__setitem__(
        "artifacts", [{"file": "unexpected.bin", "byte_length": 10, "provenance": []}],
    ))
    row = env.blind["cases"][1]
    row["output"] = validate_export_output(root, exit_code=0)
    env.save_case(1)
    result = env.score()
    assert result["totals"]["negative_controls_assessed"] == 1
    assert result["totals"]["negative_control_promotions"] == 1
    assert result["cases"][1]["outcome"] == "false_promotion"

    del row["output"]
    env.save_case(1)
    result = env.score()
    assert result["totals"]["negative_controls_assessed"] == 0
    assert result["cases"][1]["unassessed_reason"] == "output_missing"


def test_failed_process_with_exit_three_is_not_counted_as_validated_partial(env):
    env.blind["cases"][5]["exit_code"] = 3
    env.save_case(5)
    result = env.score()
    assert result["totals"]["partial_cases"] == 1
    assert result["cases"][5]["outcome"] == "unassessed_runtime"


def test_shared_reference_reads_once_per_check_and_compares_each_case(env):
    (env.private / "alias").symlink_to(".", target_is_directory=True)
    mutate_json(env.oracle, lambda doc: doc["cases"][5]["expected"][0].__setitem__("file", "alias/expected.bin"))
    output = env.run / "case-005" / "output"
    write_export(output, artifact_rows=[{"file": "artifact.bin", "bytes": env.expected, "provenance": []}])
    env.blind["cases"][5].update(exit_code=0, process_failure=None, output=validate_export_output(output, exit_code=0))
    env.save_case(5)

    reads = {"opens": 0, "bytes": 0}
    original_open = Path.open
    expected_path = (env.private / "expected.bin").resolve()

    def tracked_open(path, *args, **kwargs):
        stream = original_open(path, *args, **kwargs)
        if args and args[0] == "rb" and path.resolve() == expected_path:
            reads["opens"] += 1
            original_read = stream.read

            def tracked_read(*read_args):
                data = original_read(*read_args)
                reads["bytes"] += len(data)
                return data

            stream.read = tracked_read
        return stream

    with patch.object(Path, "open", tracked_open):
        result = env.score()

    assert result["totals"]["matched_artifacts"] == 2
    assert [result["cases"][i]["matched_artifacts"] for i in (0, 5)] == [1, 1]
    assert reads == {"opens": 4, "bytes": 4 * len(env.expected)}


@pytest.mark.parametrize("case,pattern", [
    ("conflict_sha256", "conflicting oracle artifact identity"),
    ("conflict_bytes", "conflicting oracle artifact identity"),
    ("distinct_file", "oracle artifact"),
    ("duplicate_in_case", "duplicate oracle artifact identity"),
])
def test_invalid_oracle_references_are_rejected(env, case, pattern):
    if case.startswith("conflict_"):
        (env.private / "alias").symlink_to(".", target_is_directory=True)
        field, value = ("sha256", "0" * 64) if case == "conflict_sha256" else ("bytes", len(env.expected) + 1)
        mutate_json(env.oracle, lambda doc: doc["cases"][5]["expected"][0].update(file="alias/expected.bin", **{field: value}))
    elif case == "distinct_file":
        (env.private / "other.bin").write_bytes(b"x" * len(env.expected))
        mutate_json(env.oracle, lambda doc: doc["cases"][5]["expected"][0].__setitem__("file", "other.bin"))
    else:
        mutate_json(env.oracle, lambda doc: doc["cases"][0]["expected"].append(dict(doc["cases"][0]["expected"][0])))
    with pytest.raises(ValueError, match=pattern):
        env.score()


@pytest.mark.parametrize("mode,pattern", [
    ("shared", "oracle artifact changed during scoring"),
    ("separate", "oracle artifact changed during scoring"),
    ("retarget_alias", "conflicting oracle artifact identity"),
])
def test_reference_mutation_or_retarget_after_scoring_is_rejected(env, mode, pattern):
    original_score_case = protocol_scoring._score_case
    if mode == "retarget_alias":
        other = env.private / "other"
        other.mkdir()
        other_bytes = b"x" * len(env.expected)
        (other / "expected.bin").write_bytes(other_bytes)
        alias = env.private / "alias"
        alias.symlink_to("other", target_is_directory=True)
        mutate_json(
            env.oracle,
            lambda doc: doc["cases"][5]["expected"][0].update(file="alias/expected.bin", sha256=digest(other_bytes)),
        )

        def mutate():
            alias.unlink()
            alias.symlink_to(".", target_is_directory=True)
    else:
        target = env.private / ("expected.bin" if mode == "shared" else "other.bin")
        target.write_bytes(env.expected)
        mutate_json(env.oracle, lambda doc: doc["cases"][5]["expected"][0].__setitem__("file", target.name))

        def mutate():
            target.write_bytes(b"x" * len(env.expected))

    def score_and_mutate(case, *args):
        result = original_score_case(case, *args)
        if case.case_id == "timeout-positive":
            mutate()
        return result

    with (
        patch.object(protocol_scoring, "_score_case", side_effect=score_and_mutate),
        pytest.raises(ValueError, match=pattern),
    ):
        env.score()


def test_cli_writes_once_without_overwriting_scored_evidence(env):
    frozen = env.identities()
    output = env.root / "scored.json"
    arguments = [
        "--manifest", str(env.manifest), "--run-root", str(env.run),
        "--binary", str(env.binary), "--oracle", str(env.oracle),
        "--source-commit", frozen.source_commit, "--binary-sha256", frozen.binary_sha256,
        "--manifest-sha256", frozen.manifest_sha256, "--run-sha256", frozen.run_sha256,
        "--oracle-sha256", frozen.oracle_sha256, "--ledger", str(env.ledger),
        "--ledger-sha256", frozen.ledger_sha256, "--output", str(output),
    ]
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        assert main(arguments) == 0
        before = output.read_bytes()
        assert main(arguments) == 1
    assert output.read_bytes() == before
    assert json.loads(before)["totals"]["negative_controls_assessed"] == 1
