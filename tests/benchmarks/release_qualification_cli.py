"""Keep packaged CLI acceptance tied to real outputs and observed status."""

import hashlib
import struct

import pytest

from benchmarks.qualification import cli
from benchmarks.qualification.cli import (
    check_export,
    check_packaged_startup,
    check_progress,
    check_stdout,
)
from benchmarks.qualification.fixture import BODY, http_capture
from benchmarks.runner.capture import packet_index


def test_packaged_startup_runs_both_clis_and_helpers(tmp_path):
    binaries = []
    for name, code in (("l2solver", 0), ("l2solver-active", 0), ("l2solver-active-helper", 1), ("l2-capture-helper", 1)):
        binary = tmp_path / name
        binary.write_text(f"#!/bin/sh\nprintf '%s\\n' '{name} started'\nexit {code}\n")
        binary.chmod(0o755)
        binaries.append(binary)
    result = check_packaged_startup(*binaries, tmp_path / "logs")
    assert result["status"] == "passed"
    assert set(result["executables"]) == {binary.name for binary in binaries}


@pytest.mark.parametrize("failed", ["l2solver", "l2solver-active", "l2solver-active-helper", "l2-capture-helper"])
def test_packaged_startup_rejects_loader_failure_for_each_executable(tmp_path, failed):
    binaries = []
    for name, code in (("l2solver", 0), ("l2solver-active", 0), ("l2solver-active-helper", 1), ("l2-capture-helper", 1)):
        binary = tmp_path / name
        binary.write_text(f"#!/bin/sh\nexit {127 if name == failed else code}\n")
        binary.chmod(0o755)
        binaries.append(binary)
    with pytest.raises(ValueError, match=failed):
        check_packaged_startup(*binaries, tmp_path / "logs")


def test_http_fixture_contains_two_independently_readable_packets():
    capture = http_capture()
    packets = packet_index(capture)
    assert packets.total == 2
    assert BODY in capture
    for packet in packets.records:
        # The IPv4 header including its checksum must sum to zero modulo 65535
        words = struct.unpack_from("!10H", capture, packet.offset + 14)
        assert sum(words) % 65535 == 0


def valid_output():
    return {
        "artifacts": [
            {"sha256": hashlib.sha256(BODY).hexdigest(), "byte_length": len(BODY)}
        ]
    }


def test_optional_missing_tshark_accepts_exact_native_bytes():
    manifest = {"tshark": {"required": False, "status": "partial"}}
    check_export(valid_output(), manifest, 0, required=False, tshark="partial")


def test_required_missing_tshark_must_return_partial_status():
    manifest = {"tshark": {"required": True, "status": "partial"}}
    check_export(valid_output(), manifest, 3, required=True, tshark="partial")
    with pytest.raises(ValueError, match="status"):
        check_export(valid_output(), manifest, 0, required=True, tshark="partial")


def test_real_tshark_must_report_complete_and_retain_expected_artifact():
    manifest = {"tshark": {"required": True, "status": "complete"}}
    check_export(valid_output(), manifest, 0, required=True, tshark="complete")
    manifest["tshark"]["status"] = "partial"
    with pytest.raises(ValueError, match="TShark"):
        check_export(valid_output(), manifest, 0, required=True, tshark="complete")


def test_missing_or_different_artifact_cannot_pass():
    manifest = {"tshark": {"required": False, "status": "partial"}}
    for artifacts in ([], [{"sha256": "0" * 64, "byte_length": len(BODY)}]):
        with pytest.raises(ValueError, match="artifact"):
            check_export(
                {"artifacts": artifacts}, manifest, 0, required=False, tshark="partial"
            )


def test_progress_requires_complete_json_events_on_stderr(tmp_path):
    path = tmp_path / "stderr.log"
    path.write_text('{"counters": {}, "phases": []}\n', encoding="utf-8")
    assert check_progress(path)["events"] == 1
    path.write_text('{"counters": {}, "phases": []}\nnot-json\n', encoding="utf-8")
    with pytest.raises(ValueError, match="progress"):
        check_progress(path)
    path.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="progress"):
        check_progress(path)


def test_stdout_reports_publication_or_reuse_separately_from_json_progress(tmp_path):
    path = tmp_path / "stdout.log"
    path.write_text("Exported 1 artifact into output\n", encoding="utf-8")
    check_stdout(path, reused=False)
    path.write_text("Reused 1 artifacts in output\n", encoding="utf-8")
    check_stdout(path, reused=True)
    with pytest.raises(ValueError, match="stdout"):
        check_stdout(path, reused=False)
    path.write_text('{"counters": {}}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="stdout"):
        check_stdout(path, reused=False)


@pytest.mark.parametrize(("hits", "changed"), [(1, False), (0, False), (1, True)])
def test_warm_reuse_requires_cache_hit_and_unchanged_files(tmp_path, monkeypatch, hits, changed):
    def observed_run(*args, reused=False, **kwargs):
        files = ["changed"] if reused and changed else ["original"]
        return {"output": {"files": files}, "progress": {"cache_hits": hits if reused else 0}}

    monkeypatch.setattr(cli, "_run", observed_run)
    monkeypatch.setattr(cli.shutil, "which", lambda _: None)
    directory = tmp_path / "qualification"
    if changed or not hits:
        with pytest.raises(ValueError, match="warm publication reuse"):
            cli.run_packaged_cli("candidate", directory)
    else:
        result = cli.run_packaged_cli("candidate", directory)
        assert result["status"] == "blocked"
        assert "TShark" in result["reason"]
