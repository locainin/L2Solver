"""Unit tests for the packaged ELF linkage and workbench extract smoke check."""

import hashlib
import subprocess
import sys

import pytest

from benchmarks import check_packaged_extract as check
from benchmarks.cli_fixtures import HTTP_BODY


def _write_candidate(directory, script):
    directory.mkdir(parents=True, exist_ok=True)
    for name in check.BINARIES:
        path = directory / name
        path.write_text(script if name == "l2solver" else "#!/bin/sh\nexit 0\n")
        path.chmod(0o755)
    return directory


def _write_elf_candidate(directory):
    directory.mkdir(parents=True, exist_ok=True)
    for name in check.BINARIES:
        path = directory / name
        path.write_bytes(b"\x7fELF" + b"\x00" * 16)
        path.chmod(0o755)
    return directory


@pytest.mark.parametrize("image_available", [True, False])
def test_packaged_extract_smoke(tmp_path, monkeypatch, image_available):
    digest = hashlib.sha256(HTTP_BODY).hexdigest()
    script = f"""#!{sys.executable}
import json, pathlib, sys
args = sys.argv[1:]
if args == ["workbench", "image-reachability", "--help"]:
    raise SystemExit({0 if image_available else 2})
output = pathlib.Path(args[args.index("--output") + 1])
required = "--require-tshark" in args
reused = (output / "manifest.json").exists()
output.mkdir(parents=True, exist_ok=True)
if not reused:
    (output / "payload.bin").write_bytes({HTTP_BODY!r})
    (output / "manifest.json").write_text(json.dumps({{
        "schema_version": 1,
        "export_status": "partial" if required else "complete",
        "tshark": {{"required": required, "status": "partial"}},
        "artifacts": [{{"sha256": {digest!r}, "byte_length": {len(HTTP_BODY)}}}],
    }}))
print("Reused 1" if reused else "Exported 1")
raise SystemExit(3 if required else 0)
"""
    candidate = _write_candidate(tmp_path / "candidate", script)
    monkeypatch.setattr(check, "check_elf_links", lambda _: None)
    if image_available:
        check.check_packaged_extract(candidate)
    else:
        with pytest.raises(subprocess.CalledProcessError, match="image-reachability"):
            check.check_packaged_extract(candidate)


def test_elf_missing_library(tmp_path, monkeypatch):
    candidate = _write_elf_candidate(tmp_path / "candidate")
    monkeypatch.setattr(
        check.subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(
            cmd, 0, "libmissing.so.1 => not found\n", ""
        ),
    )
    with pytest.raises(ValueError, match="missing shared library"):
        check.check_elf_links(candidate)


def test_elf_rejects_text(tmp_path):
    candidate = _write_candidate(tmp_path / "candidate", "plain text\n")
    with pytest.raises(ValueError, match="not an ELF executable"):
        check.check_elf_links(candidate)


def test_elf_ldd_error(tmp_path, monkeypatch):
    candidate = _write_elf_candidate(tmp_path / "candidate")
    monkeypatch.setattr(
        check.subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "ldd: unreadable binary\n"),
    )
    with pytest.raises(ValueError, match="ldd failed"):
        check.check_elf_links(candidate)


def test_elf_static_dynamic(tmp_path, monkeypatch):
    candidate = _write_elf_candidate(tmp_path / "candidate")
    for status, stdout, stderr in (
        (0, "libc.so.6 => /lib/libc.so.6\n", ""),
        (1, "", "\tnot a dynamic executable\n"),
    ):
        monkeypatch.setattr(
            check.subprocess,
            "run",
            lambda cmd, status=status, stdout=stdout, stderr=stderr, **kw: subprocess.CompletedProcess(
                cmd, status, stdout, stderr
            ),
        )
        check.check_elf_links(candidate)


def test_warm_output_immutable(tmp_path, monkeypatch):
    script = f"""#!{sys.executable}
import json, pathlib, sys
args = sys.argv[1:]
output = pathlib.Path(args[args.index("--output") + 1])
reused = (output / "manifest.json").exists()
output.mkdir(parents=True, exist_ok=True)
(output / "payload.bin").write_bytes(b"changed" if reused else {HTTP_BODY!r})
(output / "manifest.json").write_text(json.dumps({{
    "tshark": {{"required": False, "status": "partial"}},
}}))
print("Reused 1" if reused else "Exported 1")
"""
    candidate = _write_candidate(tmp_path / "candidate", script)
    monkeypatch.setattr(check, "check_elf_links", lambda _: None)
    with pytest.raises(ValueError, match="modified previously published files"):
        check.check_packaged_extract(candidate)
