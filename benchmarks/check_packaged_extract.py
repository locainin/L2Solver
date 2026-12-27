"""Check packaged ELF linkage, offline extraction and PNG analysis availability."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from benchmarks.cli_fixtures import HTTP_BODY, http_capture

BINARIES = ("l2solver", "l2solver-active", "l2solver-active-helper", "l2-capture-helper")


ELF_MAGIC = b"\x7fELF"


def check_elf_links(candidate):
    for name in BINARIES:
        path = candidate / name
        if not path.is_file():
            raise ValueError(f"missing packaged executable: {path}")
        with path.open("rb") as stream:
            if stream.read(len(ELF_MAGIC)) != ELF_MAGIC:
                raise ValueError(f"packaged file is not an ELF executable: {name}")
        result = subprocess.run(
            ["ldd", str(path)], check=False, capture_output=True, text=True, timeout=30
        )
        combined = f"{result.stdout}\n{result.stderr}"
        if "not found" in combined:
            raise ValueError(f"missing shared library for {name}: {combined.strip()}")
        if result.returncode != 0:
            # glibc ldd exits 1 with "not a dynamic executable" for valid static ELFs
            if result.returncode == 1 and (
                "not a dynamic executable" in combined or "statically linked" in combined
            ):
                continue
            raise ValueError(
                f"ldd failed for {name} (exit {result.returncode}): {combined.strip()}"
            )


def _snapshot_files(directory):
    return {
        str(path.relative_to(directory)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


def _run_extract(binary, capture, output, env, *, require_tshark=False):
    command = [
        str(binary),
        "extract",
        str(capture),
        "--output",
        str(output),
        "--profile",
        "fast",
        "--jobs",
        "1",
        "--progress",
        "json",
    ]
    if require_tshark:
        command.append("--require-tshark")
    return subprocess.run(
        command, env=env, check=False, capture_output=True, text=True, timeout=120
    )


def _check_manifest(output, *, required, tshark_status):
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    summary = manifest.get("tshark")
    if (
        not isinstance(summary, dict)
        or summary.get("required") is not required
        or summary.get("status") != tshark_status
    ):
        raise ValueError(f"unexpected tshark manifest summary: {summary!r}")
    expected_digest = hashlib.sha256(HTTP_BODY).hexdigest()
    files = _snapshot_files(output)
    if expected_digest not in files.values():
        raise ValueError("expected native HTTP artifact was not recovered")
    return files


def check_packaged_extract(candidate):
    candidate = Path(candidate).resolve()
    check_elf_links(candidate)
    binary = candidate / "l2solver"

    with tempfile.TemporaryDirectory(prefix="l2solver-extract-check-") as scratch:
        work = Path(scratch)
        capture = work / "capture.pcap"
        capture.write_bytes(http_capture())
        empty_path = work / "empty-path"
        empty_path.mkdir()
        env = {
            **os.environ,
            "PATH": str(empty_path),
            "XDG_CACHE_HOME": str(work / "cache"),
            "XDG_STATE_HOME": str(work / "state"),
        }

        cold_dir = work / "cold-output"
        cold = _run_extract(binary, capture, cold_dir, env)
        if cold.returncode != 0 or not cold.stdout.startswith("Exported "):
            raise ValueError(f"cold extract failed ({cold.returncode}): {cold.stderr}")
        cold_files = _check_manifest(cold_dir, required=False, tshark_status="partial")

        warm = _run_extract(binary, capture, cold_dir, env)
        if warm.returncode != 0 or not warm.stdout.startswith("Reused "):
            raise ValueError(f"warm extract reuse failed ({warm.returncode}): {warm.stderr}")
        if _snapshot_files(cold_dir) != cold_files:
            raise ValueError("warm extract reuse modified previously published files")

        required_dir = work / "required-output"
        required = _run_extract(binary, capture, required_dir, env, require_tshark=True)
        if required.returncode != 3:
            raise ValueError(
                f"missing required tshark exited {required.returncode}, expected 3"
            )
        _check_manifest(required_dir, required=True, tshark_status="partial")

        # Ordinary file recovery also works without the optional pixel classifier
        subprocess.run(
            [binary, "workbench", "image-reachability", "--help"],
            env=env, check=True, stdout=subprocess.DEVNULL, timeout=30,
        )


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: python3 -m benchmarks.check_packaged_extract CANDIDATE_DIR", file=sys.stderr)
        return 2
    check_packaged_extract(Path(args[0]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
