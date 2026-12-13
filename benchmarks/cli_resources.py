"""Profile fresh offline CLI builds and saved-file assessments on Linux.

Run python -m benchmarks.cli_resources from the workspace root with GNU time
and cached Cargo dependencies. Use --binary PATH to skip all builds.
Max RSS is the largest individual process high-water mark reported by GNU
time, not the sum of concurrently resident compiler processes.
"""

import argparse
import hashlib
import json
import math
import os
import platform
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

from benchmarks.cli_fixtures import KINDS, write_capture, write_pcapng
from benchmarks.cli_reports import download
from scripts.build_install import PROFILES

VARIANTS = {**PROFILES, "workbench": ("workbench",)}

ROOT = Path(__file__).resolve().parents[1]


def build_command(directory, variant, jobs, profile):
    command = [
        "cargo",
        "build",
        "--locked",
        "--offline",
        "--jobs",
        str(jobs),
        "--target-dir",
        str(directory / variant),
        "-p",
        "l2-cli",
        "--bin",
        "l2solver",
        "--no-default-features",
    ]
    if features := VARIANTS[variant]:
        command.extend(["--features", ",".join(features)])
    if profile == "release":
        command.append("--release")
    return command


def measure(command, directory, expected=0):
    # Keep child output separate from the timing data and the final JSON
    metrics = directory / "time.txt"
    with (directory / "stdout").open("wb") as output:
        start = time.perf_counter()
        process = subprocess.run(
            ["time", "-q", "-o", metrics, "-f", "%U %S %M", "--", *command],
            cwd=ROOT,
            stdout=output,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
        elapsed = time.perf_counter() - start
    if process.returncode != expected:
        if process.returncode:
            process.check_returncode()
        raise ValueError(f"expected exit {expected}, got success")
    user, system, rss = metrics.read_text().split()
    return {
        "wall_seconds": elapsed,
        "user_seconds": float(user),
        "system_seconds": float(system),
        "max_rss_kib": int(rss),
    }


def validate_report(report, records, kind="http"):
    frames = [item.get("frames") for item in report.get("interfaces", [])]
    counts = [(records + 1) // 2, records // 2] if kind == "multi" else [records]
    parsed = report.get("forensics", {}).get("ip_frames_parsed")
    malformed = (records + 1) // 2 if kind == "malformed" else 0
    arp = records // 3 if kind in ("mixed", "multi") else 0
    expected = records - malformed - arp
    if (
        any(type(n) is not int for n in [*frames, parsed])
        or frames != counts
        or parsed != expected
    ):
        raise ValueError(
            f"{kind}: expected {counts} frames and {expected} IP, got {frames} and {parsed}"
        )
    if kind != "http":
        validate_quality(report, malformed, kind)


def validate_quality(report, malformed, kind):
    errors = report["quality"]["malformed"]
    if (
        type(errors) is not int
        or errors != malformed
        or report["analysis_complete"] is not (malformed == 0)
    ):
        raise ValueError(f"{kind}: unexpected assessment quality")


def positive(value):
    count = int(value)
    if count < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return count


def budget(value):
    path, _, raw = value.partition("=")
    try:
        limit = float(raw)
    except ValueError:
        limit = math.nan
    if not all(path.split(".")) or not math.isfinite(limit) or limit < 0:
        raise argparse.ArgumentTypeError("expected metric.path=nonnegative_number")
    return path, limit


def violations(report, minima, maxima):
    failures = []
    for bounds, direction in ((minima, "min"), (maxima, "max")):
        for path, limit in bounds:
            value = report
            for key in path.split("."):
                value = value.get(key) if isinstance(value, dict) else None
            if type(value) not in (float, int) or (
                value < limit if direction == "min" else value > limit
            ):
                failures.append({"metric": path, direction: limit, "actual": value})
    return failures


def build(directory, variant, jobs, profile, sample):
    command = build_command(directory, variant, jobs, profile)
    sample["build"] = measure(command, directory)
    # Reuse exactly this target with unchanged sources for the no-op rebuild
    sample["warm_build"] = measure(command, directory)
    return directory / variant / profile / "l2solver"


def suite(binary, directory, records, sample):
    info = json.loads(
        subprocess.check_output([binary, "version", "--features", "--json"])
    )
    sample.update(features=info["features"], version=info["version"])
    output = directory / "stdout"
    for kind in KINDS:
        path = directory / f"{kind}.pcapng"
        timing = measure(
            [binary, "assess", path, "--format", "json"],
            directory,
            expected=3 if kind == "malformed" else 0,
        )
        validate_report(json.loads(output.read_bytes()), records, kind)
        sample[kind] = {
            **timing,
            "capture_bytes": path.stat().st_size,
            "records_per_second": records / timing["wall_seconds"],
        }
        if kind != "malformed":
            output.replace(directory / f"{kind}.json")

    sample["aggregate"] = aggregate(binary, directory, records)
    sample["reports"] = (
        download(binary, directory / "mixed.json")
        if "daemon" in sample["features"]
        else {"skipped": "daemon feature absent"}
    )


def aggregate(binary, directory, records):
    mixed, multi = directory / "mixed.json", directory / "multi.json"
    timing = measure(
        [
            binary,
            "aggregate",
            "--sensor",
            f"mixed={mixed}",
            "--sensor",
            f"multi={multi}",
        ],
        directory,
    )
    report = json.loads((directory / "stdout").read_bytes())
    if (
        report["totals"]["frames"] != 2 * records
        or [s["label"] for s in report["sensors"]] != ["mixed", "multi"]
        or report["analysis_complete"] is not True
    ):
        raise ValueError("aggregate lost sensor data")
    return {**timing, "reports_per_second": 2 / timing["wall_seconds"]}


def binary_identity(binary):
    # Shared debug targets can be replaced by another build during a suite
    stat = binary.stat()
    return stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_size


def replay(binary, directory, args, sample):
    identity = binary_identity(binary)
    sample["binary_bytes"] = identity[-1]
    runtime = measure(
        [binary, "assess", directory / "fixture.pcap", "--format", "json"], directory
    )
    validate_report(json.loads((directory / "stdout").read_bytes()), args.records)
    sample["runtime"] = runtime
    sample["records_per_second"] = args.records / runtime["wall_seconds"]
    if args.suite:
        suite(binary, directory, args.records, sample)
    with binary.open("rb") as stream:
        sample["sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
    if binary_identity(binary) != identity:
        raise ValueError("binary changed during profiling")


def run(args, directory):
    capture = directory / "fixture.pcap"
    write_capture(capture, args.records)
    if args.suite:
        for kind in KINDS:
            write_pcapng(directory / f"{kind}.pcapng", args.records, kind)
    environment = {
        "machine": platform.machine(),
        "system": platform.system(),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "cpus": len(os.sched_getaffinity(0)),
    }
    results = {
        "schema": 2,
        "timestamp": datetime.now(UTC).isoformat(),
        "environment": environment,
        "records": args.records,
        "capture_bytes": capture.stat().st_size,
    }
    if not args.binary:
        results.update(jobs=args.jobs, profile=args.profile)
        for tool in ("rustc", "cargo"):
            environment[tool] = subprocess.check_output(
                [tool, "--version"], cwd=ROOT, text=True
            ).strip()
    variants = (
        ["prebuilt"] if args.binary else args.variant or ["reporting", "workbench"]
    )
    for variant in variants:
        sample = {}
        if args.binary:
            binary = args.binary.resolve(strict=True)
        else:
            binary = build(directory, variant, args.jobs, args.profile, sample)
            sample["features"] = list(VARIANTS[variant])
        replay(binary, directory, args, sample)
        results[variant] = sample
    return results


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=positive, default=1_000_000)
    parser.add_argument("--jobs", type=positive, default=2)
    parser.add_argument("--profile", choices=("debug", "release"), default="debug")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--binary", type=Path)
    source.add_argument(
        "--variant",
        choices=VARIANTS,
        action="append",
        help="repeat for multiple isolated builds",
    )
    parser.add_argument(
        "--suite",
        action="store_true",
        help="also measure PCAPNG, aggregate and available local reports",
    )
    parser.add_argument(
        "--history", type=Path, help="append one JSON line per completed run"
    )
    parser.add_argument(
        "--min", type=budget, action="append", default=[], metavar="METRIC=VALUE"
    )
    parser.add_argument(
        "--max", type=budget, action="append", default=[], metavar="METRIC=VALUE"
    )
    args = parser.parse_args()
    if (
        args.binary
        and args.history
        and args.history.exists()
        and args.history.samefile(args.binary)
    ):
        parser.error("--history must be separate from --binary")
    if args.suite and args.records < 3:
        parser.error("--suite requires at least 3 records")
    if args.variant and len(set(args.variant)) != len(args.variant):
        parser.error("duplicate variant")

    return args


def main():
    args = parse_args()
    target = ROOT / "target"
    target.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target, prefix="cli-resources-") as name:
        results = run(args, Path(name))
    results["budgets"] = {"min": args.min, "max": args.max}
    results["violations"] = violations(results, args.min, args.max)
    if args.history:
        with args.history.open("a", encoding="utf-8") as history:
            history.write(json.dumps(results) + "\n")
    print(json.dumps(results, indent=2))
    return int(bool(results["violations"]))


if __name__ == "__main__":
    raise SystemExit(main())
