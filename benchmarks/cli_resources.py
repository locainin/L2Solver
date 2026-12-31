"""Profile fresh offline CLI builds and saved-file assessments on Linux.

Run python -m benchmarks.cli_resources from the workspace root with cached
Cargo dependencies. Use --binary PATH to skip all builds.
Use --matrix for all shipping combinations or --variant reporting
--incremental l2-core --incremental l2-cli for private source edits.
Save stdout for --baseline FILE to cap package counts and executable bytes.
Heap counts include process startup, decoding and report serialization.
Max RSS is the largest individual process high-water mark reported by wait4.
Concurrent compiler processes can use more memory in total.
"""

import argparse
import hashlib
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from functools import partial
from pathlib import Path

from benchmarks import cli_heap
from benchmarks.cli_build import (
    VARIANTS,
    build_command,
    dependencies,
    edit_source,
    snapshot,
    verify_rebuild,
)
from benchmarks.cli_fixtures import KINDS, write_capture, write_pcapng
from benchmarks.cli_reports import download

ROOT = Path(__file__).resolve().parents[1]
MANY_FRAMES = 65_537
MANY_SOURCES = 16_384


def measure(command, directory, expected=0, *, cwd=None):
    # Keep the helper startup and report validation outside the measured interval
    helper = Path(__file__).resolve().with_name("cli_measure.py")
    metrics = subprocess.check_output(
        [
            sys.executable,
            "-I",
            "-S",
            helper,
            (directory / "stdout").resolve(),
            *command,
        ],
        cwd=cwd or ROOT,
        env={**os.environ, "LC_ALL": "C"},
    )
    status, elapsed, user, system, rss = metrics.split()
    code = int(status)
    if code != expected:
        if code:
            raise subprocess.CalledProcessError(code, command)
        raise ValueError(f"expected exit {expected}, got success")
    return {
        "wall_seconds": int(elapsed) / 1e9,
        "user_seconds": float(user),
        "system_seconds": float(system),
        "max_rss_kib": int(rss),
    }


def measure_median(
    command,
    directory,
    expected=0,
    *,
    warmup=1,
    samples=3,
    cwd=None,
    after_run=None,
    records=None,
):
    # Validate warmups as well, but discard their timings while caches settle
    runs = []
    for index in range(warmup + samples):
        run = measure(command, directory, expected=expected, cwd=cwd)
        if after_run is not None:
            after_run()
        if index >= warmup:
            runs.append(run)
    result = {
        "wall_seconds": statistics.median(item["wall_seconds"] for item in runs),
        "user_seconds": statistics.median(item["user_seconds"] for item in runs),
        "system_seconds": statistics.median(item["system_seconds"] for item in runs),
        "max_rss_kib": int(statistics.median(item["max_rss_kib"] for item in runs)),
    }

    if records is not None:
        # Pair each CPU measurement with its own wall clock before taking medians
        cpu = [run["user_seconds"] + run["system_seconds"] for run in runs]
        result["cpu_ns_per_frame"] = statistics.median(
            seconds * 1e9 / records for seconds in cpu
        )
        result["cpu_percent"] = statistics.median(
            100 * seconds / run["wall_seconds"]
            for seconds, run in zip(cpu, runs, strict=True)
        )
    return result


def validate_report(report, records, kind="http"):
    frames = [item.get("frames") for item in report.get("interfaces", [])]
    counts = [(records + 1) // 2, records // 2] if kind == "multi" else [records]
    parsed = report.get("forensics", {}).get("ip_frames_parsed")
    malformed = (records + 1) // 2 if kind == "malformed" else 0
    arp = records // 3 if kind in ("mixed", "multi") else 0
    expected = records - malformed - arp
    if kind == "diverse":
        cycles, tail = divmod(records, 6)
        expected = cycles * 3 + (tail >= 1) + (tail >= 4)
    if (
        any(type(n) is not int for n in [*frames, parsed])
        or frames != counts
        or parsed != expected
    ):
        raise ValueError(
            f"{kind}: expected {counts} frames and {expected} IP, got {frames} and {parsed}"
        )
    validate_quality(report, malformed, kind)


def validate_quality(report, malformed, kind):
    quality = report.get("quality")
    errors = quality.get("malformed") if isinstance(quality, dict) else None
    if (
        type(errors) is not int
        or errors != malformed
        or report.get("analysis_complete") is not (malformed == 0)
    ):
        raise ValueError(f"{kind}: unexpected assessment quality")


def validate_stdout(directory, records, kind, check_binary):
    # Validate each run outside its measured interval, including warmups
    if check_binary:
        check_binary()
    validate_report(json.loads((directory / "stdout").read_bytes()), records, kind)


def nonnegative(value):
    count = int(value)
    if count < 0:
        raise argparse.ArgumentTypeError("expected a nonnegative integer")
    return count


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


def build(directory, variant, jobs, profile, sample, crates=()):
    root = snapshot(ROOT, directory / f"{variant}-source") if crates else ROOT
    packages = dependencies(root, variant)
    sample["dependencies"] = len(packages)
    available = {line.split()[0] for line in packages} | {"l2-cli"}
    for crate in crates:
        if crate not in available or not (root / "crates" / crate / "src").is_dir():
            raise ValueError(f"{crate} is not a workspace dependency of {variant}")
    command = build_command(directory, variant, jobs, profile)
    sample["build"] = measure(command, directory, cwd=root)
    # Reuse exactly this target with unchanged sources for the no-op rebuild
    sample["warm_build"] = measure(command, directory, cwd=root)
    for crate in crates:
        edit_source(root, crate)
        timing = measure([*command, "--message-format=json"], directory, cwd=root)
        verify_rebuild(directory / "stdout", crate)
        sample.setdefault("incremental", {})[crate] = timing
    return directory / variant / profile / "l2solver"


def suite(
    binary, directory, records, sample, heap, *, warmup=1, samples=3, check_binary=None
):
    info = json.loads(
        subprocess.check_output([binary, "version", "--features", "--json"])
    )
    sample.update(features=info["features"], version=info["version"])
    if heap and "workbench" in sample["features"]:
        sample["heap"] = {"skipped": "jemalloc bypasses heaptrack"}
        heap = False
    output = directory / "stdout"
    for kind in KINDS:
        path = directory / f"{kind}.pcapng"
        command = [binary, "assess", path, "--format", "json"]
        timing = measure_median(
            command,
            directory,
            expected=3 if kind == "malformed" else 0,
            records=records,
            warmup=warmup,
            samples=samples,
            after_run=partial(validate_stdout, directory, records, kind, check_binary),
        )
        sample[kind] = {
            **timing,
            "capture_bytes": path.stat().st_size,
            "records_per_second": records / timing["wall_seconds"],
        }
        if kind == "diverse":
            output.replace(directory / "diverse.json")
        if heap and kind != "malformed":
            sample.setdefault("heap", {})[kind] = heap(kind, command, records)

    sample["many_sources"] = many_sources(
        binary, directory, warmup, samples, check_binary
    )
    sample["aggregate"] = aggregate(
        binary,
        directory,
        records,
        heap,
        warmup=warmup,
        samples=samples,
        check_binary=check_binary,
    )
    sample["reports"] = (
        download(binary, directory / "diverse.json")
        if "daemon" in sample["features"]
        else {"skipped": "daemon feature absent"}
    )


def many_sources(binary, directory, warmup, samples, check_binary):
    # Exercise private file staging with the maximum complete forensic inventory
    capture = directory / "many.pcap"
    saved = directory / "many.json"
    command = [binary, "assess", capture, "--format", "json", "--output", saved]
    output_bytes = 0

    def validate_saved():
        nonlocal output_bytes
        if check_binary:
            check_binary()
        output_bytes = saved.stat().st_size
        if (directory / "stdout").stat().st_size or output_bytes > 32 * 1024**2:
            raise ValueError("unexpected saved assessment output")
        report = json.loads(saved.read_bytes())
        validate_report(report, MANY_FRAMES, "many_sources")
        if (
            len(report["interfaces"][0]["macs"]) != MANY_SOURCES
            or len(report["evidence_refs"]) != MANY_SOURCES
        ):
            raise ValueError("many_sources: missing source identities or references")
        # The CLI only publishes to new paths
        saved.unlink()

    timing = measure_median(
        command,
        directory,
        records=MANY_FRAMES,
        warmup=warmup,
        samples=samples,
        after_run=validate_saved,
    )
    return {
        **timing,
        "records": MANY_FRAMES,
        "sources": MANY_SOURCES,
        "output_bytes": output_bytes,
        "records_per_second": MANY_FRAMES / timing["wall_seconds"],
    }


def aggregate(
    binary, directory, records, heap, *, warmup=1, samples=3, check_binary=None
):
    # Saturate the sensor limit using separate files as required by the CLI
    command = [binary, "aggregate"]
    labels = [f"sensor-{i:02}" for i in range(16)]
    data = (directory / "diverse.json").read_bytes()
    for label in labels:
        path = directory / f"{label}.json"
        path.write_bytes(data)
        command.extend(["--sensor", f"{label}={path}"])

    def validate_aggregate():
        if check_binary:
            check_binary()
        report = json.loads((directory / "stdout").read_bytes())
        if (
            report["totals"]["frames"] != len(labels) * records
            or [s["label"] for s in report["sensors"]] != labels
            or report["analysis_complete"] is not True
        ):
            raise ValueError("aggregate lost sensor data")

    timing = measure_median(
        command, directory, warmup=warmup, samples=samples, after_run=validate_aggregate
    )
    if heap:
        timing["heap"] = heap("aggregate", command)
    return {
        **timing,
        "sensors": len(labels),
        "input_bytes": len(data) * len(labels),
        "reports_per_second": len(labels) / timing["wall_seconds"],
    }


def binary_identity(binary):
    # Shared debug targets can be replaced by another build during a suite
    stat = binary.stat()
    return stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_size


def replay(binary, directory, args, sample, variant):
    identity = binary_identity(binary)

    def check_binary():
        if binary_identity(binary) != identity:
            raise ValueError("binary changed during profiling")

    sample["binary_bytes"] = identity[-1]
    runtime = measure_median(
        [binary, "assess", directory / "fixture.pcap", "--format", "json"],
        directory,
        warmup=args.warmup,
        samples=args.samples,
        records=args.records,
        after_run=partial(
            validate_stdout, directory, args.records, "http", check_binary
        ),
    )
    sample["runtime"] = runtime
    sample["records_per_second"] = args.records / runtime["wall_seconds"]
    if args.suite:
        heap = (
            partial(cli_heap.profile, directory, args.heap_dir, variant)
            if args.heap
            else None
        )
        suite(
            binary,
            directory,
            args.records,
            sample,
            heap,
            warmup=args.warmup,
            samples=args.samples,
            check_binary=check_binary,
        )
    with binary.open("rb") as stream:
        sample["sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
    check_binary()


def run(args, directory):
    capture = directory / "fixture.pcap"
    write_capture(capture, args.records)
    if args.suite:
        write_capture(directory / "many.pcap", MANY_FRAMES, sources=MANY_SOURCES)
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
    variants = ["prebuilt"] if args.binary else args.variant
    for variant in variants:
        sample = {}
        if args.binary:
            binary = args.binary.resolve(strict=True)
            replay(binary, directory, args, sample, variant)
        else:
            # Reclaim each target before starting the next matrix entry
            with tempfile.TemporaryDirectory(dir=directory) as name:
                binary = build(
                    Path(name),
                    variant,
                    args.jobs,
                    args.profile,
                    sample,
                    args.incremental,
                )
                sample["features"] = list(VARIANTS[variant])
                replay(binary, directory, args, sample, variant)
        results[variant] = sample
    return results


def baseline_limits(path, variants, profile):
    baseline = json.loads(path.read_text())
    if not isinstance(baseline, dict) or baseline.get("profile") != profile:
        raise ValueError("baseline needs the same build profile")
    for variant in variants:
        metrics = baseline.get(variant)
        for key in ("dependencies", "binary_bytes"):
            limit = metrics.get(key) if isinstance(metrics, dict) else None
            if type(limit) is not int or limit < 0:
                raise ValueError(f"invalid baseline for {variant}.{key}")
            yield f"{variant}.{key}", limit


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=positive, default=1_000_000)
    parser.add_argument("--warmup", type=nonnegative, default=1)
    parser.add_argument("--samples", type=positive, default=3)
    parser.add_argument("--jobs", type=positive, default=2)
    parser.add_argument("--profile", choices=("debug", "release"), default="debug")
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--matrix", action="store_true", help="build all shipping feature combinations"
    )
    parser.add_argument(
        "--incremental",
        action="append",
        default=[],
        metavar="CRATE",
        help="rebuild after editing this crate in a private copy, repeat per crate",
    )
    parser.add_argument(
        "--heap",
        action="store_true",
        help="profile suite commands with heaptrack (system allocator only)",
    )
    parser.add_argument(
        "--heap-dir",
        type=Path,
        help="enable --heap and save heaptrack traces in a new directory",
    )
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
        help="also measure PCAPNG, 16,384-source saved JSON, aggregate and local reports",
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
    parser.add_argument(
        "--baseline",
        type=Path,
        help="cap dependency count and executable size using a prior build JSON",
    )
    args = parser.parse_args()
    validate_paths(parser, args)
    args.heap = args.heap or args.heap_dir is not None
    args.suite = args.suite or args.heap
    if args.suite and args.records < 3:
        parser.error("--suite requires at least 3 records")
    select_variants(parser, args)
    apply_baseline(parser, args)
    if args.heap_dir:
        try:
            args.heap_dir.mkdir(mode=0o700)
        except OSError as error:
            parser.error(str(error))
    return args


def validate_paths(parser, args):
    if (
        args.binary
        and args.history
        and args.history.exists()
        and args.history.samefile(args.binary)
    ):
        parser.error("--history must be separate from --binary")
    if (
        args.baseline
        and args.history
        and args.history.exists()
        and args.history.samefile(args.baseline)
    ):
        parser.error("--history must be separate from --baseline")


def select_variants(parser, args):
    if args.matrix:
        args.variant = list(VARIANTS)
    if args.incremental and (
        args.binary or len(set(args.incremental)) != len(args.incremental)
    ):
        parser.error("--incremental requires builds and distinct crate names")
    if args.variant and len(set(args.variant)) != len(args.variant):
        parser.error("duplicate variant")

    if not args.binary and not args.variant:
        args.variant = ["reporting", "workbench"]


def apply_baseline(parser, args):
    if args.baseline:
        if args.binary:
            parser.error("--baseline requires builds")
        try:
            args.max.extend(baseline_limits(args.baseline, args.variant, args.profile))
        except (OSError, ValueError) as error:
            parser.error(str(error))


def main():
    args = parse_args()
    # Keep large builds in the checkout. Prebuilt runs need a private output
    # path even when the repository is group-writable or read-only
    target = None
    if not args.binary:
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
