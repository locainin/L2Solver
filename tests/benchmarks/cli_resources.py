import json
import struct
import subprocess
import sys

import pytest

from benchmarks import cli_resources as profile
from benchmarks.cli_fixtures import http_capture, iter_packets


def test_capture_preserves_frames_and_odd_count(tmp_path):
    capture = tmp_path / "test.pcap"
    profile.write_capture(capture, 3)
    fixture = http_capture()
    data = capture.read_bytes()
    assert data[: len(fixture)] == fixture
    offset = 24
    for index in range(3):
        seconds, micros, size, original = struct.unpack_from("<IIII", data, offset)
        assert (seconds, micros) == (1, index)
        assert size == original
        offset += 16 + size
    assert offset == len(data)


def test_builds_are_isolated_and_offline(tmp_path):
    reporting, full = [
        profile.build_command(tmp_path, variant, 2, "release")
        for variant in ("reporting", "workbench")
    ]
    for command in (reporting, full):
        assert {"--offline", "--locked", "--no-default-features", "--release"} <= set(
            command
        )
        assert command[command.index("--jobs") + 1] == "2"
    assert "--features" not in reporting
    assert full[full.index("--features") + 1] == "workbench"
    assert (
        reporting[reporting.index("--target-dir") + 1]
        != full[full.index("--target-dir") + 1]
    )


@pytest.mark.parametrize("frames,parsed", [(1, 2), (2, 1), (True, 1)])
def test_incomplete_assessment_is_rejected(frames, parsed):
    report = {
        "interfaces": [{"frames": frames}],
        "forensics": {"ip_frames_parsed": parsed},
    }
    with pytest.raises(ValueError):
        profile.validate_report(report, 1 if frames is True else 2)


def test_measure_checks_exit_status(tmp_path):
    with pytest.raises(subprocess.CalledProcessError):
        profile.measure([sys.executable, "-c", "raise SystemExit(3)"], tmp_path)


def test_prebuilt_runs_saved_assessment(tmp_path):
    binary = tmp_path / "analyzer"
    binary.write_text(
        "#!/usr/bin/env python3\n"
        "import pathlib, sys\n"
        "assert sys.argv[1] == 'assess' and sys.argv[3:] == ['--format', 'json']\n"
        "assert pathlib.Path(sys.argv[2]).is_file()\n"
        'print(\'{"quality":{"malformed":0},"analysis_complete":true,"interfaces":[{"frames":3}],"forensics":{"ip_frames_parsed":3}}\')\n'
    )
    binary.chmod(0o700)
    result = subprocess.check_output(
        [
            sys.executable,
            "-m",
            "benchmarks.cli_resources",
            "--binary",
            str(binary),
            "--records",
            "3",
        ]
    )
    report = json.loads(result)
    assert report["records"] == 3
    assert report["prebuilt"]["runtime"]["max_rss_kib"] > 0
    assert report["prebuilt"]["records_per_second"] > 0
    assert "build" not in report["prebuilt"]


@pytest.mark.parametrize("option", ["--jobs", "--records"])
def test_zero_limits_fail_before_build(option):
    result = subprocess.run(
        [sys.executable, "-m", "benchmarks.cli_resources", option, "0"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
    assert "positive integer" in result.stderr


def test_installer_features(tmp_path):
    from benchmarks.cli_build import PROFILES

    assert "image-analysis" in PROFILES["production"]
    for variant, features in PROFILES.items():
        command = profile.build_command(tmp_path, variant, 1, "debug")
        actual = command[command.index("--features") + 1].split(",") if features else []
        assert actual == list(features)
        assert "--release" not in command


@pytest.mark.parametrize("kind", ["mixed", "malformed", "multi"])
def test_saved_fixtures(tmp_path, kind):
    path = tmp_path / "input.pcapng"
    profile.write_pcapng(path, 7, kind)
    data = path.read_bytes()
    packets = list(iter_packets(data))
    assert len(packets) == 7
    assert {packet.link_type for packet in packets} == {1}
    # The interface ID is the first field after the enhanced packet block header
    interfaces = [struct.unpack_from("<I", data, packet.offset - 20)[0] for packet in packets]
    assert interfaces == ([0, 1, 0, 1, 0, 1, 0] if kind == "multi" else [0] * 7)
    if kind == "malformed":
        assert any(packet.length < 14 for packet in packets)
    else:
        assert {data[p.offset + 12 : p.offset + 14] for p in packets} == {
            b"\x08\x00",
            b"\x08\x06",
        }


def test_history_and_budget(tmp_path):
    binary = tmp_path / "fixture"
    binary.write_text(
        '#!/bin/sh\necho \'{"quality":{"malformed":0},"analysis_complete":true,"interfaces":[{"frames":1}],"forensics":{"ip_frames_parsed":1}}\'\n'
    )
    binary.chmod(0o700)
    history = tmp_path / "history.jsonl"
    command = [
        sys.executable,
        "-m",
        "benchmarks.cli_resources",
        "--binary",
        str(binary),
        "--records",
        "1",
        "--history",
        str(history),
    ]
    for limit, expected in [(binary.stat().st_size, 0), (1, 1)]:
        run = subprocess.run(
            [*command, "--max", f"prebuilt.binary_bytes={limit}"],
            check=False,
            capture_output=True,
        )
        assert run.returncode == expected, run.stderr
        result = json.loads(run.stdout)
        assert bool(result["violations"]) == bool(expected)
        assert result["environment"]["machine"]
    rows = [json.loads(line) for line in history.read_text().splitlines()]
    assert len(rows) == 2 and rows[-1] == result


@pytest.fixture
def bench_binary():
    import os

    binary = os.environ.get("L2SOLVER_BENCH_BINARY")
    if not binary:
        pytest.skip("set L2SOLVER_BENCH_BINARY for offline smoke")
    return binary


def test_real_offline_suite(bench_binary):
    result = json.loads(
        subprocess.check_output(
            [
                sys.executable,
                "-m",
                "benchmarks.cli_resources",
                "--binary",
                bench_binary,
                "--records",
                "7",
                "--suite",
            ]
        )
    )["prebuilt"]
    for kind in ("mixed", "malformed", "multi"):
        assert result[kind]["records_per_second"] > 0
    assert result["runtime"]["cpu_ns_per_frame"] > 0
    assert result["many_sources"]["sources"] == 16_384
    assert result["many_sources"]["output_bytes"] > 0
    assert result["many_sources"]["cpu_ns_per_frame"] > 0
    assert result["aggregate"]["reports_per_second"] > 0
    assert result["aggregate"]["sensors"] == 16
    assert (
        result["diverse"]["cpu_percent"] > 0 or result["diverse"]["user_seconds"] == 0
    )
    if "daemon" in result["features"]:
        assert result["reports"]["bytes_per_second"] > 0
        assert result["reports"]["idle_cpu_percent"] >= 0
        assert result["reports"]["cancel_seconds"] > 0
    else:
        assert "skipped" in result["reports"]


def test_complete_assessment_larger_than_json_budget(bench_binary, tmp_path):
    # Reach the MAC inventory limit while keeping IP observations within budget
    capture = tmp_path / "mixed.pcap"
    fixture = http_capture()
    packet = next(iter_packets(fixture))
    ip = fixture[packet.offset : packet.offset + packet.length]
    other = ip[:12] + bytes.fromhex("88b5") + bytes(46)
    with capture.open("xb") as output:
        output.write(fixture[:24])
        for index in range(65_536):
            frame = ip if index % 4 == 0 else other
            output.write(struct.pack("<IIII", 1, index, len(frame), len(frame)))
            output.write(
                frame[:6] + b"\x02\x00" + index.to_bytes(4, "big") + frame[12:]
            )

    base = [bench_binary, "assess", capture]
    subprocess.run(base, check=True, capture_output=True)
    base.extend(["--format", "json"])
    saved = tmp_path / "report.json"
    for options in ([], ["--output", saved]):
        result = subprocess.run([*base, *options], capture_output=True, check=False)
        assert result.returncode == 1 and not result.stdout and not saved.exists()
        assert b"--summary-only" in result.stderr

    compact = subprocess.check_output([*base, "--summary-only"])
    report = json.loads(compact)
    assert report["analysis_complete"] is True
    assert report["quality"]["frames"] == 65_536
    assert report["forensics"]["ip_frames_parsed"] == 16_384
    saved.write_bytes(compact)
    validated = subprocess.check_output([bench_binary, "report-validate", saved])
    assert json.loads(validated)["analysis_complete"] is True
    conflict = subprocess.run(
        [*base, "--output", saved], capture_output=True, check=False
    )
    assert conflict.returncode == 1 and saved.read_bytes() == compact


def test_clean_then_warm(tmp_path, monkeypatch):
    calls = []

    def timed(command, directory, *, cwd):
        calls.append(command.copy())
        return {"wall_seconds": len(calls)}

    monkeypatch.setattr(profile, "measure", timed)
    monkeypatch.setattr(profile, "dependencies", lambda root, variant: set())
    sample = {}
    binary = profile.build(tmp_path, "lean", 2, "debug", sample)
    assert calls == [profile.build_command(tmp_path, "lean", 2, "debug")] * 2
    assert sample["build"]["wall_seconds"] == 1
    assert sample["warm_build"]["wall_seconds"] == 2
    assert binary == tmp_path / "lean/debug/l2solver"


@pytest.mark.parametrize("limit", ["x=nan", "x=inf", "x=-1", "x", "=2"])
def test_invalid_budget(limit):
    import argparse

    with pytest.raises(argparse.ArgumentTypeError):
        profile.budget(limit)


def test_minimum_and_missing_metric():
    report = {"sample": {"rate": 2}}
    assert not profile.violations(report, [("sample.rate", 2)], [])
    assert profile.violations(report, [("sample.rate", 3)], [])
    assert profile.violations(report, [], [("sample.missing", 4)])


def test_changed_binary_is_rejected(tmp_path):
    binary = tmp_path / "changing"
    binary.write_text(
        '#!/bin/sh\ntouch "$0.replacement"\nmv "$0.replacement" "$0"\necho \'{"quality":{"malformed":0},"analysis_complete":true,"interfaces":[{"frames":1}],"forensics":{"ip_frames_parsed":1}}\'\n'
    )
    binary.chmod(0o700)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "benchmarks.cli_resources",
            "--binary",
            str(binary),
            "--records",
            "1",
        ],
        check=False,
        capture_output=True,
    )
    assert result.returncode and b"binary changed" in result.stderr


def test_suite_requires_three_records(monkeypatch, capsys):
    args = ["cli_resources", "--suite", "--records", "2"]
    monkeypatch.setattr(sys, "argv", args)
    with pytest.raises(SystemExit) as error:
        profile.parse_args()
    assert error.value.code == 2
    assert "at least 3 records" in capsys.readouterr().err
    args[-1] = "3"
    assert profile.parse_args().records == 3


@pytest.mark.parametrize(("frames", "parsed"), [(6, 3), (7, 4), (9, 4), (10, 5)])
def test_diverse_incomplete_cycle(frames, parsed):
    report = {
        "interfaces": [{"frames": frames}],
        "forensics": {"ip_frames_parsed": parsed},
        "analysis_complete": True,
        "quality": {"malformed": 0},
    }
    profile.validate_report(report, frames, "diverse")
    report["forensics"]["ip_frames_parsed"] += 1
    with pytest.raises(ValueError, match="diverse"):
        profile.validate_report(report, frames, "diverse")


def test_malformed_counts_are_required():
    report = {
        "interfaces": [{"frames": 3}],
        "forensics": {"ip_frames_parsed": 1},
        "analysis_complete": False,
        "quality": {"malformed": 1},
    }
    with pytest.raises(ValueError, match="quality"):
        profile.validate_report(report, 3, "malformed")


def test_expected_incomplete_rejects_success(tmp_path):
    with pytest.raises(ValueError, match="expected exit 3"):
        profile.measure([sys.executable, "-c", "pass"], tmp_path, expected=3)


def test_history_cannot_append_to_binary(tmp_path):
    binary = tmp_path / "fixture"
    binary.write_text("#!/bin/sh\nexit 1\n")
    binary.chmod(0o700)
    history = tmp_path / "history"
    history.hardlink_to(binary)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "benchmarks.cli_resources",
            "--binary",
            str(binary),
            "--history",
            str(history),
            "--records",
            "1",
        ],
        check=False,
        capture_output=True,
    )
    assert result.returncode == 2
    assert b"history" in result.stderr


def test_matrix_has_each_shipping_combination_once(monkeypatch):
    from itertools import combinations

    from benchmarks.cli_build import PROFILES

    monkeypatch.setattr(sys, "argv", ["profile", "--matrix"])
    variants = profile.parse_args().variant
    expected = {
        frozenset(group)
        for n in range(len(PROFILES["production"]) + 1)
        for group in combinations(PROFILES["production"], n)
        if "image-analysis" not in group or "workbench" in group
    }
    assert len(variants) == len(expected)
    assert {frozenset(profile.VARIANTS[v]) for v in variants} == expected


def test_incremental_build_leaves_original_untouched(tmp_path, monkeypatch):
    root = tmp_path / "source"
    crate = root / "crates/l2-cli"
    (crate / "src").mkdir(parents=True)
    (root / "xtask").mkdir()
    (root / "Cargo.toml").write_text(
        '[workspace]\nmembers=["crates/*"]\nresolver="3"\n'
    )
    (crate / "Cargo.toml").write_text(
        '[package]\nname="l2-cli"\nversion="0.1.0"\nedition="2024"\n'
        '[[bin]]\nname="l2solver"\npath="src/main.rs"\n'
    )
    main = crate / "src/main.rs"
    main.write_text("fn main() {}")
    stamp = main.stat().st_mtime_ns
    subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=root, check=True)
    monkeypatch.setattr(profile, "ROOT", root)
    sample = {}
    binary = profile.build(tmp_path, "reporting", 1, "debug", sample, ["l2-cli"])
    assert binary.is_file()
    assert sample["dependencies"] == 0
    assert sample["incremental"]["l2-cli"]["wall_seconds"] > 0
    assert main.stat().st_mtime_ns == stamp and main.read_text() == "fn main() {}"
    assert not (root / "target").exists()


def test_diverse_cycle(tmp_path):
    path = tmp_path / "diverse.pcapng"
    profile.write_pcapng(path, 12, "diverse")
    data = path.read_bytes()
    types = [data[p.offset + 12 : p.offset + 14].hex() for p in iter_packets(data)]
    assert types == ["0800", "0806", "88cc", "8100", "888e", "86dd"] * 2


def test_heaptrack_summary(tmp_path):
    from benchmarks.cli_heap import summary

    stacks = tmp_path / "stacks"
    stacks.write_text("main;allocate buffer; 100\nmain;read; 30\n")
    report = "calls to allocation functions: 42 (42/s)\n"
    assert summary(report, stacks, 3) == {
        "allocations": 42,
        "peak_heap_bytes": 130,
        "allocations_per_frame": 14,
    }
    with pytest.raises(ValueError):
        summary("", stacks, 3)


def test_baseline_caps_build_growth(tmp_path, monkeypatch):
    baseline = tmp_path / "reference.json"
    baseline.write_text(
        json.dumps(
            {
                "profile": "release",
                "reporting": {"dependencies": 115, "binary_bytes": 500},
            }
        )
    )
    monkeypatch.setattr(
        sys, "argv", ["profile", "--variant", "reporting", "--baseline", str(baseline)]
    )
    with pytest.raises(SystemExit):
        profile.parse_args()
    sys.argv.extend(["--profile", "release"])
    limits = profile.parse_args().max
    assert dict(limits) == {
        "reporting.dependencies": 115,
        "reporting.binary_bytes": 500,
    }
    current = {"reporting": {"dependencies": 116, "binary_bytes": 501}}
    assert len(profile.violations(current, [], limits)) == 2


def test_diverse_addresses_are_bounded(tmp_path):
    path = tmp_path / "input.pcapng"
    profile.write_pcapng(path, 6 * 100, "diverse")
    data = path.read_bytes()
    addresses = {
        data[p.offset + 28 : p.offset + 32] for p in list(iter_packets(data))[1::6]
    }
    assert len(addresses) == 64


def test_snapshot_rejects_linked_source(tmp_path):
    root = tmp_path / "workspace"
    (root / "crates").mkdir(parents=True)
    (root / "Cargo.toml").touch()
    (root / "Cargo.lock").touch()
    (root / "crates" / "linked").symlink_to(tmp_path)
    with pytest.raises(ValueError, match="linked"):
        profile.snapshot(root, tmp_path / "copy")


def test_heap_traces(tmp_path):
    import os
    import shutil

    if not shutil.which("heaptrack") or not shutil.which("heaptrack_print"):
        pytest.skip("heaptrack tools unavailable")

    binary = os.environ.get("L2SOLVER_BENCH_BINARY")
    if not binary:
        pytest.skip("set L2SOLVER_BENCH_BINARY for heaptrack smoke")
    traces = tmp_path / "profiles"
    command = [
        sys.executable,
        "-m",
        "benchmarks.cli_resources",
        "--binary",
        binary,
        "--records",
        "13",
        "--heap-dir",
        str(traces),
    ]
    sample = json.loads(subprocess.check_output(command))["prebuilt"]
    if "workbench" in sample["features"]:
        assert "skipped" in sample["heap"]
    else:
        assert sample["heap"]["diverse"]["allocations_per_frame"] > 0
        assert sample["aggregate"]["heap"]["peak_heap_bytes"] > 0
        assert {p.stem for p in traces.iterdir()} == {
            "prebuilt-mixed",
            "prebuilt-multi",
            "prebuilt-diverse",
            "prebuilt-aggregate",
        }
    assert subprocess.run(command, check=False, capture_output=True).returncode == 2


@pytest.mark.parametrize(
    "options",
    [
        ["--variant", "reporting", "--variant", "reporting"],
        ["--incremental", "l2-core", "--binary", "unused"],
        ["--incremental", "l2-cli", "--incremental", "l2-cli"],
    ],
)
def test_conflicting_build_options(options, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["profile", *options])
    with pytest.raises(SystemExit):
        profile.parse_args()


def test_history_preserves_baseline(tmp_path, monkeypatch):
    path = tmp_path / "reference.json"
    path.write_text("{}")
    monkeypatch.setattr(
        sys, "argv", ["profile", "--history", str(path), "--baseline", str(path)]
    )
    with pytest.raises(SystemExit):
        profile.parse_args()


@pytest.mark.parametrize(
    "bad_data",
    [
        b"\x0a\x0d\x0d\x0a\x00\x00\x00\x00\x4d\x3c\x2b\x1a",
        b"\x0a\x0d\x0d\x0a\x1c\x00\x00\x00\x4d\x3c\x2b\x1a" + b"\x00" * 12 + b"\x00\x00\x00\x00",
        b"\xd4\xc3\xb2\xa1" + b"\x00" * 20 + b"\x01\x00\x00\x00\x00\x00\x00\x00\x20\x00\x00\x00\x20\x00\x00\x00",
    ],
    ids=["zero-length-pcapng", "mismatched-trailer-pcapng", "truncated-classic-pcap"],
)
def test_iter_packets_malformed(bad_data):
    with pytest.raises(ValueError):
        list(iter_packets(bad_data))


def test_measure_median_discards_warmup_and_takes_median(tmp_path, monkeypatch):
    samples = iter([
        {"wall_seconds": 9.0, "user_seconds": 8.0, "system_seconds": 1.0, "max_rss_kib": 999},
        {"wall_seconds": 3.0, "user_seconds": 2.0, "system_seconds": 0.5, "max_rss_kib": 300},
        {"wall_seconds": 1.0, "user_seconds": 0.8, "system_seconds": 0.1, "max_rss_kib": 100},
        {"wall_seconds": 2.0, "user_seconds": 1.4, "system_seconds": 0.3, "max_rss_kib": 200},
    ])
    monkeypatch.setattr(profile, "measure", lambda *args, **kwargs: next(samples))
    result = profile.measure_median(["true"], tmp_path, warmup=1, samples=3)
    assert result == {
        "wall_seconds": 2.0,
        "user_seconds": 1.4,
        "system_seconds": 0.3,
        "max_rss_kib": 200,
    }


def test_heaptrack_profile_selects_largest_trace_when_multiple_exist(tmp_path, monkeypatch):
    from benchmarks import cli_heap

    def fake_run(command, **kwargs):
        output_prefix = command[command.index("-o") + 1]
        output_prefix.with_name("trace.100.zst").write_bytes(b"small")
        output_prefix.with_name("trace.200.zst").write_bytes(b"larger target trace")

    seen = []

    def fake_check_output(command, **kwargs):
        seen.append(command[-1].name)
        stacks = command[command.index("-F") + 1]
        stacks.write_text("main;alloc; 64\n")
        return "calls to allocation functions: 8 (8/s)\n"

    monkeypatch.setattr(cli_heap.subprocess, "run", fake_run)
    monkeypatch.setattr(cli_heap.subprocess, "check_output", fake_check_output)
    result = cli_heap.profile(tmp_path, None, "reporting", "mixed", ["true"], frames=2)
    assert seen == ["trace.200.zst"]
    assert result == {
        "allocations": 8,
        "peak_heap_bytes": 64,
        "allocations_per_frame": 4.0,
    }


@pytest.mark.parametrize(
    "quality,complete",
    [
        (None, True),
        ({}, True),
        ({"malformed": 0}, False),
        ({"malformed": 1}, True),
        ({"malformed": False}, True),
    ],
)
def test_http_requires_complete_quality(quality, complete):
    report = {
        "interfaces": [{"frames": 1}],
        "forensics": {"ip_frames_parsed": 1},
        "quality": quality,
        "analysis_complete": complete,
    }
    with pytest.raises(ValueError, match="quality"):
        profile.validate_report(report, 1)


def test_cpu_per_frame_uses_paired_samples(tmp_path, monkeypatch):
    samples = (
        {
            "wall_seconds": 10,
            "user_seconds": user,
            "system_seconds": system,
            "max_rss_kib": 100,
        }
        for user, system in [(9, 1), (1, 7), (2, 2)]
    )
    monkeypatch.setattr(profile, "measure", lambda *args, **kwargs: next(samples))
    result = profile.measure_median(
        ["true"], tmp_path, warmup=0, samples=3, records=1000
    )
    assert result["cpu_ns_per_frame"] == 8_000_000
    assert result["cpu_percent"] == 80


def test_many_sources_preserve_frame_payloads(tmp_path):
    path = tmp_path / "sources.pcap"
    profile.write_capture(path, 7, sources=3)
    data = path.read_bytes()
    frames = [data[p.offset : p.offset + p.length] for p in iter_packets(data)]
    sources = [frame[6:12] for frame in frames]
    assert len(set(sources)) == 3
    assert sources[:4] == sources[3:]
    original = http_capture()
    templates = [
        original[p.offset : p.offset + p.length] for p in iter_packets(original)
    ]
    for i, frame in enumerate(frames):
        assert frame[:6] + bytes(6) + frame[12:] == templates[i % 2]


def test_measure_preserves_child_output_and_cpu(tmp_path):
    timing = profile.measure(
        [sys.executable, "-c", "print(sum(range(100000)))"], tmp_path
    )
    assert (tmp_path / "stdout").read_bytes() == b"4999950000\n"
    assert timing["user_seconds"] + timing["system_seconds"] > 0
    assert timing["max_rss_kib"] > 0


def test_replay_rejects_bad_first_sample(tmp_path, monkeypatch):
    from types import SimpleNamespace

    binary = tmp_path / "binary"
    binary.touch()
    complete = iter([False, True])

    def measure(*args, **kwargs):
        report = {
            "interfaces": [{"frames": 1}],
            "forensics": {"ip_frames_parsed": 1},
            "quality": {"malformed": 0},
            "analysis_complete": next(complete),
        }
        (tmp_path / "stdout").write_text(json.dumps(report))
        return {
            "wall_seconds": 1,
            "user_seconds": 1,
            "system_seconds": 0,
            "max_rss_kib": 100,
        }

    monkeypatch.setattr(profile, "measure", measure)
    args = SimpleNamespace(warmup=0, samples=2, records=1, suite=False)
    with pytest.raises(ValueError, match="quality"):
        profile.replay(binary, tmp_path, args, {}, "prebuilt")
