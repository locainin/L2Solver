"""Offline dashboard resource regression tests."""

import os
from pathlib import Path

import pytest

pytest.importorskip("pyte")
from benchmarks import cli_dashboard


def test_ignores_partial_or_mismatched_sessions():
    row = "  1 Done              7        0     7/4096"
    assert not cli_dashboard.completed([row] * 8, 7)
    lines = [row.replace("1 Done", f"{i} Done") for i in range(1, 9)]
    assert cli_dashboard.completed(lines, 7)
    assert not cli_dashboard.completed(lines, 8)
    lines[5] = lines[5].replace("Done", "Reading")
    assert not cli_dashboard.completed(lines, 7)


@pytest.mark.skipif(
    "L2SOLVER_BENCH_BINARY" not in os.environ, reason="provide TUI executable"
)
def test_eight_sessions_and_terminal_restoration():
    binary = Path(os.environ["L2SOLVER_BENCH_BINARY"]).resolve()
    metrics = cli_dashboard.benchmark(binary, 7, 2, 0.2)
    assert metrics["frames"] == 56
    assert metrics["panel_changes_per_second"] > 0
    assert metrics["idle_cpu_seconds"] >= 0
    assert metrics["interrupt_seconds"] > 0
