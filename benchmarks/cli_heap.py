"""Measure whole-command allocations separately from normal runtime samples."""

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


def summary(report, stacks, frames):
    calls = re.search(r"^calls to allocation functions: (\d+)", report, re.MULTILINE)
    # Folded peak stacks retain byte precision lost in the human-readable summary
    with stacks.open() as stream:
        peak = sum(int(line.rsplit(maxsplit=1)[-1]) for line in stream)
    if not calls or not peak or not int(calls[1]):
        raise ValueError("missing heaptrack measurements")
    allocations = int(calls[1])
    result = {"allocations": allocations, "peak_heap_bytes": peak}
    if frames:
        result["allocations_per_frame"] = allocations / frames
    return result


def profile(directory, archive, variant, kind, command, frames=None):
    env = {**os.environ, "LC_ALL": "C", "DEBUGINFOD_URLS": ""}
    with tempfile.TemporaryDirectory(dir=directory) as name:
        root = Path(name)
        stacks = root / "peak"
        subprocess.run(
            ["heaptrack", "--record-only", "-o", root / "trace", *command],
            stdout=subprocess.DEVNULL,
            env=env,
            check=True,
        )
        traces = sorted(root.glob("trace.*"))
        if not traces:
            raise ValueError("missing heaptrack trace")
        # Heaptrack writes one file per child process; select the largest trace
        trace = max(traces, key=lambda path: (path.stat().st_size, path.name))
        report = subprocess.check_output(
            [
                "heaptrack_print",
                "-n",
                "0",
                "-F",
                stacks,
                "--flamegraph-cost-type",
                "peak",
                trace,
            ],
            text=True,
            env=env,
        )
        result = summary(report, stacks, frames)
        if archive:
            # Preserve full allocation call stacks for later frame-copy analysis
            with (
                (archive / f"{variant}-{kind}{trace.suffix}").open("xb") as output,
                trace.open("rb") as source,
            ):
                shutil.copyfileobj(source, output)
        return result
