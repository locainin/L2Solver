"""Exercise the offline TUI through a private pseudo-terminal on Linux."""

import argparse
import json
import os
import pty
import re
import select
import struct
import subprocess
import tempfile
import termios
import time
from contextlib import contextmanager
from pathlib import Path

import pyte

from benchmarks.cli_fixtures import write_capture

ROW = re.compile(r"\s*([1-8])\s+(?:Done|Review)\s+(\d+)\s+\d+\s+(\d+)/4096\s*")


def completed(lines, records):
    rows = [ROW.fullmatch(line) for line in lines]
    return {
        int(match[1])
        for match in rows
        if match and int(match[2]) == records and int(match[3]) == min(4096, records)
    } == set(range(1, 9))


def wireless(path, records):
    # Synthetic raw 802.11 advertisement with no capture hardware or system settings
    frame = bytes.fromhex("80000000 ffffffffffff 020000000001 020000000001") + bytes(14)
    frame += b"\x00\x03lab\x01\x01\x82\x03\x01\x01"
    with path.open("xb") as output:
        output.write(struct.pack("<6I", 0xA1B2C3D4, 0x40002, 0, 0, 65535, 105))
        for i in range(records):
            seconds, micros = divmod(i, 1_000_000)
            output.write(struct.pack("<4I", seconds, micros, len(frame), len(frame)))
            output.write(frame)


@contextmanager
def terminal():
    master, slave = pty.openpty()
    try:
        termios.tcsetwinsize(slave, (36, 120))
        yield master, slave
    finally:
        os.close(master)
        os.close(slave)


class Display:
    def __init__(self, master, child):
        self.master = master
        self.child = child
        self.screen = pyte.Screen(120, 36)
        self.stream = pyte.ByteStream(self.screen)

    def wait(self, predicate, timeout=10):
        deadline = time.monotonic() + timeout
        while not predicate(self.screen.display):
            if self.child.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("dashboard failed to reach expected screen")
            if select.select([self.master], [], [], 0.1)[0]:
                self.stream.feed(os.read(self.master, 65536))

    def panel(self, key, title):
        os.write(self.master, key)
        self.wait(lambda lines: any(title in line for line in lines))


def cpu_seconds(pid):
    # Skip the process name, which can contain spaces and closing parentheses
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def measure(master, child, start, records, cycles, idle):
    display = Display(master, child)
    display.wait(lambda rows: any("Frames" in line for line in rows))
    display.panel(b"m", "Sessions 8/8")
    display.wait(lambda rows: completed(rows, records), timeout=120)
    replay = time.perf_counter() - start
    start = time.perf_counter()
    for _ in range(cycles):
        display.panel(b"c", "Read fr/s")
        display.panel(b"m", "Sessions 8/8")
    changes = 2 * cycles / (time.perf_counter() - start)
    cpu = cpu_seconds(child.pid)
    time.sleep(idle)
    cpu = cpu_seconds(child.pid) - cpu
    start = time.perf_counter()
    os.write(master, b"\x03")
    if child.wait(timeout=5) != 130:
        raise RuntimeError("unexpected dashboard interruption status")
    return {
        "frames": 8 * records,
        "replay_seconds": replay,
        "panel_changes_per_second": changes,
        "idle_seconds": idle,
        "idle_cpu_seconds": cpu,
        "interrupt_seconds": time.perf_counter() - start,
    }


def benchmark(binary, records, cycles, idle):
    if not (1 <= records <= 1_000_000 and 1 <= cycles <= 1000 and 0.1 <= idle <= 60):
        raise ValueError("invalid dashboard benchmark limits")
    with tempfile.TemporaryDirectory() as directory, terminal() as (master, slave):
        paths = [Path(directory) / f"{i}.pcap" for i in range(8)]
        for i, path in enumerate(paths):
            (wireless if i % 2 else write_capture)(path, records)
        original = termios.tcgetattr(slave)
        start = time.perf_counter()
        with subprocess.Popen(
            [binary, "tui", *paths], stdin=slave, stdout=slave, stderr=slave
        ) as child:
            try:
                metrics = measure(master, child, start, records, cycles, idle)
            finally:
                if child.poll() is None:
                    child.kill()
        if termios.tcgetattr(slave) != original:
            raise RuntimeError("dashboard left terminal attributes changed")
        return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--records", type=int, default=10000)
    parser.add_argument("--cycles", type=int, default=20)
    parser.add_argument("--idle", type=float, default=1.0)
    args = parser.parse_args()
    print(
        json.dumps(
            benchmark(args.binary.resolve(), args.records, args.cycles, args.idle)
        )
    )


if __name__ == "__main__":
    main()
