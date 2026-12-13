"""Measure verified CLI downloads and idle cancellation over a private Unix socket."""

import hashlib
import os
import subprocess
import tempfile
import time
from pathlib import Path


def cpu_ticks(pid):
    # The process name in stat can contain spaces and closing parentheses
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


def download(binary, report):
    downloads = 4
    data = report.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    # Relative socket names avoid the Linux pathname limit on deep checkouts
    with tempfile.TemporaryDirectory(prefix="cli-reports-") as name:
        directory = Path(name)
        command = [binary, "reports", "--socket", "registry"]
        serve = [
            *command,
            "serve",
            "--report",
            report,
            "--max-clients",
            str(downloads + 1),
            "--duration",
            "15",
        ]
        with subprocess.Popen(
            serve, cwd=directory, stdout=subprocess.DEVNULL
        ) as server:
            try:
                deadline = time.monotonic() + 5
                while not (directory / "registry").is_socket():
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("local reports registry failed to start")
                    time.sleep(0.01)
                before = cpu_ticks(server.pid)
                start = time.perf_counter()
                time.sleep(0.5)
                idle = time.perf_counter() - start
                cpu = (cpu_ticks(server.pid) - before) / os.sysconf("SC_CLK_TCK")
                # Reserve one spare connection so the server waits for cancellation
                elapsed = 0
                for index in range(downloads):
                    saved = f"saved-{index}"
                    start = time.perf_counter()
                    subprocess.run(
                        [*command, "download", digest, saved],
                        cwd=directory,
                        stdout=subprocess.DEVNULL,
                        check=True,
                        timeout=10,
                    )
                    elapsed += time.perf_counter() - start
                    if (directory / saved).read_bytes() != data:
                        raise ValueError("local report download failed verification")
                start = time.perf_counter()
                server.terminate()
                if server.wait(timeout=5) != 0:
                    raise ValueError("local report service failed to cancel cleanly")
                cancel = time.perf_counter() - start
            finally:
                if server.poll() is None:
                    server.kill()
    return {
        "idle_seconds": idle,
        "idle_cpu_percent": 100 * cpu / idle,
        "cancel_seconds": cancel,
        "downloads": downloads,
        "bytes": downloads * len(data),
        "wall_seconds": elapsed,
        "bytes_per_second": downloads * len(data) / elapsed,
    }
