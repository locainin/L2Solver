"""Measure one verified CLI download over a private Unix socket."""

import hashlib
import subprocess
import tempfile
import time
from pathlib import Path


def download(binary, report):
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
            "1",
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
                start = time.perf_counter()
                subprocess.run(
                    [*command, "download", digest, "saved"],
                    cwd=directory,
                    stdout=subprocess.DEVNULL,
                    check=True,
                    timeout=10,
                )
                elapsed = time.perf_counter() - start
                if (
                    server.wait(timeout=5) != 0
                    or (directory / "saved").read_bytes() != data
                ):
                    raise ValueError("local report download failed verification")
            finally:
                if server.poll() is None:
                    server.kill()
    return {
        "bytes": len(data),
        "wall_seconds": elapsed,
        "bytes_per_second": len(data) / elapsed,
    }
