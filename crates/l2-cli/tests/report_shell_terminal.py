"""Exercise the real canonical terminal in an isolated registry session."""

import os
import pty
import select
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def main():
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "sample").write_text(
            '{"schema_version":1,"tool_version":"test","analysis_complete":true,'
            '"quality":{"frames":10},"interfaces":[],"findings":[],"coverage":[],"evidence":[]}'
        )
        cli = [binary, "reports", "--socket", "registry"]
        with subprocess.Popen(
            [
                *cli,
                "serve",
                "--report",
                "sample",
                "--duration",
                "8",
                "--max-clients",
                "4",
            ],
            cwd=root,
        ) as service:
            for _ in range(400):
                if (root / "registry").exists():
                    break
                assert service.poll() is None
                time.sleep(0.01)
            master, slave = pty.openpty()
            try:

                def run(limit):
                    return subprocess.run(
                        [*cli, "shell"],
                        cwd=root,
                        stdin=slave,
                        capture_output=True,
                        check=False,
                        timeout=4,
                        env={**os.environ, "L2SOLVER_SHELL_IDLE_SECONDS": limit},
                    )

                for invalid in ("0", "301"):
                    result = run(invalid)
                    assert result.returncode != 0
                    assert b"1 to 300" in result.stderr, result.stderr

                os.write(master, b"x" * 4096 + b"\n")
                result = run("300")
                assert result.returncode != 0
                assert b"terminal command too long" in result.stderr, result.stderr

                os.write(master, b"su\t\npartial")
                start = time.monotonic()
                result = run("1")
                assert time.monotonic() - start >= 0.9
                assert result.returncode == 0, result.stderr
                assert b"reports> summary\n" in result.stdout, result.stdout
                assert b"idle timeout" in result.stdout, result.stdout
                # Only the new newline should reach the next terminal reader
                os.write(master, b"\n")
                assert select.select([slave], [], [], 1)[0]
                assert os.read(slave, 4096) == b"\n"
            finally:
                os.close(master)
                os.close(slave)
            assert service.wait(timeout=3) == 0


if __name__ == "__main__":
    main()
