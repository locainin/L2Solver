"""Run one Linux measurement in a small process isolated from report validation."""

import os
import sys
import time


def main(output, command):
    # A large caller can otherwise contribute its own peak RSS to the next sample
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        start = time.perf_counter_ns()
        pid = os.posix_spawnp(
            command[0],
            command,
            os.environ,
            file_actions=[(os.POSIX_SPAWN_DUP2, fd, 1)],
        )
        _, status, usage = os.wait4(pid, 0)
        elapsed = time.perf_counter_ns() - start
    finally:
        os.close(fd)
    print(
        os.waitstatus_to_exitcode(status),
        elapsed,
        usage.ru_utime,
        usage.ru_stime,
        usage.ru_maxrss,
    )


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
