"""Process supervision keeps deadlines and retained logs bounded."""

import json
import os
import signal
import socket
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from unittest.mock import patch

import pytest

import benchmarks.runner.process as process_module
from benchmarks.runner.process import _CapturedStream, run_child

POSIX_ONLY = pytest.mark.skipif(os.name != "posix", reason="requires POSIX process-group signal handling")
LINUX_ONLY = pytest.mark.skipif(sys.platform != "linux", reason="requires Linux process metrics")
WAITID_ONLY = pytest.mark.skipif(not process_module._HAS_WAITID_WNOWAIT, reason="requires POSIX waitid with WNOWAIT")


def py_cmd(code):
    return [sys.executable, "-c", textwrap.dedent(code)]


def run_with_group_signal_observer(command, directory, timeout):
    original_popen = process_module.subprocess.Popen
    original_killpg = os.killpg
    children, signal_states = [], []

    def recording_popen(*args, **kwargs):
        child = original_popen(*args, **kwargs)
        children.append(child)
        return child

    def recording_killpg(process_group, requested_signal):
        if children and process_group == children[0].pid:
            signal_states.append(children[0].returncode)
        return original_killpg(process_group, requested_signal)

    with (
        patch.object(process_module.subprocess, "Popen", side_effect=recording_popen),
        patch.object(process_module.os, "killpg", side_effect=recording_killpg),
    ):
        result = run_child(command, directory, timeout)
    return result, signal_states, children[0]


def test_default_working_directory_is_the_log_directory(tmp_path):
    result = run_child(py_cmd("from pathlib import Path; Path('legacy').touch()"), tmp_path, 5)
    assert result[:3] == (0, None, None)
    assert (tmp_path / "legacy").is_file()


def test_child_uses_requested_working_directory_and_separate_logs(tmp_path):
    work, logs = tmp_path / "source", tmp_path / "results"
    work.mkdir()
    logs.mkdir()
    (work / "fixture.py").write_text("VALUE = 'source fixture'\n")
    result = run_child(
        py_cmd("import fixture; from pathlib import Path; Path('child.txt').write_text(fixture.VALUE); print(fixture.VALUE)"),
        logs, 5, working_directory=work,
    )
    assert result[:3] == (0, None, None)
    assert (work / "child.txt").read_text() == "source fixture"
    assert (logs / "stdout.log").read_text() == "source fixture\n"
    assert (logs / "stderr.log").is_file() and not (work / "stdout.log").exists()


@pytest.mark.parametrize("kind", ["missing", "file"])
def test_invalid_working_directory_rejects_before_logs_or_child(tmp_path, kind):
    working_directory = tmp_path / kind
    if kind == "file":
        working_directory.write_text("not a directory")
    marker = tmp_path / "child-started"
    with pytest.raises(ValueError, match="working directory"):
        run_child(py_cmd(f"from pathlib import Path; Path({str(marker)!r}).touch()"), tmp_path, 5, working_directory=working_directory)
    assert not marker.exists()
    assert not (tmp_path / "stdout.log").exists() and not (tmp_path / "stderr.log").exists()


@POSIX_ONLY
def test_callbacks_and_interrupt_use_logs_with_separate_working_directory(tmp_path):
    work, logs = tmp_path / "source", tmp_path / "results"
    work.mkdir()
    logs.mkdir()
    samples = []
    command = py_cmd(
        "import signal, sys, time; signal.signal(signal.SIGINT, lambda *_: sys.exit(130)); "
        "print('ready', file=sys.stderr, flush=True); time.sleep(10)"
    )

    def ready(paths):
        assert paths["stderr"] == logs / "stderr.log"
        return "ready" in paths["stderr"].read_text()

    result = run_child(command, logs, 5, working_directory=work, interrupt_when=ready, sample=lambda: samples.append(True))
    assert result[:3] == (130, None, None)
    assert result[3]["interrupt_sent"] and result[3]["log_capture_complete"] and samples


def test_sample_callback_runs_while_child_is_monitored(tmp_path):
    samples = []
    result = run_child(py_cmd("import time; time.sleep(0.1)"), tmp_path, 2, sample=lambda: samples.append(True))
    assert result[:3] == (0, None, None) and len(samples) > 0


def test_sample_callback_failure_stops_owned_child(tmp_path):
    with pytest.raises(ValueError, match="observation unavailable"):
        run_child(
            py_cmd("import time; time.sleep(10)"), tmp_path, 2,
            sample=lambda: (_ for _ in ()).throw(ValueError("observation unavailable")),
        )


def test_child_receives_explicit_environment_overrides(tmp_path):
    result = run_child(
        py_cmd("import os; print(os.environ['L2SOLVER_BENCHMARK_ENV'])"),
        tmp_path, 5, env={**os.environ, "L2SOLVER_BENCHMARK_ENV": "isolated"},
    )
    assert result[:3] == (0, None, None)
    assert (tmp_path / "stdout.log").read_text() == "isolated\n"


@POSIX_ONLY
def test_child_can_be_interrupted_after_a_log_event(tmp_path):
    command = py_cmd("""
        import os, signal, sys, time
        def stop(_signal, _frame):
            # SIGINT can arrive before the buffered stderr write has returned
            os.write(2, b'received-interrupt')
            raise SystemExit(130)
        signal.signal(signal.SIGINT, stop)
        print('active-search', file=sys.stderr, flush=True)
        while True:
            time.sleep(0.01)
    """)
    result = run_child(command, tmp_path, 5, interrupt_when=lambda logs: "active-search" in logs["stderr"].read_text())
    assert result[:3] == (130, None, None)
    assert result[3]["interrupt_sent"]
    assert "received-interrupt" in (tmp_path / "stderr.log").read_text()


@LINUX_ONLY
def test_child_cpu_and_io_metrics_cover_analyzer_work(tmp_path):
    payload_size = 262_144
    command = py_cmd(f"""
        import os
        payload = b'x' * {payload_size}
        with open('input.bin', 'wb') as target:
            target.write(payload); target.flush(); os.fsync(target.fileno())
        with open('input.bin', 'rb') as source:
            observed = source.read()
        checksum = 0
        for value in range(500_000):
            checksum = (checksum + value) & 0xffffffff
        with open('output.bin', 'wb') as target:
            target.write(observed); target.flush(); os.fsync(target.fileno())
    """)
    result = run_child(command, tmp_path, 5)
    assert result[:3] == (0, None, None)
    metrics = result[3]
    assert metrics["user_cpu_seconds"] > 0 and metrics["system_cpu_seconds"] >= 0
    assert metrics["cpu_measurement_scope"] == "rusage_children_delta_for_waited_children"
    assert metrics["process_io_bytes"] is not None and metrics["io_samples"] >= 1
    assert set(metrics["process_io_bytes"]) == {"rchar_bytes", "wchar_bytes", "read_bytes", "write_bytes"}
    assert metrics["process_io_bytes"]["rchar_bytes"] >= payload_size
    assert metrics["process_io_bytes"]["wchar_bytes"] >= payload_size * 2


@LINUX_ONLY
@WAITID_ONLY
@pytest.mark.parametrize("deny_initial_open", [False, True])
def test_io_counts_include_writes_after_initial_sample_when_zombie_open_is_denied(tmp_path, deny_initial_open):
    parent_socket, child_socket = socket.socketpair()
    try:
        parent_socket.settimeout(5)
        payload_size = 262_144
        command = py_cmd(f"""
            import os, socket
            with socket.socket(fileno={child_socket.fileno()}) as gate:
                assert gate.recv(1) == b'x'
                for name in ('first.bin', 'second.bin'):
                    with open(name, 'wb') as target:
                        target.write(b'x' * {payload_size}); target.flush(); os.fsync(target.fileno())
        """)
        original_popen, original_open = subprocess.Popen, Path.open
        state = {"child": None, "exited": False, "initial_open_denied": False}

        def start_child(*args, **kwargs):
            kwargs["pass_fds"] = (child_socket.fileno(),)
            state["child"] = original_popen(*args, **kwargs)
            child_socket.close()
            return state["child"]

        def deny_zombie_open(path, *args, **kwargs):
            child = state["child"]
            if child and path == Path(f"/proc/{child.pid}/io"):
                # Older Linux kernels make the zombie proc file root-owned
                if state["exited"]:
                    raise PermissionError("zombie proc file is owned by root")
                if deny_initial_open and not state["initial_open_denied"]:
                    state["initial_open_denied"] = True
                    raise PermissionError("proc I/O is temporarily unavailable")
            return original_open(path, *args, **kwargs)

        def finish_child_before_next_sample(_logs):
            # Let both writes finish after the first sample and before the next one
            parent_socket.sendall(b"x")
            assert parent_socket.recv(1) == b""
            os.waitid(os.P_PID, state["child"].pid, os.WEXITED | os.WNOWAIT)
            state["exited"] = True
            return False

        with (
            patch.object(process_module.subprocess, "Popen", side_effect=start_child),
            patch.object(Path, "open", deny_zombie_open),
        ):
            result = run_child(command, tmp_path, 5, interrupt_when=finish_child_before_next_sample)

        assert result[:3] == (0, None, None) and state["exited"]
        assert state["initial_open_denied"] == deny_initial_open
        assert result[3]["process_io_bytes"]["wchar_bytes"] >= payload_size * 2
    finally:
        parent_socket.close()
        child_socket.close()


@LINUX_ONLY
def test_unavailable_proc_io_leaves_metrics_unavailable(tmp_path):
    original_open = Path.open

    def deny_proc_io(path, *args, **kwargs):
        if path.parent.parent == Path("/proc") and path.name == "io":
            raise PermissionError("proc I/O counters are unavailable")
        return original_open(path, *args, **kwargs)

    with patch.object(Path, "open", deny_proc_io):
        result = run_child(py_cmd("pass"), tmp_path, 5)
    assert result[:3] == (0, None, None)
    assert result[3]["process_io_bytes"] is None and result[3]["io_samples"] == 0


@LINUX_ONLY
def test_proc_io_path_is_not_reopened_after_child_is_reaped(tmp_path):
    original_popen, original_open = subprocess.Popen, Path.open
    state = {"child": None, "late_opens": 0}

    def start_child(*args, **kwargs):
        state["child"] = original_popen(*args, **kwargs)
        return state["child"]

    def deny_proc_io(path, *args, **kwargs):
        child = state["child"]
        if child and path == Path(f"/proc/{child.pid}/io"):
            if child.returncode is not None:
                state["late_opens"] += 1
            raise PermissionError("proc I/O counters are unavailable")
        return original_open(path, *args, **kwargs)

    with (
        patch.object(process_module.subprocess, "Popen", side_effect=start_child),
        patch.object(process_module, "_HAS_WAITID_WNOWAIT", False),
        patch.object(Path, "open", deny_proc_io),
    ):
        result = run_child(py_cmd("pass"), tmp_path, 5)
    assert result[:3] == (0, None, None)
    assert result[3]["process_io_bytes"] is None and state["late_opens"] == 0


@LINUX_ONLY
def test_proc_io_handle_is_closed_when_observer_raises(tmp_path):
    original_open = Path.open
    handles = []

    def record_proc_io(path, *args, **kwargs):
        opened = original_open(path, *args, **kwargs)
        if path.parent.parent == Path("/proc") and path.name == "io":
            handles.append(opened)
        return opened

    with (
        patch.object(Path, "open", record_proc_io),
        pytest.raises(ValueError, match="observation unavailable"),
    ):
        run_child(
            py_cmd("import time; time.sleep(10)"), tmp_path, 5,
            sample=lambda: (_ for _ in ()).throw(ValueError("observation unavailable")),
        )
    assert len(handles) == 1 and handles[0].closed


def test_exit_drains_all_buffered_chunks(tmp_path):
    log_path = tmp_path / "stdout.log"
    pipe_read, pipe_write = os.pipe()
    os.set_blocking(pipe_read, False)
    with log_path.open("wb") as log:
        stream = _CapturedStream("stdout", os.fdopen(pipe_read, "rb", buffering=0), log, log_path)
        state = {"exited": False, "chunks": 0}
        tail_chunk = b"x" * process_module._LOG_READ_CHUNK_BYTES

        def capture_tail(captured, _maximum, _deadline):
            if not state["exited"]:
                return False, None
            if state["chunks"] < 3:
                captured.log.write(tail_chunk)
                captured.log.flush()
                captured.retained_bytes += len(tail_chunk)
                state["chunks"] += 1
                return True, None
            captured.eof = True
            return False, None

        class ExitedChild:
            pid = 1
            returncode = 0

        try:
            with (
                patch.object(process_module, "_capture_available", side_effect=capture_tail),
                patch.object(process_module, "_child_exit_observed", lambda _child: (state.__setitem__("exited", True), True)[1]),
                patch.object(process_module, "sampled_rss", return_value=None),
                patch.object(process_module, "stop_owned_processes"),
            ):
                result = process_module.monitor(ExitedChild(), [stream], time.monotonic() + 5, 4 * len(tail_chunk))
        finally:
            stream.pipe.close()
            os.close(pipe_write)

    assert result[:3] == (0, None, None) and result[3]["log_capture_complete"]
    assert state["chunks"] == 3 and log_path.stat().st_size == 3 * len(tail_chunk)


@pytest.mark.parametrize("code", [0, 3])
def test_accepted_exits_retain_both_streams(tmp_path, code):
    result = run_child(py_cmd(f"import os, sys; os.write(1, b'out'); os.write(2, b'err'); sys.exit({code})"), tmp_path, 2)
    assert result[:3] == (code, None, None) and result[3]["log_capture_complete"]
    assert (tmp_path / "stdout.log").read_bytes() == b"out"
    assert (tmp_path / "stderr.log").read_bytes() == b"err"


@WAITID_ONLY
@pytest.mark.parametrize("code,timeout,expected_failure", [
    ("pass", 2, None),
    ("import time; time.sleep(10)", 0.05, "timeout"),
], ids=["cleanup", "timeout"])
def test_group_signals_before_child_reaping(tmp_path, code, timeout, expected_failure):
    result, signal_states, child = run_with_group_signal_observer(py_cmd(code), tmp_path, timeout)
    assert result[1] == expected_failure
    if expected_failure is None:
        assert result[:3] == (0, None, None) and child.returncode == 0
    else:
        assert child.returncode is not None
    assert signal_states == [None]


@pytest.mark.parametrize("payload,log_prefix,expected_failure,complete", [
    (b"abcdef", "exact", None, True),
    (b"abcdefg", None, "tool_failure", False),
], ids=["exact-budget", "over-budget"])
def test_logs_enforce_exact_byte_budget(tmp_path, payload, log_prefix, expected_failure, complete):
    kwargs = {"max_log_bytes": 6}
    if log_prefix:
        kwargs["log_prefix"] = log_prefix
    result = run_child(py_cmd(f"import os; os.write(1, {payload!r})"), tmp_path, 2, **kwargs)
    assert result[1] == expected_failure
    if expected_failure is None:
        assert result[:3] == (0, None, None)
    assert result[3]["log_capture_complete"] is complete
    log_name = f"{log_prefix}.stdout.log" if log_prefix else "stdout.log"
    assert (tmp_path / log_name).read_bytes() == b"abcdef"


def test_exit_drains_large_stdout(tmp_path):
    maximum = 4 * 1024 * 1024
    result = run_child(py_cmd(f"import os; os.write(1, b'x' * {maximum})"), tmp_path, 2, max_log_bytes=maximum)
    assert result[:3] == (0, None, None) and result[3]["log_capture_complete"]
    assert (tmp_path / "stdout.log").stat().st_size == maximum


def test_replaced_logs_cannot_hide_output(tmp_path):
    command = py_cmd("import os; os.unlink('stdout.log'); open('stdout.log', 'wb').close(); os.write(1, b'x' * (4 * 1024 * 1024))")
    result = run_child(command, tmp_path, 2, max_log_bytes=1024)
    assert result[1] == "tool_failure" and not result[3]["log_capture_complete"]
    assert "log" in result[2].lower()


@WAITID_ONLY
@pytest.mark.parametrize("late", [False, True], ids=["prompt", "late"])
def test_quiet_exit_between_polls(tmp_path, late):
    command = py_cmd("""
        import os, time
        deadline = time.monotonic() + 5
        while not os.path.exists('finish'):
            if time.monotonic() >= deadline:
                os._exit(1)
            time.sleep(0.001)
    """)
    observe = process_module._child_exit_observed
    now = 0.0

    def advance(seconds):
        nonlocal now
        now += seconds

    def release_after_poll(child):
        exited = observe(child)
        if not exited:
            # Complete between observation and the idle wait, independent of host load
            (tmp_path / "finish").touch()
            deadline = time.monotonic() + 5
            while not observe(child):
                assert time.monotonic() < deadline, "quiet child failed to exit"
                time.sleep(0.001)
            advance(0.04 if late else 0.005)
        return exited

    with (
        patch.object(process_module, "time") as clock,
        patch.object(process_module, "_child_exit_observed", release_after_poll),
    ):
        clock.monotonic.side_effect = lambda: now
        clock.sleep.side_effect = advance
        samples = []
        result = run_child(command, tmp_path, 0.04, sample=lambda: samples.append(now))
    assert samples == [0.0]
    assert result[:2] == (0, "timeout" if late else None)
    assert result[3]["log_capture_complete"] is not late


@POSIX_ONLY
def test_closed_pipes_wait_for_exit_without_pidfd(tmp_path):
    command = py_cmd("""
        import os, time
        os.close(1)
        os.close(2)
        time.sleep(0.08)
        os._exit(3)
    """)
    with (
        patch.object(os, "pidfd_open", side_effect=OSError, create=True),
        patch.object(process_module, "_child_exit_observed", wraps=process_module._child_exit_observed) as observe,
    ):
        result = run_child(command, tmp_path, 5)
    assert result[:3] == (3, None, None) and result[3]["log_capture_complete"]
    # A registered EOF pipe would wake continuously while the child remains alive
    assert observe.call_count < 500


@POSIX_ONLY
def test_unselectable_pipes_fall_back_to_polling(tmp_path):
    with patch.object(process_module.selectors.DefaultSelector, "register", side_effect=OSError):
        result = run_child(py_cmd("print('ready')"), tmp_path, 5)
    assert result[:3] == (0, None, None) and result[3]["log_capture_complete"]
    assert (tmp_path / "stdout.log").read_bytes() == b"ready\n"


def test_deadline_includes_startup(tmp_path):
    original_popen = subprocess.Popen

    def delayed_popen(*args, **kwargs):
        time.sleep(0.25)
        return original_popen(*args, **kwargs)

    with patch("benchmarks.runner.process.subprocess.Popen", side_effect=delayed_popen):
        result = run_child(py_cmd("import time; time.sleep(0.02)"), tmp_path, 0.1)
    assert result[1] == "timeout"


@POSIX_ONLY
def test_timeout_bounds_escaped_writer_draining(tmp_path):
    repository = Path(__file__).resolve().parents[3]
    wrapper_code = textwrap.dedent("""
        import json, sys, time
        from pathlib import Path
        import benchmarks.runner.process as process_module
        from benchmarks.runner.process import run_child

        directory = Path(sys.argv[1])
        capture_available = process_module._capture_available

        def slowed_capture(*args, **kwargs):
            result = capture_available(*args, **kwargs)
            if result[0]:
                time.sleep(0.001)
            return result

        process_module._capture_available = slowed_capture
        child_code = r'''import os, time
        with open('analyzer.pid', 'w') as marker:
            marker.write(str(os.getpid()))
        pid = os.fork()
        if pid == 0:
            os.setsid()
            with open('escaped.pid', 'w') as marker:
                marker.write(str(os.getpid()))
            import threading
            payload = b'x' * (1024 * 1024)
            def write_forever():
                while True:
                    os.write(2, payload)
            writers = [threading.Thread(target=write_forever) for _ in range(4)]
            for writer in writers: writer.start()
            for writer in writers: writer.join()
        time.sleep(10)'''
        result = run_child([sys.executable, '-c', child_code], directory, 0.2, max_log_bytes=1 << 40)
        details = {'result': result[:3], 'stderr_bytes': (directory / 'stderr.log').stat().st_size}
        (directory / 'result.json').write_text(json.dumps(details))
    """)
    wrapper = subprocess.Popen(
        [sys.executable, "-c", wrapper_code, str(tmp_path)],
        cwd=repository, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    started = time.monotonic()
    try:
        try:
            wrapper.wait(timeout=1.2)
        except subprocess.TimeoutExpired:
            wrapper.kill()
            wrapper.wait()
        elapsed = time.monotonic() - started

        assert wrapper.returncode == 0, "run_child cleanup did not return"
        assert elapsed < 0.9
        details = json.loads((tmp_path / "result.json").read_text())
        assert details["result"][1] == "timeout" and details["stderr_bytes"] > 0
        assert (tmp_path / "escaped.pid").exists()
    finally:
        if wrapper.poll() is None:
            wrapper.kill()
            wrapper.wait()
        for pid_path in (tmp_path / "escaped.pid", tmp_path / "analyzer.pid"):
            if pid_path.exists():
                try:
                    os.kill(int(pid_path.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass


@POSIX_ONLY
def test_escaped_writers_mark_logs_incomplete(tmp_path):
    pid_path = tmp_path / "escaped.pid"
    command = py_cmd("""
        import os, time
        pid = os.fork()
        if pid == 0:
            os.setsid()
            with open('escaped.pid', 'w') as marker:
                marker.write(str(os.getpid()))
            time.sleep(0.2)
            os.write(2, b'late')
            time.sleep(5)
        else:
            while not os.path.exists('escaped.pid'):
                time.sleep(0.001)
    """)
    started = time.monotonic()
    try:
        result = run_child(command, tmp_path, 2)
        assert result[0] == 0 and result[1] == "tool_failure"
        assert "incomplete" in result[2].lower() and not result[3]["log_capture_complete"]
        assert time.monotonic() - started < 2 and pid_path.exists()
    finally:
        if pid_path.exists():
            try:
                os.kill(int(pid_path.read_text()), signal.SIGKILL)
            except ProcessLookupError:
                pass
