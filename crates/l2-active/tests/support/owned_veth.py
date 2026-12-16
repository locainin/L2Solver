"""Own one verified disposable network namespace and veth pair for tests."""

import importlib.util
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
NAMESPACE_FIXTURE = HERE.parents[2] / "l2-active-linux/tests/fixtures/namespace.py"
SPEC = importlib.util.spec_from_file_location("l2_owned_namespace", NAMESPACE_FIXTURE)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("namespace verifier is unavailable")
ns = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ns)

CLIENT_MAC = "02:00:00:00:00:01"
PEER_MAC = "02:00:00:00:00:02"


def require_owned_scope(net_fd, indices):
    current_net = ns.open_namespace("net")
    try:
        if ns.identity(current_net) != ns.identity(net_fd):
            raise RuntimeError("network namespace changed during the packet test")
    finally:
        os.close(current_net)
    ns.require_pair(indices)


def require_selected_test(command, stdout):
    # Libtest reports success when an exact filter selects no tests
    if "--exact" in command and b"test result: ok. 1 passed; 0 failed;" not in stdout:
        raise RuntimeError("expected one child test to pass")


def next_packet(capture, expected, deadline):
    for _ in range(64):
        if time.monotonic() >= deadline:
            break
        try:
            packet = capture.recv(65_535)
        except TimeoutError:
            continue
        if packet == expected:
            return
    raise RuntimeError("expected packet was not observed on the owned veth")


def child(raw_fds, parent_uid, command, exercise, success):
    names = ("user", "mnt", "net")
    parent_fds = dict(zip(names, raw_fds, strict=True))
    parent_net = ns.identity(parent_fds["net"])
    net_fd = ns.prove_scope(parent_fds, parent_uid)
    indices = None
    cleanup = False
    try:
        ns.require_loopback_only()
        # Sysfs follows the proved private network namespace for link checks
        ns.command("mount", "--make-rprivate", "/")
        ns.command("mount", "-t", "sysfs", "sysfs", "/sys")
        if set(os.listdir("/sys/class/net")) != {"lo"}:
            raise RuntimeError("sysfs does not show the isolated namespace")
        ns.command(
            "ip", "link", "add", ns.SOURCE, "type", "veth", "peer", "name", ns.PEER
        )
        current = ns.links()
        indices = {name: current[name]["ifindex"] for name in (ns.SOURCE, ns.PEER)}
        ns.require_pair(indices)
        for name, mac in ((ns.SOURCE, CLIENT_MAC), (ns.PEER, PEER_MAC)):
            ns.command("ip", "link", "set", "dev", name, "address", mac)
            ns.command("ip", "link", "set", "dev", name, "addrgenmode", "none")
            ns.command("ip", "link", "set", "dev", name, "up")
        ns.require_pair(indices)
        exercise(net_fd, indices, command, parent_net)
    finally:
        if indices is not None:
            require_owned_scope(net_fd, indices)
            ns.command("ip", "link", "del", "dev", ns.SOURCE)
            ns.require_loopback_only()
            cleanup = True
        os.close(net_fd)
    if not cleanup:
        raise RuntimeError("owned interface cleanup was not confirmed")
    print(f"{success} cleanup_confirmed=true")


def run_exchange(
    net_fd,
    indices,
    command,
    parent_net,
    interface_env,
    admit,
    respond,
    expected_frames,
    *,
    timeout=8,
    drain_after_exit=0.05,
    verify_frames=None,
    label="fixture",
):
    if not command:
        raise RuntimeError(f"{label} requires the CLI test command")
    require_owned_scope(net_fd, indices)
    with (
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as peer,
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as client,
    ):
        peer.bind((ns.PEER, 0))
        client.bind((ns.SOURCE, 0))
        peer.settimeout(0.02)
        client.settimeout(0.02)
        env = os.environ.copy()
        env.update(
            {
                "L2_TEST_PARENT_NET_DEVICE": str(parent_net[0]),
                "L2_TEST_PARENT_NET_INODE": str(parent_net[1]),
                interface_env: ns.SOURCE,
            }
        )
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        frames = []
        response_sent = False
        finished_at = None
        try:
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    frame, address = peer.recvfrom(65_535)
                except TimeoutError:
                    if process.poll() is not None:
                        if drain_after_exit <= 0:
                            break
                        if finished_at is None:
                            finished_at = time.monotonic() + drain_after_exit
                        elif time.monotonic() >= finished_at:
                            break
                    continue
                if address[2] == socket.PACKET_OUTGOING or not admit(frame):
                    continue
                frames.append(frame)
                if len(frames) > expected_frames:
                    raise RuntimeError(f"{label} exceeded its send budget")
                if not response_sent:
                    reply = respond(frame)
                    if reply is None:
                        frames.pop()
                        continue
                    require_owned_scope(net_fd, indices)
                    if peer.send(reply) != len(reply):
                        raise RuntimeError(f"partial owned-veth {label} send")
                    next_packet(client, reply, deadline)
                    response_sent = True
            stdout, stderr = process.communicate(timeout=2)
            if process.returncode != 0 or len(frames) != expected_frames or not response_sent:
                raise RuntimeError(
                    f"{label} failed: frames={len(frames)}, exit={process.returncode}, "
                    f"stdout={stdout.decode(errors='replace')}, "
                    f"stderr={stderr.decode(errors='replace')}"
                )
            if verify_frames is not None:
                verify_frames(frames)
            require_selected_test(command, stdout)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=2)


def run_cli(entry, exercise, success):
    try:
        if len(sys.argv) >= 6 and sys.argv[1] == "--child":
            label = success() if callable(success) else success
            child(
                [int(value) for value in sys.argv[2:5]],
                int(sys.argv[5]),
                sys.argv[6:],
                exercise,
                label,
            )
        elif len(sys.argv) > 2 and sys.argv[1] == "--":
            parent(entry, sys.argv[2:])
        else:
            raise RuntimeError(f"usage: {Path(entry).name} -- COMMAND ARG ...")
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
        print(f"isolated fixture error: {error}", file=sys.stderr)
        sys.exit(1)


def parent(entry, command):
    names = ("user", "mnt", "net")
    fds = [ns.open_namespace(name) for name in names]
    try:
        args = [
            "unshare",
            "--user",
            "--map-root-user",
            "--net",
            "--mount",
            "--fork",
            "--kill-child=KILL",
            sys.executable,
            str(entry),
            "--child",
            *(str(fd) for fd in fds),
            str(os.getuid()),
            *command,
        ]
        result = subprocess.run(
            args, check=False, pass_fds=fds, capture_output=True, text=True, timeout=20
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"isolated fixture failed: {result.stderr} {result.stdout}"
            )
        print(result.stdout.strip())
    finally:
        for fd in fds:
            os.close(fd)
