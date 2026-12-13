"""Shared namespace, witness, marker, and multicast helpers for Linux tests."""

import importlib.util
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CRATES = HERE.parents[2]
_OWNED_PATH = CRATES / "l2-active/tests/support/owned_veth.py"
_OWNED_SPEC = importlib.util.spec_from_file_location("l2_owned_veth", _OWNED_PATH)
if _OWNED_SPEC is None or _OWNED_SPEC.loader is None:
    raise RuntimeError("owned veth harness is unavailable")
owned = importlib.util.module_from_spec(_OWNED_SPEC)
_OWNED_SPEC.loader.exec_module(owned)
ns = owned.ns


def mutate(frame, offset, value):
    result = bytearray(frame)
    result[offset : offset + len(value)] = value
    return bytes(result)


def tagged(frame, protocol=0x8100, tci=7):
    return frame[:12] + protocol.to_bytes(2, "big") + tci.to_bytes(2, "big") + frame[12:]


def memberships(index, groups):
    lines = Path("/proc/net/dev_mcast").read_text(encoding="ascii").splitlines()
    entries = (line.split() for line in lines)
    return sorted(
        fields for fields in entries if fields and int(fields[0]) == index and fields[-1] in groups
    )


def wait_marker(path, process, deadline, label="child", stage=None):
    stage = stage or path.name
    while not path.is_file():
        if process.poll() is not None:
            stdout, stderr = process.communicate(timeout=2)
            raise RuntimeError(
                f"{label} exited before {stage}: "
                f"{stderr.decode(errors='replace')} {stdout.decode(errors='replace')}"
            )
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{label} did not signal {stage}")
        time.sleep(0.005)


def witness_frame(witness, frame, deadline, allow_inband_tag=False):
    protocol = int.from_bytes(frame[12:14], "big")
    tagged_frame = protocol in (0x8100, 0x88A8)
    stripped = frame[:12] + frame[16:] if tagged_frame else frame
    for _ in range(64):
        if time.monotonic() >= deadline:
            break
        try:
            data, controls, _, _ = witness.recvmsg(65_535, socket.CMSG_SPACE(20))
        except TimeoutError:
            continue
        if allow_inband_tag and tagged_frame and data == frame:
            return
        if data != stripped:
            continue
        if not tagged_frame:
            return
        for level, kind, control in controls:
            if level == 263 and kind == 8 and len(control) >= 20:
                status, _, _, _, _, tci, tpid = struct.unpack("=IIIHHHH", control[:20])
                if status & (1 << 4) and tci == 7 and (not status & (1 << 6) or tpid == protocol):
                    return
    raise RuntimeError("expected packet or stripped VLAN metadata was not observed")


def exercise_filters(
    net_fd,
    indices,
    command,
    parent_net,
    cases,
    *,
    indexed=True,
    allow_inband_tag=False,
    timeout=15,
    prefix="l2-filter-fixture-",
):
    if not command:
        raise RuntimeError("filter fixture requires the test command")
    owned.require_owned_scope(net_fd, indices)
    with tempfile.TemporaryDirectory(prefix=prefix) as directory:
        directory = Path(directory)
        for index, (accepted, _, _) in enumerate(cases):
            suffix = f"-{index}" if indexed else ""
            (directory / f"count{suffix}").write_text(str(len(accepted)), encoding="ascii")
            for item, packet in enumerate(accepted):
                (directory / f"expected{suffix}-{item}").write_bytes(packet)
        environment = os.environ.copy()
        environment.update(
            {
                "L2_TEST_PARENT_NET_DEVICE": str(parent_net[0]),
                "L2_TEST_PARENT_NET_INODE": str(parent_net[1]),
                "L2_TEST_FILTER_INTERFACE": ns.SOURCE,
                "L2_TEST_FILTER_DIRECTORY": str(directory),
            }
        )
        with (
            socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as peer,
            socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as local_sender,
            socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as witness,
        ):
            peer.bind((ns.PEER, 0))
            local_sender.bind((ns.SOURCE, 0))
            witness.bind((ns.SOURCE, 0))
            witness.setsockopt(263, 8, 1)
            peer.settimeout(0.05)
            witness.settimeout(0.05)
            process = subprocess.Popen(
                command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment
            )
            try:
                deadline = time.monotonic() + timeout
                for index, (accepted, rejected, outgoing) in enumerate(cases):
                    suffix = f"-{index}" if indexed else ""
                    wait_marker(directory / f"ready{suffix}", process, deadline, "filter child")
                    traffic = [(packet, peer) for packet in rejected]
                    traffic.append((outgoing, local_sender))
                    traffic.extend((packet, peer) for packet in accepted)
                    for packet, sender in traffic:
                        # Every send is limited to the already-proved veth pair
                        owned.require_owned_scope(net_fd, indices)
                        if sender.send(packet) != len(packet):
                            raise RuntimeError("partial private-veth packet send")
                        # An unfiltered witness proves rejected frames reached the device
                        witness_frame(witness, packet, deadline, allow_inband_tag=allow_inband_tag)
                    wait_marker(directory / f"observed{suffix}", process, deadline, "filter child")
                stdout, stderr = process.communicate(timeout=3)
                if process.returncode != 0:
                    raise RuntimeError(
                        f"filter child failed: {stderr.decode(errors='replace')} "
                        f"{stdout.decode(errors='replace')}"
                    )
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=2)


def run_owned_cli(script_file, exercise_fn, marker, error_prefix, usage, *, with_profile=False):
    try:
        if len(sys.argv) >= 6 and sys.argv[1] == "--child":
            owned.child(
                [int(value) for value in sys.argv[2:5]],
                int(sys.argv[5]),
                sys.argv[6:],
                exercise_fn,
                marker,
            )
        elif with_profile and len(sys.argv) > 3 and sys.argv[2] == "--":
            owned.parent(script_file, [sys.argv[1], *sys.argv[3:]])
        elif not with_profile and len(sys.argv) > 2 and sys.argv[1] == "--":
            owned.parent(script_file, sys.argv[2:])
        else:
            raise RuntimeError(f"usage: {usage}")
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
        print(f"{error_prefix}: {error}", file=sys.stderr)
        sys.exit(1)


def run_unshare_parent(fixture, script_file, child_args, command, error_prefix):
    names = ("user", "mnt", "net")
    fds = [fixture.open_namespace(name) for name in names]
    try:
        args = [
            "unshare",
            "--user",
            "--map-root-user",
            "--net",
            "--mount",
            "--fork",
            sys.executable,
            script_file,
            *child_args,
            *(str(fd) for fd in fds),
            str(os.getuid()),
            "--",
            *command,
        ]
        result = subprocess.run(args, pass_fds=fds, capture_output=True, text=True, timeout=20)
        if result.returncode != 0:
            raise RuntimeError(f"{error_prefix}: {result.stderr} {result.stdout}")
        print(result.stdout.strip())
    finally:
        for fd in fds:
            os.close(fd)
