"""Complete one VTP request/database exchange inside a verified disposable veth."""

import importlib.util
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
HARNESS = HERE.parents[1] / "support/owned_veth.py"
SPEC = importlib.util.spec_from_file_location("l2_owned_veth", HARNESS)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("owned veth harness is unavailable")
owned = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(owned)
ns = owned.ns

CLIENT_MAC = bytes.fromhex(owned.CLIENT_MAC.replace(":", ""))
CISCO_GROUP = bytes.fromhex("01000ccccccc")
SNAP = bytes.fromhex("aaaa0300000c2003")
DOMAIN = b"PRIVATE-DOMAIN"


def is_request(frame):
    if len(frame) < 60:
        return False
    domain_length = frame[25]
    return (
        frame[:6] == CISCO_GROUP
        and frame[6:12] == CLIENT_MAC
        and frame[14:22] == SNAP
        and frame[22:25] == bytes((2, 3, 0))
        and domain_length == len(DOMAIN)
        and frame[26 : 26 + domain_length] == DOMAIN
        and frame[58:60] == bytes((0, 1))
    )


def send_and_witness(peer, client, frame, net_fd, indices, deadline):
    owned.require_owned_scope(net_fd, indices)
    if peer.send(frame) != len(frame):
        raise RuntimeError("partial owned-veth VTP send")
    owned.next_packet(client, frame, deadline)


def exercise(net_fd, indices, command, parent_net):
    if not command:
        raise RuntimeError("VTP acquisition fixture requires the CLI test command")
    summary = bytearray((HERE / "vtp-summary.bin").read_bytes())
    subset = bytearray((HERE / "vtp-subset.bin").read_bytes())
    initial = bytearray(summary)
    initial[24] = 0
    subset[22] = 2
    owned.require_owned_scope(net_fd, indices)
    with (
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as peer,
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as client,
    ):
        peer.bind((ns.PEER, 0))
        client.bind((ns.SOURCE, 0))
        peer.settimeout(0.04)
        client.settimeout(0.04)
        environment = os.environ.copy()
        environment.update(
            {
                "L2_TEST_PARENT_NET_DEVICE": str(parent_net[0]),
                "L2_TEST_PARENT_NET_INODE": str(parent_net[1]),
                "L2_TEST_VTP_ACQUIRE_INTERFACE": ns.SOURCE,
            }
        )
        process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment
        )
        requests = 0
        response_sent = False
        next_initial = time.monotonic()
        next_response = 0.0
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                now = time.monotonic()
                if requests == 0 and now >= next_initial:
                    send_and_witness(peer, client, bytes(initial), net_fd, indices, deadline)
                    next_initial = now + 0.05
                elif requests == 1 and now >= next_response:
                    send_and_witness(peer, client, bytes(summary), net_fd, indices, deadline)
                    send_and_witness(peer, client, bytes(subset), net_fd, indices, deadline)
                    response_sent = True
                    next_response = now + 0.05
                try:
                    frame, address = peer.recvfrom(65_535)
                except TimeoutError:
                    if process.poll() is not None:
                        break
                    continue
                if address[2] == socket.PACKET_OUTGOING or not is_request(frame):
                    continue
                requests += 1
                if requests != 1:
                    raise RuntimeError("VTP acquisition exceeded its one-request send budget")
                send_and_witness(peer, client, bytes(summary), net_fd, indices, deadline)
                send_and_witness(peer, client, bytes(subset), net_fd, indices, deadline)
                response_sent = True
                next_response = time.monotonic() + 0.05
            stdout, stderr = process.communicate(timeout=2)
            if process.returncode != 0 or requests != 1 or not response_sent:
                raise RuntimeError(
                    "VTP acquisition command failed: "
                    f"requests={requests}, response={response_sent}, exit={process.returncode}, "
                    f"stdout={stdout.decode(errors='replace')}, "
                    f"stderr={stderr.decode(errors='replace')}"
                )
            owned.require_selected_test(command, stdout)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=2)


if __name__ == "__main__":
    owned.run_cli(__file__, exercise, "vtp_request_captured=true database_delivered=true")
