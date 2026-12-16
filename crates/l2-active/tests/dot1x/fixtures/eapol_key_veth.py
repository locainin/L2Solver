"""Witness a bounded EAPOL-Key relay across two owned veth pairs."""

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

SUPP_SOURCE = "l2supp0"
SUPP_PEER = "l2suppp0"
AUTH_LOCAL = "02:00:00:00:00:01"
AUTH_PEER = "02:00:00:00:00:a1"
SUPP_LOCAL = "02:00:00:00:00:b0"
SUPP_IDENTITY = "02:00:00:00:00:b1"
AUTH_BYTES = bytes.fromhex(AUTH_PEER.replace(":", ""))
SUPP_BYTES = bytes.fromhex(SUPP_IDENTITY.replace(":", ""))
PAE = bytes.fromhex("0180c2000003")
PACKET_OUTGOING = getattr(socket, "PACKET_OUTGOING", 4)


def key_frame(source, destination, acknowledgement, replay, nonce):
    body = bytearray(95)
    body[0] = 2
    key_info = 2 | (1 << 3) | ((1 << 7) if acknowledgement else (1 << 8))
    body[1:3] = key_info.to_bytes(2, "big")
    body[3:5] = (16).to_bytes(2, "big")
    body[5:13] = replay.to_bytes(8, "big")
    body[13:45] = bytes([nonce]) * 32
    if not acknowledgement:
        body[77:93] = bytes([0x5A]) * 16
    eapol = bytes([2, 3]) + len(body).to_bytes(2, "big") + bytes(body)
    return destination + source + bytes.fromhex("888e") + eapol


def require_scope(net_fd, first, second):
    current_net = ns.open_namespace("net")
    try:
        if ns.identity(current_net) != ns.identity(net_fd):
            raise RuntimeError("network namespace changed during EAPOL-Key test")
    finally:
        os.close(current_net)
    links = ns.links()
    expected = {"lo", ns.SOURCE, ns.PEER, SUPP_SOURCE, SUPP_PEER}
    if set(links) != expected:
        raise RuntimeError("unexpected EAPOL-Key interface inventory")
    for name, index in {**first, **second}.items():
        item = links.get(name, {})
        if item.get("ifindex") != index or item.get("linkinfo", {}).get("info_kind") != "veth":
            raise RuntimeError(f"owned EAPOL-Key interface changed: {name}")
    pairs = ((ns.SOURCE, ns.PEER), (SUPP_SOURCE, SUPP_PEER))
    for left, right in pairs:
        if int(Path("/sys/class/net", left, "iflink").read_text(encoding="ascii")) != links[right]["ifindex"]:
            raise RuntimeError("owned EAPOL-Key veth relationship changed")


def exercise(net_fd, first, command, parent_net):
    if not command:
        raise RuntimeError("EAPOL-Key fixture requires the CLI test command")
    owned.require_owned_scope(net_fd, first)
    second = None
    process = None
    try:
        ns.command("ip", "link", "add", SUPP_SOURCE, "type", "veth", "peer", "name", SUPP_PEER)
        links = ns.links()
        second = {name: links[name]["ifindex"] for name in (SUPP_SOURCE, SUPP_PEER)}
        for name, mac in (
            (ns.SOURCE, AUTH_LOCAL),
            (ns.PEER, AUTH_PEER),
            (SUPP_SOURCE, SUPP_LOCAL),
            (SUPP_PEER, SUPP_IDENTITY),
        ):
            ns.command("ip", "link", "set", "dev", name, "address", mac)
            ns.command("ip", "link", "set", "dev", name, "addrgenmode", "none")
            ns.command("ip", "link", "set", "dev", name, "up")
        require_scope(net_fd, first, second)

        with (
            socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as authenticator,
            socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as supplicant,
        ):
            authenticator.bind((ns.PEER, 0))
            supplicant.bind((SUPP_PEER, 0))
            authenticator.settimeout(0.04)
            supplicant.settimeout(0.04)
            environment = os.environ.copy()
            environment.update(
                {
                    "L2_TEST_PARENT_NET_DEVICE": str(parent_net[0]),
                    "L2_TEST_PARENT_NET_INODE": str(parent_net[1]),
                    "L2_TEST_EAPOL_KEY_AUTH_INTERFACE": ns.SOURCE,
                    "L2_TEST_EAPOL_KEY_SUPP_INTERFACE": SUPP_SOURCE,
                }
            )
            process = subprocess.Popen(
                command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment
            )
            first_frame = key_frame(AUTH_BYTES, PAE, True, 7, 0x11)
            first_relay = key_frame(AUTH_BYTES, SUPP_BYTES, True, 7, 0x11)
            response = key_frame(SUPP_BYTES, AUTH_BYTES, False, 7, 0x22)
            deadline = time.monotonic() + 8
            next_send = time.monotonic()
            witnessed_first = False
            while time.monotonic() < deadline and not witnessed_first:
                if time.monotonic() >= next_send:
                    require_scope(net_fd, first, second)
                    if authenticator.send(first_frame) != len(first_frame):
                        raise RuntimeError("partial authenticator EAPOL-Key send")
                    next_send = time.monotonic() + 0.05
                try:
                    relayed, address = supplicant.recvfrom(65_535)
                except TimeoutError:
                    if process.poll() is not None:
                        break
                    continue
                witnessed_first = address[2] != PACKET_OUTGOING and relayed[: len(first_relay)] == first_relay
            if not witnessed_first:
                if process.poll() is not None:
                    stdout, stderr = process.communicate(timeout=2)
                    raise RuntimeError(
                        "authenticator EAPOL-Key frame was not relayed: "
                        f"exit={process.returncode}, stdout={stdout.decode(errors='replace')}, "
                        f"stderr={stderr.decode(errors='replace')}"
                    )
                raise RuntimeError("authenticator EAPOL-Key frame was not relayed before deadline")
            next_response = time.monotonic()
            witnessed_response = False
            while time.monotonic() < deadline and not witnessed_response:
                if time.monotonic() >= next_response:
                    require_scope(net_fd, first, second)
                    if supplicant.send(response) != len(response):
                        raise RuntimeError("partial supplicant EAPOL-Key response send")
                    next_response = time.monotonic() + 0.05
                try:
                    relayed, address = authenticator.recvfrom(65_535)
                except TimeoutError:
                    if process.poll() is not None:
                        break
                    continue
                witnessed_response = (
                    address[2] != PACKET_OUTGOING and relayed[: len(response)] == response
                )
            if not witnessed_response:
                raise RuntimeError("expected supplicant EAPOL-Key response was not relayed")
            stdout, stderr = process.communicate(timeout=3)
            if process.returncode != 0:
                raise RuntimeError(
                    "EAPOL-Key command failed: "
                    f"exit={process.returncode}, stdout={stdout.decode(errors='replace')}, "
                    f"stderr={stderr.decode(errors='replace')}"
                )
            owned.require_selected_test(command, stdout)
            print("auth_to_supp=true supp_to_auth=true")
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.communicate(timeout=2)
        if second is not None:
            require_scope(net_fd, first, second)
            ns.command("ip", "link", "del", "dev", SUPP_SOURCE)
            owned.require_owned_scope(net_fd, first)


if __name__ == "__main__":
    owned.run_cli(__file__, exercise, "eapol_key_exchange=true")
