"""Witness typed first-hop advertisements only inside a verified owned veth."""

import importlib.util
import os
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "l2_owned_veth", Path(__file__).resolve().parents[3] / "support/owned_veth.py"
)
owned = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(owned)
ns = owned.ns
CLIENT_MAC = bytes.fromhex(owned.CLIENT_MAC.replace(":", ""))
MODES = ("hsrp-advertise", "vrrp-advertise", "vrrp6-advertise", "glbp-advertise")


def admitted(frame, mode):
    if len(frame) < 34:
        return False
    if mode == "hsrp-advertise":
        return frame[:6] == bytes.fromhex("01005e000002") and frame[6:12] == CLIENT_MAC and frame[12:14] == bytes.fromhex("0800")
    if mode == "vrrp-advertise":
        return frame[:6] == bytes.fromhex("01005e000012") and frame[12:14] == bytes.fromhex("0800") and frame[23] == 112
    if mode == "vrrp6-advertise":
        return frame[:6] == bytes.fromhex("333300000012") and frame[12:14] == bytes.fromhex("86dd") and frame[20] == 112
    return frame[:6] == bytes.fromhex("01005e000066") and frame[6:12] == CLIENT_MAC and frame[12:14] == bytes.fromhex("0800")


def exercise(net_fd, indices, command, parent_net):
    mode = os.environ.get("L2_ACTIVE_CLI_TEST_CHILD")
    if mode not in MODES:
        raise RuntimeError("unknown first-hop child mode")
    encoded = os.environ.get("L2_TEST_FIRST_HOP_PEER_HEX")
    if not encoded:
        raise RuntimeError("missing typed first-hop peer frame")
    reply = bytes.fromhex(encoded)
    owned.require_owned_scope(net_fd, indices)
    ns.command("ip", "address", "add", "192.0.2.10/24", "dev", ns.SOURCE)
    ns.command("ip", "address", "add", "192.0.2.20/24", "dev", ns.PEER)
    ns.command("ip", "-6", "address", "add", "fe80::10/64", "nodad", "dev", ns.SOURCE)
    ns.command("ip", "-6", "address", "add", "fe80::20/64", "nodad", "dev", ns.PEER)
    owned.run_exchange(
        net_fd,
        indices,
        command,
        parent_net,
        "L2_TEST_FIRST_HOP_INTERFACE",
        lambda f: admitted(f, mode),
        lambda _f: reply,
        2,
        verify_frames=lambda frames: (_ for _ in ()).throw(RuntimeError(f"{mode} profile changed"))
        if any(f != frames[0] for f in frames[1:])
        else None,
        label=f"first-hop ({mode})",
    )


if __name__ == "__main__":
    owned.run_cli(__file__, exercise, "frames_captured=2 peer_frame_delivered=true")
