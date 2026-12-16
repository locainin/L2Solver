"""Witness extended discovery advertisements only inside a verified owned veth."""

import importlib.util
import os
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "l2_owned_veth", Path(__file__).resolve().parents[2] / "support/owned_veth.py"
)
owned = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(owned)
CLIENT_MAC = bytes.fromhex(owned.CLIENT_MAC.replace(":", ""))
PEER_MAC = bytes.fromhex(owned.PEER_MAC.replace(":", ""))
LABELS = {"cdp-refresh": "cdp", "lldp-med": "lldp_med", "dcbx": "dcbx"}


def child_mode():
    mode = os.environ.get("L2_ACTIVE_CLI_TEST_CHILD")
    if mode not in LABELS:
        raise RuntimeError("unknown extended discovery child mode")
    return mode, LABELS[mode]


def admitted(frame, mode):
    if len(frame) < 32 or frame[6:12] != CLIENT_MAC:
        return False
    if mode == "cdp-refresh":
        return (
            frame[:6] == bytes.fromhex("01000ccccccc")
            and frame[14:22] == bytes.fromhex("aaaa0300000c2000")
            and all(m in frame for m in (b"audit-switch", b"Ethernet0", b"L2Solver", b"audit", bytes((192, 0, 2, 10))))
        )
    if frame[:6] != bytes.fromhex("0180c200000e") or frame[12:14] != bytes.fromhex("88cc"):
        return False
    markers = ("0012bb01", "0012bb02") if mode == "lldp-med" else ("0080c209", "0080c20b", "0080c20c")
    return all(bytes.fromhex(m) in frame for m in markers)


def peer_reply(frame):
    reply = bytearray(frame)
    reply[6:12] = PEER_MAC
    return bytes(reply)


def verify(frames):
    if any(frame != frames[0] for frame in frames[1:]):
        raise RuntimeError("extended discovery refresh changed between sends")


def exercise(net_fd, indices, command, parent_net):
    mode, _ = child_mode()
    owned.run_exchange(
        net_fd,
        indices,
        command,
        parent_net,
        "L2_TEST_DISCOVERY_EXTENDED_INTERFACE",
        lambda f: admitted(f, mode),
        peer_reply,
        2,
        timeout=12,
        verify_frames=verify,
        label=f"extended discovery ({mode})",
    )


if __name__ == "__main__":
    owned.run_cli(
        __file__,
        exercise,
        lambda: f"{child_mode()[1]}_frames_captured=2 peer_advertisement_delivered=true",
    )
