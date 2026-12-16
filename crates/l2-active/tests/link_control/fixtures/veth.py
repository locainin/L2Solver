"""Witness link-control assessments only inside a verified owned veth."""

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


def child_mode():
    mode = os.environ.get("L2_ACTIVE_CLI_TEST_CHILD")
    if mode not in ("lacp", "pagp", "udld"):
        raise RuntimeError("unknown link-control child mode")
    return mode


def admitted(frame, mode):
    if len(frame) < 24 or frame[6:12] != CLIENT_MAC:
        return False
    if mode == "lacp":
        return frame[:6] == bytes.fromhex("0180c2000002") and frame[12:16] == bytes.fromhex("88090101")
    if frame[:6] != bytes.fromhex("01000ccccccc"):
        return False
    return frame[14:22] == bytes.fromhex("aaaa0300000c0104" if mode == "pagp" else "aaaa0300000c0111")


def peer_response(frame, mode):
    if mode == "udld":
        encoded = os.environ.get("L2_TEST_UDLD_PEER_HEX")
        if not encoded:
            raise RuntimeError("missing typed UDLD peer frame")
        return bytes.fromhex(encoded)
    reply = bytearray(frame)
    reply[6:12] = PEER_MAC
    return bytes(reply)


def verify(frames, mode):
    if mode != "udld" and any(frame != frames[0] for frame in frames[1:]):
        raise RuntimeError(f"{mode} profile changed between sends")
    if mode == "udld" and frames[0] == frames[1]:
        raise RuntimeError("UDLD sequence number did not advance")


def exercise(net_fd, indices, command, parent_net):
    mode = child_mode()
    owned.run_exchange(
        net_fd,
        indices,
        command,
        parent_net,
        "L2_TEST_LINK_CONTROL_INTERFACE",
        lambda f: admitted(f, mode),
        lambda f: peer_response(f, mode),
        2,
        verify_frames=lambda frames: verify(frames, mode),
        label=f"link-control ({mode})",
    )


if __name__ == "__main__":
    owned.run_cli(__file__, exercise, lambda: f"{child_mode()}_frames_captured=2 peer_claim_delivered=true")
