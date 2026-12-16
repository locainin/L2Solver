"""Witness extended STP advertisements only inside a verified owned veth."""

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
MODES = {
    "stp-load": (4, "load"),
    "stp-alternate": (3, "alternate"),
    "mstp": (3, "mstp"),
    "pvst": (2, "pvst"),
}


def child_mode():
    mode = os.environ.get("L2_ACTIVE_CLI_TEST_CHILD")
    if mode not in MODES:
        raise RuntimeError("unknown extended STP child mode")
    return mode, MODES[mode][0], MODES[mode][1]


def admitted(frame, mode):
    if len(frame) < 22:
        return False
    if mode == "pvst":
        return (
            frame[:6] == bytes.fromhex("01000ccccccd")
            and frame[6:12] == CLIENT_MAC
            and frame[14:22] == bytes.fromhex("aaaa0300000c010b")
        )
    if frame[:6] != bytes.fromhex("0180c2000000") or frame[14:19] != bytes.fromhex("4242030000"):
        return False
    if mode == "stp-load":
        return frame[19:21] == bytes((0, 0))
    return frame[6:12] == CLIENT_MAC and frame[19:21] == bytes((2 if mode == "stp-alternate" else 3, 2))


def peer_bpdu(advertisement):
    frame = bytearray(advertisement)
    frame[6:12] = PEER_MAC
    return bytes(frame)


def verify(frames, mode, expected):
    if mode == "stp-load" and len({f[6:12] for f in frames}) != expected:
        raise RuntimeError("STP load identities were not distinct")
    if mode in ("stp-alternate", "mstp") and any(f != frames[0] for f in frames[1:]):
        raise RuntimeError(f"{mode} burst changed between sends")
    if mode == "pvst" and len({f[-2:] for f in frames}) != expected:
        raise RuntimeError("PVST matrix did not preserve distinct originating VLANs")


def exercise(net_fd, indices, command, parent_net):
    mode, expected, _ = child_mode()
    owned.run_exchange(
        net_fd,
        indices,
        command,
        parent_net,
        "L2_TEST_STP_EXTENDED_INTERFACE",
        lambda f: admitted(f, mode),
        peer_bpdu,
        expected,
        verify_frames=lambda frames: verify(frames, mode, expected),
        label=f"extended STP ({mode})",
    )


if __name__ == "__main__":
    owned.run_cli(
        __file__,
        exercise,
        lambda: f"{child_mode()[2]}_frames_captured={child_mode()[1]} peer_bpdu_delivered=true",
    )
