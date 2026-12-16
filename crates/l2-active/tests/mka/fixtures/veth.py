"""Exchange an EAPOL Start and MKA posture only inside an owned veth."""

import importlib.util
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "l2_owned_veth", Path(__file__).resolve().parents[2] / "support/owned_veth.py"
)
owned = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(owned)


def response(start):
    client = bytes.fromhex(owned.CLIENT_MAC.replace(":", ""))
    peer = bytes.fromhex(owned.PEER_MAC.replace(":", ""))
    expected = (bytes.fromhex("0180c2000003") + client + bytes.fromhex("888e02010000")).ljust(
        60, bytes(1)
    )
    if start != expected:
        return None
    body = bytearray(100)
    body[0:4] = bytes((3, 5, 0xE0, 28))
    body[4:12] = peer + bytes.fromhex("0007")
    body[32:36] = bytes((3, 0, 0, 8))
    body[44:48] = bytes((4, 0, 0, 36))
    body[52:60] = bytes((0, 0x80, 0xC2, 0, 1, 0, 0, 1))
    body[84:100] = b"PRIVATE-KEY-DATA"
    return (
        bytes.fromhex("0180c2000003")
        + peer
        + bytes.fromhex("888e0305")
        + len(body).to_bytes(2, "big")
        + bytes(body)
    )


def exercise(net_fd, indices, command, parent_net):
    owned.run_exchange(
        net_fd,
        indices,
        command,
        parent_net,
        "L2_TEST_MKA_INTERFACE",
        lambda f: response(f) is not None,
        response,
        1,
        drain_after_exit=0,
        label="MKA command",
    )


if __name__ == "__main__":
    owned.run_cli(__file__, exercise, "start_captured=true mka_delivered=true")
