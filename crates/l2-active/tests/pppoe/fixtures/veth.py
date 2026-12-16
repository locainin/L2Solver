"""Exchange PPPoE discovery frames only inside a verified disposable veth."""

import importlib.util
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


def parse_tags(raw):
    tags, offset = [], 0
    while offset < len(raw):
        if len(raw) - offset < 4:
            return None
        kind = int.from_bytes(raw[offset : offset + 2], "big")
        length = int.from_bytes(raw[offset + 2 : offset + 4], "big")
        offset += 4
        if offset + length > len(raw):
            return None
        tags.append((kind, raw[offset : offset + length]))
        offset += length
    return tags


def tag(kind, value):
    return kind.to_bytes(2, "big") + len(value).to_bytes(2, "big") + value


def response(request):
    if (
        len(request) != 60
        or request[:6] != b"\xff" * 6
        or request[6:12] != CLIENT_MAC
        or request[12:18] != bytes.fromhex("886311090000")
    ):
        return None
    end = 20 + int.from_bytes(request[18:20], "big")
    if end > len(request) or any(request[end:]):
        return None
    tags = parse_tags(request[20:end])
    if tags is None:
        return None
    services = [v for k, v in tags if k == 0x0101]
    host_unique = [v for k, v in tags if k == 0x0103]
    if services != [b"managed-service"] or len(host_unique) != 1 or len(host_unique[0]) != 16 or not any(host_unique[0]):
        return None
    payload = b"".join(
        (
            tag(0x0101, services[0]),
            tag(0x0102, b"ac-east"),
            tag(0x0103, host_unique[0]),
            tag(0x0104, bytes((1, 2, 3, 4))),
            tag(0x0110, bytes((5, 6, 7, 8))),
        )
    )
    offer = CLIENT_MAC + PEER_MAC + bytes.fromhex("886311070000") + len(payload).to_bytes(2, "big") + payload
    return offer.ljust(60, bytes(1))


def exercise(net_fd, indices, command, parent_net):
    owned.run_exchange(
        net_fd,
        indices,
        command,
        parent_net,
        "L2_TEST_PPPOE_INTERFACE",
        lambda f: response(f) is not None,
        response,
        1,
        drain_after_exit=0,
        label="PPPoE command",
    )


if __name__ == "__main__":
    owned.run_cli(__file__, exercise, "padi_captured=true pado_delivered=true")
