"""Witness state-changing assessment sequences only inside a verified owned veth."""

import importlib.util
import os
import socket
import struct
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
PEER_MAC = bytes.fromhex(owned.PEER_MAC.replace(":", ""))
OWNER_MAC = bytes.fromhex("020000000003")
SOL_PACKET = 263
PACKET_AUXDATA = 8
TP_STATUS_VLAN_VALID = 1 << 4
TP_STATUS_VLAN_TPID_VALID = 1 << 6


def receive_frame(capture):
    frame, controls, flags, address = capture.recvmsg(65_535, socket.CMSG_SPACE(20))
    if flags & socket.MSG_CTRUNC:
        raise RuntimeError("truncated packet auxiliary data")
    for level, kind, control in controls:
        if level != SOL_PACKET or kind != PACKET_AUXDATA or len(control) < 20:
            continue
        status, _, _, _, _, tci, tpid = struct.unpack("=IIIHHHH", control[:20])
        if status & TP_STATUS_VLAN_VALID:
            if not status & TP_STATUS_VLAN_TPID_VALID:
                tpid = 0x8100
            frame = frame[:12] + struct.pack("!HH", tpid, tci) + frame[12:]
            break
    return frame, address


def is_ra(frame):
    return (
        len(frame) >= 70
        and frame[:6] == bytes.fromhex("333300000001")
        and frame[6:12] == CLIENT_MAC
        and frame[12:14] == bytes.fromhex("86dd")
        and frame[20] in (58, 60)
    )


def is_tagged_arp(frame):
    return (
        len(frame) >= 60
        and frame[:6] == PEER_MAC
        and frame[12:14] == bytes.fromhex("8100")
        and int.from_bytes(frame[14:16], "big") & 0x0FFF == 37
        and frame[16:18] == bytes.fromhex("0806")
        and frame[24:26] == bytes.fromhex("0002")
        and frame[42:46] == socket.inet_aton("192.0.2.20")
    )


def is_dhcpv6_shield(frame):
    return (
        len(frame) >= 66
        and frame[:6] == PEER_MAC
        and frame[6:12] == CLIENT_MAC
        and frame[12:14] == bytes.fromhex("86dd")
        and frame[20] == 17
        and frame[22:38] == socket.inet_pton(socket.AF_INET6, "fe80::10")
        and frame[38:54] == socket.inet_pton(socket.AF_INET6, "fe80::20")
        and frame[54:58] == bytes.fromhex("02230222")
        and frame[62:66] == bytes.fromhex("02010203")
    )


def is_neighbor_override(frame):
    return (
        len(frame) >= 86
        and frame[:6] == PEER_MAC
        and frame[6:12] in (CLIENT_MAC, OWNER_MAC)
        and frame[12:14] == bytes.fromhex("86dd")
        and frame[20] == 58
        and frame[22:38] == socket.inet_pton(socket.AF_INET6, "2001:db8::30")
        and frame[38:54] == socket.inet_pton(socket.AF_INET6, "2001:db8::20")
        and frame[54] == 136
    )


def is_isl_canary(frame):
    return (
        len(frame) >= 40
        and frame[:5] == bytes.fromhex("01000c0000")
        and frame[5] == 2
        and frame[6:12] == CLIENT_MAC
        and int.from_bytes(frame[20:22], "big") >> 1 == 37
        and int.from_bytes(frame[22:24], "big") == 9
        and frame[26:32] == PEER_MAC
        and frame[32:38] == CLIENT_MAC
        and frame[38:40] == bytes.fromhex("88b5")
    )


def qinq_stack(frame):
    if (
        len(frame) < 22
        or frame[:6] != PEER_MAC
        or frame[6:12] != CLIENT_MAC
        or frame[20:22] != bytes.fromhex("88b5")
    ):
        return None
    return (
        int.from_bytes(frame[12:14], "big"),
        int.from_bytes(frame[14:16], "big"),
        int.from_bytes(frame[16:18], "big"),
        int.from_bytes(frame[18:20], "big"),
    )


def is_provider_qinq(frame):
    return qinq_stack(frame) in {
        (0x88A8, (5 << 13) | (1 << 12) | 100, 0x8100, (3 << 13) | 37),
        (0x8100, (1 << 13) | 200, 0x88A8, (2 << 13) | (1 << 12) | 38),
    }


def is_vxlan(frame):
    if len(frame) < 65:
        return False
    source = (frame[6:12], frame[26:30])
    return (
        frame[:6] == PEER_MAC
        and source
        in {
            (CLIENT_MAC, socket.inet_aton("192.0.2.10")),
            (bytes.fromhex("020000000003"), socket.inet_aton("192.0.2.11")),
        }
        and frame[12:14] == bytes.fromhex("0800")
        and frame[30:34] == socket.inet_aton("192.0.2.20")
        and frame[36:38] == (4789).to_bytes(2, "big")
        and frame[42:46] == bytes.fromhex("08000000")
        and frame[46:50] == (7000 << 8).to_bytes(4, "big")
        and frame[50:56] == bytes.fromhex("020000000102")
        and frame[56:62] == bytes.fromhex("020000000101")
        and frame[62:64] == bytes.fromhex("88b5")
        and frame[64] == 1
    )


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def vxlan_response(frame):
    response = bytearray(frame)
    original_source_mac = bytes(frame[6:12])
    original_source_ip = bytes(frame[26:30])
    original_destination_ip = bytes(frame[30:34])
    original_inner_destination = bytes(frame[50:56])
    original_inner_source = bytes(frame[56:62])
    response[:6] = original_source_mac
    response[6:12] = PEER_MAC
    response[26:30] = original_destination_ip
    response[30:34] = original_source_ip
    response[50:56] = original_inner_source
    response[56:62] = original_inner_destination

    response[24:26] = b"\x00\x00"
    response[24:26] = checksum(bytes(response[14:34])).to_bytes(2, "big")
    udp_length = int.from_bytes(response[38:40], "big")
    udp_end = 34 + udp_length
    if udp_length < 8 or udp_end > len(response):
        raise RuntimeError("truncated VXLAN UDP length")
    response[40:42] = b"\x00\x00"
    pseudo = (
        bytes(response[26:34])
        + b"\x00\x11"
        + udp_length.to_bytes(2, "big")
        + bytes(response[34:udp_end])
    )
    udp_checksum = checksum(pseudo)
    response[40:42] = (udp_checksum or 0xFFFF).to_bytes(2, "big")
    return bytes(response)


def validate(frames, mode):
    if mode == "ra-guard":
        if len(frames) != 3 or not all(is_ra(frame) for frame in frames):
            raise RuntimeError("RA Guard sequence did not contain three scoped advertisements")
        if frames[0][20] != 58 or frames[1][20] != 60 or frames[2][20] != 58:
            raise RuntimeError("RA Guard sequence order was not standard, extension, withdrawal")
        if frames[0] == frames[2]:
            raise RuntimeError("RA Guard withdrawal duplicated the active advertisement")
        return "ra_frames_captured=3"
    if mode == "tagged-arp":
        if len(frames) != 2 or not all(is_tagged_arp(frame) for frame in frames):
            preview = [frame[:64].hex() for frame in frames]
            raise RuntimeError(
                "tagged ARP sequence did not contain the claim and restoration: "
                f"frames={len(frames)} preview={preview}"
            )
        if frames[0][6:12] != CLIENT_MAC or frames[0][26:32] != CLIENT_MAC:
            raise RuntimeError("tagged ARP claim did not name the assessor")
        if frames[1][6:12] != OWNER_MAC or frames[1][26:32] != OWNER_MAC:
            raise RuntimeError("tagged ARP restoration did not name the legitimate owner")
        if frames[0][32:36] != socket.inet_aton("192.0.2.1"):
            raise RuntimeError("tagged ARP claim used the wrong claimed address")
        if frames[0][36:42] != PEER_MAC or frames[1][36:42] != PEER_MAC:
            raise RuntimeError("tagged ARP sequence escaped the selected peer identity")
        return "tagged_arp_frames_captured=2"
    if mode == "dhcpv6-shield":
        if len(frames) != 1 or not is_dhcpv6_shield(frames[0]):
            raise RuntimeError("DHCPv6 Shield response did not preserve the selected transaction")
        return "dhcpv6_shield_frames_captured=1"
    if mode == "neighbor-override":
        if len(frames) != 2 or not all(is_neighbor_override(frame) for frame in frames):
            raise RuntimeError("neighbor override sequence was incomplete")
        if frames[0][6:12] != CLIENT_MAC or frames[1][6:12] != OWNER_MAC:
            raise RuntimeError("neighbor override did not restore the legitimate Ethernet owner")
        if frames[0][80:86] != CLIENT_MAC or frames[1][80:86] != OWNER_MAC:
            raise RuntimeError("neighbor override option did not match its Ethernet source")
        return "neighbor_override_frames_captured=2"
    if mode == "isl-canary":
        if len(frames) != 1 or not is_isl_canary(frames[0]):
            raise RuntimeError("ISL assessment did not preserve the authenticated envelope scope")
        return "isl_canary_frames_captured=1"
    if mode == "provider-qinq":
        stacks = [qinq_stack(frame) for frame in frames]
        if len(frames) != 2 or None in stacks or len(set(stacks)) != 2:
            raise RuntimeError("provider-QinQ matrix did not transmit both exact tag stacks")
        return "provider_qinq_frames_captured=2"
    if mode == "vxlan-mobility":
        if len(frames) != 2 or not all(is_vxlan(frame) for frame in frames):
            raise RuntimeError("VXLAN mobility sequence did not preserve both typed VTEPs")
        if frames[0][6:12] == frames[1][6:12] or frames[0][26:30] == frames[1][26:30]:
            raise RuntimeError("VXLAN mobility sequence reused one outer VTEP")
        if frames[0][64:] == frames[1][64:]:
            raise RuntimeError("VXLAN mobility sequence reused one authenticated canary")
        return "vxlan_frames_captured=2"
    raise RuntimeError("unknown state-assessment fixture mode")


def exercise(net_fd, indices, command, parent_net):
    if not command:
        raise RuntimeError("state-assessment fixture requires the CLI test command")
    mode = os.environ.get("L2_ACTIVE_CLI_TEST_CHILD")
    expected = {
        "ra-guard": 3,
        "tagged-arp": 2,
        "dhcpv6-shield": 1,
        "neighbor-override": 2,
        "isl-canary": 1,
        "provider-qinq": 2,
        "vxlan-mobility": 2,
    }.get(mode)
    if expected is None:
        raise RuntimeError("unknown state-assessment child mode")
    owned.require_owned_scope(net_fd, indices)
    ns.command("ip", "address", "add", "192.0.2.10/24", "dev", ns.SOURCE)
    ns.command("ip", "address", "add", "192.0.2.20/24", "dev", ns.PEER)
    if mode == "vxlan-mobility":
        ns.command("ip", "address", "add", "192.0.2.11/24", "dev", ns.SOURCE)
    ns.command("ip", "-6", "address", "add", "fe80::10/64", "nodad", "dev", ns.SOURCE)
    ns.command("ip", "-6", "address", "add", "2001:db8::10/64", "nodad", "dev", ns.SOURCE)
    owned.require_owned_scope(net_fd, indices)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as peer:
        peer.bind((ns.PEER, 0))
        peer.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
        peer.settimeout(0.02)
        environment = os.environ.copy()
        environment.update(
            {
                "L2_TEST_PARENT_NET_DEVICE": str(parent_net[0]),
                "L2_TEST_PARENT_NET_INODE": str(parent_net[1]),
                "L2_TEST_STATE_INTERFACE": ns.SOURCE,
                "L2_TEST_STATE_RECEIVE_INTERFACE": ns.PEER,
            }
        )
        process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment
        )
        frames = []
        finished_at = None
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                try:
                    frame, address = receive_frame(peer)
                except TimeoutError:
                    if process.poll() is not None:
                        if finished_at is None:
                            finished_at = time.monotonic() + 0.05
                        elif time.monotonic() >= finished_at:
                            break
                    continue
                if address[2] == socket.PACKET_OUTGOING:
                    continue
                admitted = {
                    "ra-guard": is_ra,
                    "tagged-arp": is_tagged_arp,
                    "dhcpv6-shield": is_dhcpv6_shield,
                    "neighbor-override": is_neighbor_override,
                    "isl-canary": is_isl_canary,
                    "provider-qinq": is_provider_qinq,
                    "vxlan-mobility": is_vxlan,
                }[mode](frame)
                if not admitted:
                    continue
                frames.append(frame)
                if mode == "isl-canary" and len(frames) == 1:
                    owned.require_owned_scope(net_fd, indices)
                    if peer.send(frame) != len(frame):
                        raise RuntimeError("partial owned-veth ISL canary response send")
                if mode == "vxlan-mobility":
                    owned.require_owned_scope(net_fd, indices)
                    reply = vxlan_response(frame)
                    if peer.send(reply) != len(reply):
                        raise RuntimeError("partial owned-veth VXLAN response send")
                if len(frames) > expected:
                    raise RuntimeError("state assessment exceeded its exact send budget")
            stdout, stderr = process.communicate(timeout=2)
            if process.returncode != 0:
                raise RuntimeError(
                    "state assessment failed: "
                    f"mode={mode}, frames={len(frames)}, exit={process.returncode}, "
                    f"stdout={stdout.decode(errors='replace')}, "
                    f"stderr={stderr.decode(errors='replace')}"
                )
            marker = validate(frames, mode)
            owned.require_selected_test(command, stdout)
            print(marker)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=2)


if __name__ == "__main__":
    owned.run_cli(__file__, exercise, "state_assessment_complete=true")
