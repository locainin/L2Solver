"""Exercise a DHCP responder only inside a verified disposable veth namespace."""

import importlib.util
import os
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

# Importing the shared namespace verifier must not write into its source tree
sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
HARNESS = HERE.parents[1] / "support/owned_veth.py"
SPEC = importlib.util.spec_from_file_location("l2_owned_veth", HARNESS)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("owned veth harness is unavailable")
owned = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(owned)

ns = owned.ns
require_owned_scope = owned.require_owned_scope
next_packet = owned.next_packet
CLIENT_MAC = owned.CLIENT_MAC
SERVER_MAC = owned.PEER_MAC
SERVER_IP = "192.0.2.1"
OFFERED_IP = "192.0.2.10"


def checksum(data):
    if len(data) & 1:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_udp_frame(src_mac, dst_mac, src_ip, dst_ip, sport, dport, payload):
    src_bytes = bytes.fromhex(src_mac.replace(":", ""))
    dst_bytes = bytes.fromhex(dst_mac.replace(":", ""))
    src_addr = socket.inet_aton(src_ip)
    dst_addr = socket.inet_aton(dst_ip)
    udp_len = 8 + len(payload)
    ip_len = 20 + udp_len
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_len, 0, 0, 64, 17, 0, src_addr, dst_addr)
    ip_ck = checksum(ip_hdr)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_len, 0, 0, 64, 17, ip_ck, src_addr, dst_addr)
    udp_hdr = struct.pack("!HHHH", sport, dport, udp_len, 0)
    pseudo = struct.pack("!4s4sBBH", src_addr, dst_addr, 0, 17, udp_len)
    udp_ck = checksum(pseudo + udp_hdr + payload) or 0xFFFF
    udp_hdr = struct.pack("!HHHH", sport, dport, udp_len, udp_ck)
    return dst_bytes + src_bytes + b"\x08\x00" + ip_hdr + udp_hdr + payload


def response(request):
    if len(request) != 342:
        return None
    client_bytes = bytes.fromhex(CLIENT_MAC.replace(":", ""))
    if request[0:14] != b"\xff\xff\xff\xff\xff\xff" + client_bytes + b"\x08\x00":
        return None
    xid = struct.unpack("!I", request[46:50])[0]
    if xid == 0:
        return None
    chaddr = client_bytes + bytes(10)
    # Independently rebuild the exact admitted Discover, including checksums
    discover_bootp = struct.pack("!BBBBIHH4s4s4s4s16s192s", 1, 1, 6, 0, xid, 0, 0x8000, b"\x00" * 4, b"\x00" * 4, b"\x00" * 4, b"\x00" * 4, chaddr, bytes(192))
    discover_payload = (
        discover_bootp
        + b"\x63\x82\x53\x63"
        + b"\x35\x01\x01"
        + b"\x3d\x07\x01"
        + client_bytes
        + b"\x39\x02\x05\xdc"
        + b"\x37\x06\x01\x03\x06\x0f\x33\x36"
        + b"\xff"
    )
    discover_payload += bytes(300 - len(discover_payload))
    expected = ipv4_udp_frame(CLIENT_MAC, "ff:ff:ff:ff:ff:ff", "0.0.0.0", "255.255.255.255", 68, 67, discover_payload)
    if request != expected:
        return None

    # Construct one Offer using the actual request's transaction and client MAC
    offer_bootp = struct.pack("!BBBBIHH4s4s4s4s16s192s", 2, 1, 6, 0, xid, 0, 0, b"\x00" * 4, socket.inet_aton(OFFERED_IP), b"\x00" * 4, b"\x00" * 4, chaddr, bytes(192))
    options = b"\x35\x01\x02\x36\x04" + socket.inet_aton(SERVER_IP) + b"\x33\x04" + struct.pack("!I", 3600) + b"\xff"
    payload = offer_bootp + b"\x63\x82\x53\x63" + options
    payload += bytes(300 - len(payload))
    return ipv4_udp_frame(SERVER_MAC, "ff:ff:ff:ff:ff:ff", SERVER_IP, "255.255.255.255", 67, 68, payload)


def exercise(net_fd, indices, command, parent_net):
    require_owned_scope(net_fd, indices)
    reference_request = (HERE / "discover.bin").read_bytes()
    expected_offer = (HERE / "offer.bin").read_bytes()
    with (
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as peer,
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as client,
    ):
        peer.bind((ns.PEER, 0))
        client.bind((ns.SOURCE, 0))
        peer.settimeout(0.05)
        client.settimeout(0.05)
        if not command:
            require_owned_scope(net_fd, indices)
            if client.send(reference_request) != len(reference_request):
                raise RuntimeError("partial owned-veth Discover send")
            deadline = time.monotonic() + 3
            next_packet(peer, reference_request, deadline)
            reply = response(reference_request)
            if reply != expected_offer:
                raise RuntimeError(
                    "independent responder did not construct the expected Offer"
                )
            require_owned_scope(net_fd, indices)
            if peer.send(reply) != len(reply):
                raise RuntimeError("partial owned-veth Offer send")
            next_packet(client, reply, deadline)
            return
        exercise_command(peer, client, net_fd, indices, command, parent_net)


def exercise_command(peer, client, net_fd, indices, command, parent_net):
    environment = os.environ.copy()
    environment["L2_TEST_PARENT_NET_DEVICE"] = str(parent_net[0])
    environment["L2_TEST_PARENT_NET_INODE"] = str(parent_net[1])
    environment["L2_TEST_DHCP_INTERFACE"] = ns.SOURCE
    environment["L2_TEST_DHCP_FIXTURE"] = str(HERE)
    # The command runs only after both packet witnesses are armed
    process = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment
    )
    count = 0
    try:
        deadline = time.monotonic() + 8
        for _ in range(160):
            if time.monotonic() >= deadline:
                raise RuntimeError("DHCP command exceeded the fixture deadline")
            try:
                request = peer.recv(65_535)
            except TimeoutError:
                if process.poll() is not None:
                    break
                continue
            reply = response(request)
            if reply is None:
                continue
            count += 1
            if count == 1:
                require_owned_scope(net_fd, indices)
                if peer.send(reply) != len(reply):
                    raise RuntimeError("partial owned-veth Offer send")
                next_packet(client, reply, deadline)
        stdout, stderr = process.communicate(timeout=2)
        if process.returncode != 0 or count != 1:
            raise RuntimeError(
                f"DHCP command failed: requests={count}, exit={process.returncode}, stdout={stdout.decode(errors='replace')}, stderr={stderr.decode(errors='replace')}"
            )
        owned.require_selected_test(command, stdout)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=2)


if __name__ == "__main__":
    try:
        if len(sys.argv) >= 6 and sys.argv[1] == "--child":
            owned.child(
                [int(value) for value in sys.argv[2:5]],
                int(sys.argv[5]),
                sys.argv[6:],
                exercise,
                "request_captured=true offer_captured=true",
            )
        elif len(sys.argv) == 1:
            owned.parent(__file__, [])
        elif len(sys.argv) > 2 and sys.argv[1] == "--":
            owned.parent(__file__, sys.argv[2:])
        else:
            raise RuntimeError("usage: veth.py [-- COMMAND ARG ...]")
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as error:
        print(f"isolated fixture error: {error}", file=sys.stderr)
        sys.exit(1)
