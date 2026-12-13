"""Deterministic saved Ethernet captures for CLI profiling."""

import struct

from benchmarks.qualification.fixture import http_capture
from benchmarks.runner.capture import iter_packets

KINDS = ("mixed", "malformed", "multi", "diverse")


def write_capture(path, records):
    # Repeat the two qualification frames with increasing microsecond timestamps
    fixture = http_capture()
    frames = [
        fixture[p.offset - 8 : p.offset + p.length] for p in iter_packets(fixture)
    ]
    with path.open("xb", buffering=1024 * 1024) as output:
        output.write(fixture[:24])
        for index in range(records):
            seconds, micros = divmod(index, 1_000_000)
            output.write(struct.pack("<II", 1 + seconds, micros))
            output.write(frames[index % len(frames)])


def _block(kind, body):
    padded = body + bytes(-len(body) % 4)
    size = len(padded) + 12
    return struct.pack("<II", kind, size) + padded + struct.pack("<I", size)


def diverse_frames(syn, request, arp):
    # Chassis MAC, local port ID, lifetime and end TLV
    lldp = bytes.fromhex(
        "0180c200000e 020000000001 88cc 0207 04 020000000001 0402 07 31 0602 0078 0000"
    )
    tagged = request[:12] + bytes.fromhex("8100 000a") + request[12:]
    start = bytes.fromhex("0180c2000003 020000000001 888e 02010000")
    # IPv6 no-next-header datagram with documentation addresses
    ipv6 = syn[:12] + bytes.fromhex(
        "86dd 60000000 0000 3b40 20010db8000000000000000000000001 "
        "20010db8000000000000000000000002"
    )
    return syn, arp, lldp, tagged, start, ipv6


def write_pcapng(path, records, kind):
    fixture = http_capture()
    syn, request = (
        fixture[p.offset : p.offset + p.length] for p in iter_packets(fixture)
    )
    arp = bytes.fromhex(
        "ffffffffffff 020000000001 0806 0001 0800 0604 0001 "
        "020000000001 c000020a 000000000000 c0000214"
    )
    # Keep the container valid so a short Ethernet frame exercises decoding
    frames = (syn[:10], request) if kind == "malformed" else (syn, request, arp)
    if kind == "diverse":
        # Bound identity cardinality while growing the evidence in each report
        frames = tuple(
            frame
            for host in range(1, 65)
            for frame in diverse_frames(
                syn, request, arp[:31] + bytes([host]) + arp[32:]
            )
        )
    interfaces = 2 if kind == "multi" else 1
    with path.open("xb", buffering=1024 * 1024) as output:
        output.write(_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        output.write(_block(1, struct.pack("<HHI", 1, 0, 65535)) * interfaces)
        for index in range(records):
            frame = frames[index % len(frames)]
            high, low = divmod(1_000_000 + index, 1 << 32)
            header = struct.pack(
                "<IIIII", index % interfaces, high, low, len(frame), len(frame)
            )
            output.write(_block(6, header + frame))
