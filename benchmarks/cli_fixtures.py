"""Deterministic saved Ethernet captures for CLI profiling."""

import struct
from dataclasses import dataclass

KINDS = ("mixed", "malformed", "multi", "diverse")
HTTP_BODY = b"l2solver packaged candidate fixture\n"


@dataclass(frozen=True)
class Packet:
    offset: int
    length: int
    link_type: int


def _checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _tcp_frame(sequence, flags, payload):
    source = bytes((192, 0, 2, 10))
    destination = bytes((192, 0, 2, 20))
    length = 20 + len(payload)
    tcp = (
        struct.pack("!HHIIBBHHH", 40000, 80, sequence, 0, 0x50, flags, 1024, 0, 0)
        + payload
    )
    # Real packet checksums keep the fixture usable by independent tools
    pseudo = source + destination + struct.pack("!BBH", 0, 6, length)
    tcp = tcp[:16] + struct.pack("!H", _checksum(pseudo + tcp)) + tcp[18:]
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + length, 1, 0, 64, 6, 0, source, destination
    )
    header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
    return b"\x00" * 12 + b"\x08\x00" + header + tcp


def http_capture():
    request = (
        b"POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: "
        + str(len(HTTP_BODY)).encode("ascii")
        + b"\r\n\r\n"
        + HTTP_BODY
    )
    frames = (_tcp_frame(100, 0x02, b""), _tcp_frame(101, 0x18, request))
    capture = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for number, frame in enumerate(frames):
        capture.extend(struct.pack("<IIII", 1, number, len(frame), len(frame)))
        capture.extend(frame)
    return bytes(capture)


def iter_packets(data):
    """Yield packet offsets and lengths from a classic PCAP or PCAPNG byte buffer."""
    magic = bytes(data[:4])
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        if len(data) < 24:
            raise ValueError("truncated classic PCAP header")
        endian = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"
        link_type = struct.unpack_from(endian + "I", data, 20)[0] & 0xFFFF
        cursor = 24
        while cursor < len(data):
            if len(data) - cursor < 16:
                raise ValueError("truncated classic PCAP record")
            _, _, captured, original = struct.unpack_from(endian + "IIII", data, cursor)
            end = cursor + 16 + captured
            if captured > original or end > len(data):
                raise ValueError("invalid classic PCAP record bounds")
            yield Packet(cursor + 16, captured, link_type)
            cursor = end
        return
    if magic != b"\x0a\x0d\x0d\x0a":
        raise ValueError("unsupported capture magic")
    interfaces, cursor, endian = [], 0, None
    while cursor < len(data):
        if len(data) - cursor < 12:
            raise ValueError("truncated PCAPNG block")
        if bytes(data[cursor : cursor + 4]) == b"\x0a\x0d\x0d\x0a":
            order = bytes(data[cursor + 8 : cursor + 12])
            endian = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(order)
            interfaces = []
        if endian is None:
            raise ValueError("missing PCAPNG section byte order")
        kind, length = struct.unpack_from(endian + "II", data, cursor)
        end = cursor + length
        if (
            length < 12
            or length % 4
            or end > len(data)
            or struct.unpack_from(endian + "I", data, end - 4)[0] != length
        ):
            raise ValueError("invalid PCAPNG block bounds")
        if kind == 1:
            if length < 20:
                raise ValueError("truncated PCAPNG interface block")
            interfaces.append(struct.unpack_from(endian + "H", data, cursor + 8)[0])
        elif kind == 6:
            if length < 32:
                raise ValueError("truncated PCAPNG packet block")
            interface, _, _, captured, original = struct.unpack_from(
                endian + "IIIII", data, cursor + 8
            )
            if (
                interface >= len(interfaces)
                or captured > original
                or cursor + 28 + ((captured + 3) & ~3) > end - 4
            ):
                raise ValueError("invalid PCAPNG packet bounds")
            yield Packet(cursor + 28, captured, interfaces[interface])
        cursor = end


BATCH_RECORDS = 1024


def write_capture(path, records, *, sources=None):
    # Repeat the two fixture frames with increasing microsecond timestamps
    fixture = http_capture()
    frames = [
        fixture[p.offset - 8 : p.offset + p.length] for p in iter_packets(fixture)
    ]
    pack_ts = struct.Struct("<II").pack
    frame_count = len(frames)
    with path.open("xb", buffering=1024 * 1024) as output:
        output.write(fixture[:24])
        for start in range(0, records, BATCH_RECORDS):
            end = min(start + BATCH_RECORDS, records)
            chunk = []
            for index in range(start, end):
                seconds, micros = divmod(index, 1_000_000)
                chunk.append(pack_ts(1 + seconds, micros))
                frame = frames[index % frame_count]
                if sources is not None:
                    # Two record lengths and the destination precede the source MAC
                    mac = b"\x02\x00" + (index % sources).to_bytes(4, "big")
                    frame = frame[:14] + mac + frame[20:]
                chunk.append(frame)
            output.write(b"".join(chunk))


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
    # Precompute each template frame's constant block size, padding, and trailer once
    pack_epb = struct.Struct("<IIIIIII").pack
    templates = []
    for frame in frames:
        length = len(frame)
        padded_len = (length + 3) & ~3
        size = 32 + padded_len
        suffix = frame + bytes(padded_len - length) + struct.pack("<I", size)
        templates.append((size, length, suffix))
    template_count = len(templates)
    with path.open("xb", buffering=1024 * 1024) as output:
        output.write(_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        output.write(_block(1, struct.pack("<HHI", 1, 0, 65535)) * interfaces)
        for start in range(0, records, BATCH_RECORDS):
            end = min(start + BATCH_RECORDS, records)
            chunk = []
            for index in range(start, end):
                size, length, suffix = templates[index % template_count]
                high, low = divmod(1_000_000 + index, 1 << 32)
                chunk.append(
                    pack_epb(6, size, index % interfaces, high, low, length, length)
                )
                chunk.append(suffix)
            output.write(b"".join(chunk))
