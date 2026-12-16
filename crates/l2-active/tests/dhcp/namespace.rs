#![cfg(target_os = "linux")]

use std::{error::Error, path::Path, process::Command};

#[test]
fn owned_veth_carries_a_synthetic_dhcp_exchange_and_confirms_cleanup() -> Result<(), Box<dyn Error>>
{
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/dhcp/fixtures/veth.py");
    let output = Command::new("python3").arg(fixture).output()?;
    assert!(
        output.status.success(),
        "DHCP veth fixture failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("request_captured=true offer_captured=true cleanup_confirmed=true")
    );
    Ok(())
}

#[test]
fn owned_veth_does_not_claim_a_discover_when_command_sends_nothing() -> Result<(), Box<dyn Error>> {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/dhcp/fixtures/veth.py");
    let output = Command::new("python3")
        .arg(fixture)
        .args(["--", "python3", "-c", "pass"])
        .output()?;
    assert!(
        !output.status.success(),
        "a silent command must fail the fixture"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("requests=0"));
    Ok(())
}

#[test]
fn owned_veth_responder_copies_the_request_transaction() -> Result<(), Box<dyn Error>> {
    // This client is executed only after the fixture has verified the isolated namespace
    let client = r"
import os
import socket
import struct
from pathlib import Path
def cksum(data):
    if len(data) & 1:
        data += b'\x00'
    total = sum(struct.unpack(f'!{len(data)//2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF
raw_req = bytearray((Path(os.environ['L2_TEST_DHCP_FIXTURE']) / 'discover.bin').read_bytes())
raw_req[46:50] = struct.pack('!I', 0x87654321)
raw_req[40:42] = b'\x00\x00'
pseudo = raw_req[26:34] + struct.pack('!BBH', 0, 17, len(raw_req) - 34)
raw_req[40:42] = struct.pack('!H', cksum(pseudo + bytes(raw_req[34:])) or 0xFFFF)
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as link:
    link.bind((os.environ['L2_TEST_DHCP_INTERFACE'], 0))
    link.settimeout(2)
    encoded = bytes(raw_req)
    if link.send(encoded) != len(encoded):
        raise RuntimeError('partial test request')
    for _ in range(16):
        reply = link.recv(65535)
        if len(reply) >= 50 and reply[12:14] == b'\x08\x00' and reply[23] == 17 and reply[42] == 2:
            if struct.unpack('!I', reply[46:50])[0] != 0x87654321:
                raise RuntimeError('response transaction mismatch')
            break
    else:
        raise RuntimeError('test client did not receive the response')
";
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/dhcp/fixtures/veth.py");
    let output = Command::new("python3")
        .arg(fixture)
        .args(["--", "python3", "-c", client])
        .output()?;
    assert!(
        output.status.success(),
        "dynamic DHCP fixture failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("request_captured=true offer_captured=true cleanup_confirmed=true")
    );
    Ok(())
}
