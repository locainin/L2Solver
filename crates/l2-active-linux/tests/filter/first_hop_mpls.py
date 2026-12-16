"""Test fixed VRRP and MPLS socket filters inside a proved private veth."""

from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "support"))
import ns_helpers as helpers

CRATES = helpers.CRATES
replace = helpers.mutate


def vrrp_frames(selected):
    directory = CRATES / "l2-active/tests/first_hop/vrrp/fixtures"
    valid = (directory / "valid.bin").read_bytes()
    v2 = (directory / "v2-auth.bin").read_bytes()
    other = (directory / "other-vrid.bin").read_bytes()
    zero_vrid = (directory / "zero-vrid.bin").read_bytes()
    single_byte = replace(valid, 16, bytes.fromhex("0015"))
    accepted = [
        (directory / name).read_bytes()
        for name in (
            "valid.bin",
            "options.bin",
            "maximum.bin",
            "bad-ttl.bin",
            "pseudo.bin",
            "fragment.bin",
            "sender-anomaly.bin",
            "bad-source.bin",
            "bad-type.bin",
            "zero-count.bin",
        )
    ]
    # These candidate fields are checked by the core after the native filter
    accepted.extend(
        [
            replace(valid, 20, bytes.fromhex("8000")),
            replace(valid, 16, bytes.fromhex("ffff")),
            replace(valid, 16, bytes.fromhex("0016")),
        ]
    )
    # Non-initial fragments cannot reveal the original VRRP version reliably
    disguised_v2_fragment = replace(replace(v2, 20, bytes.fromhex("0001")), 34, b"\x31")
    rejected = [
        v2,
        disguised_v2_fragment,
        replace(valid, 20, bytes.fromhex("0001")),
        replace(valid, 14, bytes([0x65])),
        replace(valid, 14, bytes([0x44])),
        replace(valid, 16, bytes.fromhex("0013")),
        replace(valid, 16, bytes.fromhex("0014")),
        replace(valid, 5, b"\x13"),
        replace(valid, 33, b"\x13"),
        replace(valid, 23, b"\x11"),
        replace(valid, 12, bytes.fromhex("86dd")),
        valid[:34],
    ]
    if selected:
        rejected.extend([other, zero_vrid, single_byte])
        accepted.remove((directory / "maximum.bin").read_bytes())
    else:
        accepted.extend([other, zero_vrid, single_byte])
    return accepted, rejected, valid


def mpls_frames():
    directory = CRATES / "l2-active/tests/mpls/fixtures"
    valid = (directory / "valid.bin").read_bytes()
    accepted = [
        (directory / name).read_bytes()
        for name in ("valid.bin", "zero-ttl.bin", "mna.bin", "short.bin", "no-payload.bin")
    ]
    accepted.append(replace(valid, 6, bytes(6)))
    rejected = [
        (directory / "foreign.bin").read_bytes(),
        (directory / "upstream.bin").read_bytes(),
        replace(valid, 0, bytes.fromhex("01005e800000")),
        replace(valid, 12, bytes.fromhex("0800")),
    ]
    return accepted, rejected, valid


def dhcp_load_frames():
    directory = CRATES / "l2-active/tests/dhcp/fixtures"
    offer = (directory / "offer.bin").read_bytes()
    accepted = [offer]
    rejected = [
        (directory / "discover.bin").read_bytes(),
        (directory / "wrong-destination-mac.bin").read_bytes(),
        (directory / "wrong-port.bin").read_bytes(),
        (directory / "wrong-destination-port.bin").read_bytes(),
    ]
    return accepted, rejected, offer


def dhcp_server_frames():
    directory = CRATES / "l2-active/tests/dhcp/fixtures"
    discover = (directory / "discover.bin").read_bytes()
    wrong_transaction = replace(discover, 46, bytes.fromhex("12345679"))
    wrong_client = replace(discover, 70, bytes.fromhex("020000000009"))
    wrong_direction = (directory / "offer.bin").read_bytes()
    return [discover], [wrong_transaction, wrong_client, wrong_direction], discover


def frames(profile):
    if profile == "vrrp-any":
        accepted, rejected, outgoing = vrrp_frames(False)
    elif profile == "vrrp-42":
        accepted, rejected, outgoing = vrrp_frames(True)
    elif profile == "mpls":
        accepted, rejected, outgoing = mpls_frames()
    elif profile == "dhcp-load":
        accepted, rejected, outgoing = dhcp_load_frames()
    elif profile == "dhcp-server":
        accepted, rejected, outgoing = dhcp_server_frames()
    else:
        raise RuntimeError("unsupported fixed filter test profile")
    # The witness checks the stripped tag and kernel VLAN metadata separately
    rejected.append(helpers.tagged(accepted[0]))
    return accepted, rejected, outgoing


def exercise(net_fd, indices, command, parent_net):
    if len(command) < 2:
        raise RuntimeError("filter fixture requires a profile and test command")
    profile, *command = command
    helpers.exercise_filters(
        net_fd,
        indices,
        command,
        parent_net,
        [frames(profile)],
        indexed=False,
        timeout=8,
        prefix="l2-fixed-filter-",
    )


if __name__ == "__main__":
    helpers.run_owned_cli(
        __file__,
        exercise,
        "fixed_filter_checked=true",
        "isolated filter fixture error",
        "first_hop_mpls.py PROFILE -- COMMAND ARG ...",
        with_profile=True,
    )
