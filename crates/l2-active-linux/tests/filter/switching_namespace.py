"""Witness switching kernel filters inside a proved private veth namespace."""

from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "support"))
import ns_helpers as helpers

changed = helpers.mutate
tagged = helpers.tagged


def frames():
    crates = helpers.CRATES
    fixtures = crates / "l2-active/tests/switching/fixtures"
    dtp = (fixtures / "dtp.bin").read_bytes()
    vtp = (fixtures / "vtp-summary.bin").read_bytes()
    isl = (crates / "l2-active/tests/isl/fixtures/valid.bin").read_bytes()
    unrelated = bytes.fromhex("0200000000010200000000020800") + b"private-not-scoped".ljust(46, b"-")
    result = []
    for selected, other in ((dtp, vtp), (vtp, dtp)):
        accepted = [
            selected,
            changed(selected, 6, b"\x01"),
            changed(selected, 12, b"\x00\xff"),
            changed(selected, 12, b"\x00\x08"),
            changed(selected, 22, b"\xff"),
        ]
        rejected = [
            unrelated,
            other,
            changed(selected, 5, b"\xcd"),
            changed(selected, 19, b"\x0d"),
            changed(selected, 12, b"\x05\xdd"),
            changed(selected, 12, b"\x00\x07"),
            tagged(selected, 0x8100),
            tagged(selected, 0x88A8),
        ]
        result.append((accepted, rejected, selected))
    accepted = [
        changed(changed(isl, 0, bytes([first])), 5, bytes([user]))
        for first in (1, 3)
        for user in range(16)
    ]
    accepted.extend([
        changed(isl, 6, b"\x01"),
        changed(isl, 14, b"\x00"),
        changed(isl, 12, b"\x00\x00"),
        changed(isl, 12, b"\x03\xff"),
    ])
    rejected = [
        unrelated,
        changed(isl, 0, b"\x05"),
        changed(isl, 4, b"\x01"),
        changed(isl, 5, b"\x10"),
        changed(isl, 5, b"\xf0"),
        tagged(isl, 0x8100),
        tagged(isl, 0x88A8),
    ]
    result.append((accepted, rejected, isl))
    return result


def exercise(net_fd, indices, command, parent_net):
    helpers.exercise_filters(
        net_fd, indices, command, parent_net, frames(), allow_inband_tag=True
    )


if __name__ == "__main__":
    helpers.run_owned_cli(
        __file__,
        exercise,
        "switching_filters_checked=true",
        "isolated switching filter fixture error",
        "switching_namespace.py -- COMMAND ARG ...",
    )
