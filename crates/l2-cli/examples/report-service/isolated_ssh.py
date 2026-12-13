"""Exercise the fixed report command through a disposable OpenSSH stdio pair."""

import hashlib
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def run(*args, check=True, data=None):
    return subprocess.run(
        args,
        input=data if data is not None else b"",
        capture_output=True,
        timeout=12,
        check=check,
        env={"PATH": os.environ["PATH"], "SHELL": "/bin/sh"},
    )


def main(binary):
    if os.geteuid() == 0:
        raise SystemExit("Run as an unprivileged user")
    daemon = shutil.which("sshd")
    if not daemon:
        raise SystemExit("OpenSSH server executable required")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        host = root / "host"
        client = root / "client"
        for key in (host, client):
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
        known = root / "known_hosts"
        known.write_text("fixture.invalid " + host.with_suffix(".pub").read_text())
        report = root / "snapshot"
        data = (
            b'{"schema_version":1,"tool_version":"test","interfaces":[],'
            b'"findings":[],"coverage":[],"evidence":[]}'
        )
        report.write_bytes(data)
        config = root / "sshd_config"
        # Inetd mode uses only the pipes supplied by the proxy
        config.write_text(
            f'HostKey "{host}"\nAuthorizedKeysFile "{client}.pub"\n'
            "StrictModes no\nUsePAM no\nAuthenticationMethods publickey\nPasswordAuthentication no\n"
            "KbdInteractiveAuthentication no\nDisableForwarding yes\nPermitTTY no\n"
            "PermitUserRC no\nUseDNS no\nLogLevel ERROR\n"
            f"ForceCommand {shlex.join([str(binary), 'report-stdio', '--report', str(report)])}\n"
        )
        proxy = shlex.join([daemon, "-i", "-e", "-f", str(config)])
        ssh = [
            "ssh",
            "-F",
            "/dev/null",
            "-T",
            "-i",
            client,
            "-o",
            "IdentityAgent=none",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            f"UserKnownHostsFile={known}",
            "-o",
            f"ProxyCommand={proxy}",
            "fixture.invalid",
        ]
        result = run(*ssh, "l2solver-report", check=False)
        if result.returncode or result.stdout != data:
            raise SystemExit(result.stderr.decode(errors="replace") or "wrong snapshot")
        saved = root / "saved"
        run(
            binary,
            "reports",
            "receive",
            hashlib.sha256(data).hexdigest(),
            saved,
            data=result.stdout,
        )
        if saved.read_bytes() != data:
            raise SystemExit("download mismatch")
        refused = run(*ssh, "l2solver-report extra", check=False)
        if refused.returncode in (0, 255) or refused.stdout:
            raise SystemExit("expected rejection by the forced command")
        print("Verified fixed SSH snapshot and rejection of extra arguments")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
