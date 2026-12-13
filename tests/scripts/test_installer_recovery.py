"""Exercise recovery after a publisher exits without running Python cleanup."""

import errno
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PUBLISHER = ROOT / "scripts/system_install.py"


def use_test_capabilities(installer):
    attribute = "user.l2solver-test-capability"

    def read(helper):
        try:
            return os.getxattr(helper, attribute)
        except OSError as error:
            if error.errno == errno.ENODATA:
                return None
            raise

    def disable(helper):
        if read(helper) is not None:
            os.removexattr(helper, attribute)

    def restore(helper, value):
        if value is None:
            disable(helper)
        else:
            os.setxattr(helper, attribute, value)

    installer.read_capability = read
    installer.disable_capability = disable
    installer.restore_capability = restore
    installer.enable_capability = lambda helper: os.setxattr(helper, attribute, b"enabled")


@pytest.fixture
def damaged_inactive_installation(installer, payload, tmp_path):
    prefix = tmp_path / "prefix"
    installer.install(payload, prefix, False)
    old = (prefix / "bin/l2solver").resolve().parent
    (payload / "l2solver").write_text("new client")
    installer.install(payload, prefix, False)
    # Leave the current generation intact while the older one needs quarantine
    (old / "l2solver").write_text("modified old client")
    return prefix, old


# Exit immediately after a real filesystem mutation, leaving no exception cleanup
CRASH_SCRIPT = r"""
import importlib.util
import json
import os
import sys
from pathlib import Path

cfg = json.loads(sys.argv[1])
if cfg["test_caps"]:
    sys.path.insert(0, cfg["test_dir"])
    from test_installer_recovery import use_test_capabilities

spec = importlib.util.spec_from_file_location("publisher", cfg["publisher"])
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)
if cfg["test_caps"]:
    use_test_capabilities(installer)

payload, prefix = Path(cfg["payload"]), Path(cfg["prefix"])
action, point = cfg["action"], cfg["point"]
old_helper = (
    (prefix / "bin/l2solver-active-helper").resolve()
    if point == "old-revoked"
    else None
)
replace, symlink, unlink, rename = os.replace, Path.symlink_to, Path.unlink, Path.rename
copyfile, open_file, fsync = installer.copy_payload, os.open, os.fsync
disable, enable = installer.disable_capability, installer.enable_capability

def fail_after_open(path, flags, *args, **kwargs):
    fd = open_file(path, flags, *args, **kwargs)
    if point == "transaction-temp" and Path(path) == prefix / "share/.l2solver-transaction-new" and flags & os.O_CREAT:
        os._exit(91)
    return fd

def fail_after_sync(fd):
    fsync(fd)
    if point == "transaction-temp-written" and Path(os.readlink(f"/proc/self/fd/{fd}")) == prefix / "share/.l2solver-transaction-new":
        os._exit(91)

def fail_after_replace(source, destination):
    replace(source, destination)
    if point == Path(destination).name:
        os._exit(91)

def fail_after_link(path, target, *args, **kwargs):
    symlink(path, target, *args, **kwargs)
    if (point == "first-link" and path == prefix / "bin/l2solver") or (
        point == "before-pointer-switch" and path.name == ".current-new"
    ):
        os._exit(91)

def fail_on_unlink(path, *args, **kwargs):
    if point == "before-journal-cleanup" and path.name == ".l2solver-transaction":
        os._exit(91)
    unlink(path, *args, **kwargs)
    if action == "uninstall" and (str(path.relative_to(prefix)) == point or path.name == point):
        os._exit(91)

def fail_after_rename(path, destination):
    result = rename(path, destination)
    if point == "quarantine-rename" and Path(destination).parent.name == ".l2solver-quarantine":
        os._exit(91)
    return result

def fail_after_copy(source, destination, *args, **kwargs):
    result = copyfile(source, destination, *args, **kwargs)
    if point == "stage-copy":
        os._exit(91)
    return result

def fail_after_disable(helper):
    disable(helper)
    if point == "old-revoked" and helper == old_helper:
        os._exit(91)

def fail_after_enable(helper):
    enable(helper)
    if point == "new-enabled":
        os._exit(91)

installer.os.replace = fail_after_replace
installer.os.open = fail_after_open
installer.os.fsync = fail_after_sync
Path.symlink_to = fail_after_link
Path.unlink = fail_on_unlink
Path.rename = fail_after_rename
installer.copy_payload = fail_after_copy
installer.disable_capability = fail_after_disable
installer.enable_capability = fail_after_enable

if action == "install":
    installer.install(payload, prefix, cfg["active"])
elif action == "uninstall":
    installer.uninstall(prefix)
else:
    installer.quarantine_inactive(prefix, cfg["generation"])
raise SystemExit("fault did not occur")
"""


def crash(payload, prefix, action, point, *, generation=None, active=False, test_caps=False):
    config = {
        "publisher": str(PUBLISHER),
        "test_dir": str(Path(__file__).parent),
        "payload": str(payload),
        "prefix": str(prefix),
        "action": action,
        "point": point,
        "generation": generation,
        "active": active,
        "test_caps": test_caps,
    }
    result = subprocess.run(
        [sys.executable, "-c", CRASH_SCRIPT, json.dumps(config)],
        text=True, capture_output=True, check=False, timeout=20,
    )
    assert result.returncode == 91, result.stderr


def write_unfinished_journal(prefix):
    temporary = prefix / "share/.l2solver-transaction-new"
    temporary.write_text("unfinished journal")
    temporary.chmod(0o600)
    return temporary


@pytest.mark.parametrize("point", ["stage-copy", "first-link", "manifest.json", "current"])
def test_first_install_recovers_after_process_exit(installer, payload, tmp_path, point):
    prefix = tmp_path / "prefix"
    expected = (payload / "l2solver").read_text()
    crash(payload, prefix, "install", point)
    installer.recover(prefix)
    if point == "current":
        assert (prefix / "bin/l2solver").read_text() == expected
    else:
        assert not os.path.lexists(prefix / "bin/l2solver")
    installer.install(payload, prefix, False)
    assert installer.read_manifest(prefix) is not None
    installer.uninstall(prefix)


@pytest.mark.parametrize("point", ["stage-copy", "manifest.json", "current"])
def test_upgrade_recovers_around_publication_point(installer, payload, tmp_path, point):
    prefix = tmp_path / "prefix"
    installer.install(payload, prefix, False)
    old = (prefix / "bin/l2solver").resolve()
    (payload / "l2solver").write_text("new client")
    crash(payload, prefix, "install", point)
    installer.recover(prefix)
    if point == "current":
        assert (prefix / "bin/l2solver").read_text() == "new client"
    else:
        assert (prefix / "bin/l2solver").resolve() == old
    installer.install(payload, prefix, False)
    assert (prefix / "bin/l2solver").read_text() == "new client"
    installer.uninstall(prefix)


@pytest.mark.parametrize("point", ["bin/l2solver", "current", "l2solver-active-helper", "manifest.json"])
def test_interrupted_uninstall_keeps_removal_entrypoint_and_resumes(installer, payload, tmp_path, point):
    prefix = tmp_path / "prefix"
    installer.install(payload, prefix, False)
    crash(payload, prefix, "uninstall", point)
    uninstaller = prefix / "bin/l2solver-uninstall"
    assert uninstaller.is_file()
    assert installer.installed_prefix(uninstaller) == prefix
    installer.uninstall(prefix)
    assert not os.path.lexists(uninstaller)
    assert not (prefix / "share/l2solver").exists()


def test_recovery_refuses_foreign_replacement_of_owned_link(installer, payload, tmp_path):
    prefix = tmp_path / "prefix"
    installer.install(payload, prefix, False)
    crash(payload, prefix, "uninstall", "bin/l2solver")
    foreign = prefix / "bin/l2solver"
    foreign.write_text("unrelated file")
    with pytest.raises(ValueError, match="modified|foreign"):
        installer.uninstall(prefix)
    assert foreign.read_text() == "unrelated file"
    assert (prefix / "bin/l2solver-uninstall").is_file()


@pytest.mark.parametrize("point", ["old-revoked", "new-enabled"])
def test_upgrade_restores_old_capability_after_abrupt_exit(installer, payload, tmp_path, point):
    use_test_capabilities(installer)
    prefix = tmp_path / "prefix"
    installer.install(payload, prefix, True)
    old = (prefix / "bin/l2solver-active-helper").resolve()
    (payload / "l2solver").write_text("new client")
    crash(payload, prefix, "install", point, active=True, test_caps=True)
    installer.recover(prefix)
    assert (prefix / "bin/l2solver-active-helper").resolve() == old
    assert installer.read_capability(old) == b"enabled"
    assert set(installer.read_manifest(prefix)["generations"]) == {old.parent.name}
    installer.uninstall(prefix)


@pytest.mark.parametrize("point", ["transaction-temp", "transaction-temp-written"])
def test_quarantine_retries_after_exit_during_initial_journal_creation(
    installer, payload, damaged_inactive_installation, point,
):
    prefix, old = damaged_inactive_installation
    crash(payload, prefix, "quarantine", point, generation=old.name)

    temporary = prefix / "share/.l2solver-transaction-new"
    assert temporary.is_file()
    assert (temporary.stat().st_size == 0) == (point == "transaction-temp")
    assert not (prefix / "share/.l2solver-transaction").exists()
    installer.quarantine_inactive(prefix, old.name)
    saved = prefix / "share/.l2solver-quarantine" / old.name
    assert (saved / "l2solver").read_text() == "modified old client"
    assert not temporary.exists()
    assert old.name not in installer.read_manifest(prefix)["generations"]
    installer.uninstall(prefix)


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "directory", "wrong_mode"])
def test_quarantine_refuses_untrusted_initial_journal_temporary(
    installer, tmp_path, damaged_inactive_installation, kind,
):
    prefix, old = damaged_inactive_installation
    current = (prefix / "bin/l2solver").resolve()
    temporary = prefix / "share/.l2solver-transaction-new"
    foreign = tmp_path / "foreign"
    foreign.write_text("keep")
    foreign.chmod(0o600)
    if kind == "symlink":
        temporary.symlink_to(foreign)
    elif kind == "hardlink":
        os.link(foreign, temporary)
    elif kind == "directory":
        temporary.mkdir()
    else:
        temporary.write_text("foreign journal")
        temporary.chmod(0o644)

    with pytest.raises(ValueError, match="modified installed file: .*l2solver-transaction-new"):
        installer.quarantine_inactive(prefix, old.name)

    assert os.path.lexists(temporary)
    assert foreign.read_text() == "keep"
    assert old.is_dir()
    assert (prefix / "bin/l2solver").resolve() == current
    assert not (prefix / "share/.l2solver-transaction").exists()


def test_initial_journal_cleanup_refuses_an_invalid_manifest(installer, payload, tmp_path):
    prefix = tmp_path / "prefix"
    installer.install(payload, prefix, False)
    temporary = write_unfinished_journal(prefix)
    manifest = prefix / "share/l2solver/manifest.json"
    manifest.write_text("{}")

    with pytest.raises(ValueError, match="unrecognized installation manifest"):
        installer.recover(prefix)

    assert temporary.read_text() == "unfinished journal"
    assert manifest.read_text() == "{}"


def test_quarantine_after_journal_cleanup_still_rejects_foreign_link(installer, damaged_inactive_installation):
    prefix, old = damaged_inactive_installation
    temporary = write_unfinished_journal(prefix)
    link = prefix / "bin/l2solver"
    link.unlink()
    link.write_text("foreign file")
    original_mode = old.stat().st_mode

    with pytest.raises(ValueError, match="modified installation link"):
        installer.quarantine_inactive(prefix, old.name)

    assert not temporary.exists()
    assert link.read_text() == "foreign file"
    assert old.stat().st_mode == original_mode
    assert not (prefix / "share/.l2solver-transaction").exists()


def test_quarantine_after_journal_cleanup_retries_failed_capability_revocation(
    installer, damaged_inactive_installation, monkeypatch,
):
    prefix, old = damaged_inactive_installation
    current = (prefix / "bin/l2solver").resolve()
    temporary = write_unfinished_journal(prefix)

    def refuse_revocation(_helper):
        raise PermissionError("capability revocation denied")

    with monkeypatch.context() as fault:
        fault.setattr(installer, "disable_capability", refuse_revocation)
        with pytest.raises(PermissionError, match="capability revocation denied"):
            installer.quarantine_inactive(prefix, old.name)

    assert not temporary.exists()
    assert (prefix / "share/.l2solver-transaction").is_file()
    assert old.is_dir() and old.stat().st_mode & 0o777 == 0o700
    assert (prefix / "bin/l2solver").resolve() == current
    installer.quarantine_inactive(prefix, old.name)
    assert (prefix / "share/.l2solver-quarantine" / old.name / "l2solver").read_text() == "modified old client"
    assert installer.read_manifest(prefix) is not None


def test_quarantine_recovers_after_generation_move(installer, payload, damaged_inactive_installation):
    prefix, old = damaged_inactive_installation
    crash(payload, prefix, "quarantine", "quarantine-rename", generation=old.name)
    installer.quarantine_inactive(prefix, old.name)
    saved = prefix / "share/.l2solver-quarantine" / old.name
    assert (saved / "l2solver").read_text() == "modified old client"
    assert old.name not in installer.read_manifest(prefix)["generations"]
    installer.uninstall(prefix)


def test_manifest_with_restrictive_private_mode_remains_usable(installer, payload, tmp_path):
    prefix = tmp_path / "prefix"
    installer.install(payload, prefix, False)
    (prefix / "share/l2solver/manifest.json").chmod(0o400)
    assert installer.read_manifest(prefix) is not None
    installer.uninstall(prefix)


def test_uninstall_unlink_failure_can_be_retried_without_touching_other_files(
    installer, payload, tmp_path, monkeypatch,
):
    prefix = tmp_path / "prefix"
    installer.install(payload, prefix, False)
    foreign = prefix / "bin/unrelated"
    foreign.write_text("keep")
    unlink = Path.unlink

    def deny_one(path, *args, **kwargs):
        if path == prefix / "bin/l2solver-active":
            raise PermissionError("injected unlink failure")
        return unlink(path, *args, **kwargs)

    with monkeypatch.context() as fault:
        fault.setattr(Path, "unlink", deny_one)
        with pytest.raises(PermissionError, match="injected unlink failure"):
            installer.uninstall(prefix)
    assert foreign.read_text() == "keep"
    assert (prefix / "bin/l2solver-uninstall").is_file()
    installer.uninstall(prefix)
    assert foreign.read_text() == "keep"


def test_payload_symlink_swap_is_refused_before_copy(installer, payload, tmp_path, monkeypatch):
    prefix = tmp_path / "prefix"
    source = payload / "l2solver"
    foreign = tmp_path / "foreign"
    foreign.write_text("sensitive data")
    is_symlink = Path.is_symlink
    swapped = False

    def swap_after_check(path):
        nonlocal swapped
        result = is_symlink(path)
        if path == source and not swapped:
            swapped = True
            source.unlink()
            source.symlink_to(foreign)
        return result

    monkeypatch.setattr(Path, "is_symlink", swap_after_check)
    with pytest.raises((ValueError, OSError)):
        installer.install(payload, prefix, False)
    assert swapped
    assert foreign.read_text() == "sensitive data"
    assert not os.path.lexists(prefix / "bin/l2solver")


def test_same_generation_commit_survives_exit_before_journal_cleanup(installer, payload, tmp_path):
    use_test_capabilities(installer)
    prefix = tmp_path / "prefix"
    installer.install(payload, prefix, True)
    helper = (prefix / "bin/l2solver-active-helper").resolve()
    installer.revoke_active(prefix)
    assert installer.read_capability(helper) is None
    crash(payload, prefix, "install", "before-journal-cleanup", active=True, test_caps=True)
    installer.recover(prefix)
    assert installer.read_capability(helper) == b"enabled"
    installer.uninstall(prefix)


def test_payload_directory_swap_cannot_redirect_privileged_copy(installer, payload, tmp_path, monkeypatch):
    prefix = tmp_path / "prefix"
    expected = (payload / "l2solver").read_text()
    substitute = tmp_path / "substitute"
    substitute.mkdir()
    for source in payload.iterdir():
        (substitute / source.name).write_text("foreign bytes")
    moved = payload.with_name("original-payload")
    is_symlink = Path.is_symlink
    swapped = False

    def swap_parent_after_check(path):
        nonlocal swapped
        result = is_symlink(path)
        if path == payload / "l2solver" and not swapped:
            swapped = True
            payload.rename(moved)
            payload.symlink_to(substitute, target_is_directory=True)
        return result

    monkeypatch.setattr(Path, "is_symlink", swap_parent_after_check)
    installer.install(payload, prefix, False)
    assert swapped
    assert (prefix / "bin/l2solver").read_text() == expected
    installer.uninstall(prefix)


def test_revoke_active_is_not_undone_by_pending_upgrade_rollback(installer, payload, tmp_path):
    use_test_capabilities(installer)
    prefix = tmp_path / "prefix"
    installer.install(payload, prefix, False)
    inactive = (prefix / "bin/l2solver").resolve()
    original = inactive.read_bytes()
    (payload / "l2solver").write_text("current client")
    installer.install(payload, prefix, True)
    helper = (prefix / "bin/l2solver-active-helper").resolve()
    (payload / "l2solver").write_text("new client")
    crash(payload, prefix, "install", "new-enabled", active=True, test_caps=True)
    inactive.write_text("damaged inactive executable")
    installer.revoke_active(prefix)
    inactive.write_bytes(original)
    installer.recover(prefix)
    assert installer.read_capability(helper) is None
    installer.uninstall(prefix)


def test_new_helper_stays_private_until_pointer_switch(installer, payload, tmp_path):
    use_test_capabilities(installer)
    prefix = tmp_path / "prefix"
    installer.install(payload, prefix, True)
    (payload / "l2solver").write_text("new client")
    crash(payload, prefix, "install", "before-pointer-switch", active=True, test_caps=True)
    pending = json.loads((prefix / "share/.l2solver-transaction").read_text())
    selected = prefix / "share/l2solver" / pending["selected"]
    assert installer.read_capability(selected / "l2solver-active-helper") == b"enabled"
    assert selected.stat().st_mode & 0o777 == 0o700
    installer.recover(prefix)
    assert not selected.exists()
    installer.uninstall(prefix)


def test_uninstaller_retries_last_unlink_after_journal_cleanup(installer, payload, tmp_path, monkeypatch):
    prefix = tmp_path / "prefix"
    installer.install(payload, prefix, False)
    uninstaller = prefix / "bin/l2solver-uninstall"
    unlink = Path.unlink

    def deny_final_unlink(path, *args, **kwargs):
        if path == uninstaller and not path.is_symlink():
            raise PermissionError("final uninstaller unlink denied")
        return unlink(path, *args, **kwargs)

    with monkeypatch.context() as fault:
        fault.setattr(Path, "unlink", deny_final_unlink)
        with pytest.raises(PermissionError, match="final uninstaller unlink denied"):
            installer.uninstall(prefix)
    assert uninstaller.is_file()
    assert not (prefix / "share/l2solver").exists()
    assert not (prefix / "share/.l2solver-transaction").exists()
    loader = importlib.machinery.SourceFileLoader("final_uninstaller", str(uninstaller))
    spec = importlib.util.spec_from_loader("final_uninstaller", loader)
    last_uninstaller = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(last_uninstaller)
    last_uninstaller.uninstall(prefix)
    assert not os.path.lexists(uninstaller)


def test_exit_after_last_unlink_leaves_no_transaction_to_block_reinstall(installer, payload, tmp_path):
    prefix = tmp_path / "prefix"
    installer.install(payload, prefix, False)
    crash(payload, prefix, "uninstall", "bin/l2solver-uninstall")
    assert not os.path.lexists(prefix / "bin/l2solver-uninstall")
    assert not (prefix / "share/.l2solver-transaction").exists()
    installer.install(payload, prefix, False)
    installer.uninstall(prefix)


def test_install_requires_explicit_uninstall_retry_after_interrupted_removal(installer, payload, tmp_path):
    prefix = tmp_path / "prefix"
    installer.install(payload, prefix, False)
    old_helper = (prefix / "bin/l2solver-active-helper").resolve()
    crash(payload, prefix, "uninstall", "bin/l2solver")
    with pytest.raises(ValueError, match="--uninstall"):
        installer.install(payload, prefix, False)
    assert old_helper.is_file()
    assert (prefix / "bin/l2solver-uninstall").is_file()
    installer.uninstall(prefix)
