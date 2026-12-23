"""Shared fixtures for installer and CI script tests."""

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PUBLISHER = ROOT / "scripts/system_install.py"

# This standalone child changes sys.path when launched in an isolated namespace
collect_ignore = ["namespace_install.py"]


def load_script(name, relative_path):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeCapabilities:
    """In-memory file-capability tracker for installer tests."""

    def __init__(self, installer, monkeypatch):
        self.caps = {}
        self.ops = []
        monkeypatch.setattr(installer, "read_capability", self.read)
        monkeypatch.setattr(installer, "enable_capability", self.enable)
        monkeypatch.setattr(installer, "disable_capability", self.disable)

    def read(self, helper):
        return self.caps.get(helper)

    def enable(self, helper):
        self.ops.append(("enable", helper))
        self.caps[helper] = b"enabled"

    def disable(self, helper):
        assert helper.is_file()
        self.ops.append(("disable", helper))
        self.caps.pop(helper, None)

    @property
    def enabled(self):
        return [helper for op, helper in self.ops if op == "enable"]

    @property
    def revoked(self):
        return [helper for op, helper in self.ops if op == "disable"]


@pytest.fixture
def script_loader():
    return load_script


@pytest.fixture
def installer():
    return load_script("system_install", "scripts/system_install.py")


@pytest.fixture
def payload(tmp_path):
    source = tmp_path / "payload"
    source.mkdir()
    for name in ("l2solver", "l2solver-active", "l2solver-active-helper"):
        (source / name).write_text("#!/bin/sh\nprintf 'installed fixture\\n'\n")
        (source / name).chmod(0o755)
    for name in ("bash", "zsh", "fish", "NOTICE-JEMALLOC", "receipt.json"):
        (source / name).write_text("{}" if name == "receipt.json" else name)
    return source


@pytest.fixture
def fake_capabilities(installer, monkeypatch):
    return FakeCapabilities(installer, monkeypatch)


@pytest.fixture
def install_version(installer, payload):
    def _install(prefix, version, *, active=False):
        (payload / "receipt.json").write_text(f'{{"version": "{version}"}}\n')
        installer.install(payload, prefix, active)
        return (prefix / "bin/l2solver").resolve().parent

    return _install


@pytest.fixture
def legacy_installation(installer, payload):
    def _build(prefix, *, with_docs=True):
        # Recreate prior schema-1 layouts and file modes without relying on Git history
        docs = ("README.md", "install.md") if with_docs else ()
        names = (
            "l2solver", "l2solver-active", "l2solver-active-helper", "l2solver-uninstall",
            "bash", "zsh", "fish", *docs, "NOTICE-JEMALLOC.txt", "receipt.json",
        )
        base = prefix / "share/l2solver"
        directory = base / "legacy-fixture"
        directory.mkdir(parents=True)
        hashes = {}
        for name in names:
            if name == "l2solver-uninstall":
                contents = b"#!/bin/sh\nexit 0\n"
            elif name in ("README.md", "install.md"):
                contents = name.encode()
            elif name == "NOTICE-JEMALLOC.txt":
                contents = (payload / "NOTICE-JEMALLOC").read_bytes()
            else:
                contents = (payload / name).read_bytes()
            entry = directory / name
            entry.write_bytes(contents)
            entry.chmod(0o755 if name in (*installer.BINARIES, "l2solver-uninstall") else 0o644)
            hashes[name] = hashlib.sha256(contents).hexdigest()
        generation = hashlib.sha256(json.dumps([hashes, False], sort_keys=True).encode()).hexdigest()
        directory.rename(base / generation)
        directory = base / generation
        destinations = installer.links(prefix)
        for relative, target in destinations.items():
            link = prefix / relative
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target)
        (base / "current").symlink_to(generation)
        manifest = base / "manifest.json"
        manifest.write_text(json.dumps({"schema": 1, "links": destinations, "generations": {generation: hashes}}))
        manifest.chmod(0o600)
        return directory

    return _build


@pytest.fixture
def install_legacy_completion(installer, payload, monkeypatch):
    def _install(prefix, directory, zsh_directory=None):
        selected = {
            "bash": directory,
            "zsh": zsh_directory or "share/zsh/site-functions",
            "fish": "share/fish/vendor_completions.d",
        }
        validate = installer.completion_directory

        def accept_legacy(value, *args, **kwargs):
            if value in (directory, zsh_directory):
                return value
            return validate(value, *args, **kwargs)

        # Build the manifest layout produced by older publishers
        with monkeypatch.context() as legacy:
            legacy.setattr(installer, "completion_directory", accept_legacy)
            installer.install(payload, prefix, False, completion_dirs=selected)

    return _install
