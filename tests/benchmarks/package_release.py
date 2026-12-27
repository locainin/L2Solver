"""The Linux release packager writes stable, verifiable artifacts."""

import hashlib
import json
import platform
import runpy
import shutil
import subprocess
import tarfile
import zlib
from pathlib import Path

import pytest

from benchmarks import package_release as packager
from benchmarks.package_release import ARCHIVE_NAME, package_release

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_METADATA = {
    "source_commit": "a" * 40,
    "source_tree": "b" * 40,
    "rustc_version": "rustc 1.99.1 (sample)",
    "cargo_version": "cargo 1.99.1 (sample)",
}


def create_inputs(directory):
    for name, mode in (("l2solver", 0o755), ("l2solver-active", 0o755), ("l2solver-active-helper", 0o750), ("l2-capture-helper", 0o755)):
        path = directory / name
        path.write_bytes(b"#!/bin/sh\nexit 0\n")
        path.chmod(mode)
    lockfile = directory / "Cargo.lock"
    lockfile.write_bytes(b"version = 4\n")
    return directory / "l2solver", lockfile


def build_artifacts(target):
    binary, _ = create_inputs(target)
    paths = [binary, binary.with_name("l2solver-active"), binary.with_name("l2solver-active-helper"), binary.with_name("l2-capture-helper")]
    return {path.name: (path, hashlib.sha256(path.read_bytes()).hexdigest()) for path in paths}


def run_package(binary, lockfile, output, **overrides):
    return package_release(binary, lockfile, output, **{**DEFAULT_METADATA, **overrides})


def setup_cli_env(tmp_path, monkeypatch, metadata=None, build_fn=build_artifacts):
    (tmp_path / "Cargo.lock").write_text("version = 4\n")
    monkeypatch.setattr(packager, "ROOT", tmp_path)
    meta = DEFAULT_METADATA if metadata is None else metadata
    monkeypatch.setattr(packager, "_release_metadata", meta if callable(meta) else (lambda: meta))
    monkeypatch.setattr(packager, "_build_candidate", build_fn, raising=False)


def test_package_contents(tmp_path):
    binary, lockfile = create_inputs(tmp_path)
    archive, checksum = run_package(binary, lockfile, tmp_path / "dist")

    assert archive.name == ARCHIVE_NAME
    archive_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    assert checksum.read_text(encoding="ascii") == f"{archive_digest}  {archive.name}\n"

    active = binary.with_name("l2solver-active")
    helper = binary.with_name("l2solver-active-helper")
    capture = binary.with_name("l2-capture-helper")
    with tarfile.open(archive, "r:gz") as package:
        assert package.getnames() == [
            "l2solver", "l2solver-active", "l2solver-active-helper", "l2-capture-helper", "PROVENANCE.json",
            "NOTICE-JEMALLOC",
        ]
        for path, mode in ((binary, 0o755), (active, 0o755), (helper, 0o750), (capture, 0o755)):
            info = package.getmember(path.name)
            assert info.mode == mode and info.mtime == 0
            if path in (helper, capture):
                assert info.pax_headers == {}
            assert package.extractfile(info).read() == path.read_bytes()
        provenance = json.load(package.extractfile("PROVENANCE.json"))
        info = package.getmember("NOTICE-JEMALLOC")
        assert info.mode == 0o644 and info.mtime == 0
        assert package.extractfile(info).read() == (ROOT / "NOTICE-JEMALLOC").read_bytes()

    build_recipe = (
        "cargo build --locked --release --package l2-cli --package l2-active-cli "
        "--package l2-active-linux --package l2-helper --no-default-features "
        "--features l2-cli/workbench,l2-cli/image-analysis,l2-cli/live,l2-cli/playbook,l2-cli/daemon "
        "--bin l2solver --bin l2solver-active "
        "--bin l2solver-active-helper --bin l2-capture-helper --target x86_64-unknown-linux-gnu"
    )
    assert provenance == {
        "schema_version": 5,
        "source_commit": "a" * 40,
        "source_tree": "b" * 40,
        "toolchain": {"rustc": "rustc 1.99.1 (sample)", "cargo": "cargo 1.99.1 (sample)"},
        "packager": {"python": platform.python_version(), "zlib": zlib.ZLIB_VERSION},
        "target": "x86_64-unknown-linux-gnu",
        "dependency_lock": {"path": "Cargo.lock", "sha256": hashlib.sha256(lockfile.read_bytes()).hexdigest()},
        "build": {"command": build_recipe, "command_kind": "rebuild_recipe", "source_binding": "unverified"},
        "binary": {"name": "l2solver", "bytes": binary.stat().st_size, "sha256": hashlib.sha256(binary.read_bytes()).hexdigest()},
        "active_binary": {"name": "l2solver-active", "bytes": active.stat().st_size, "sha256": hashlib.sha256(active.read_bytes()).hexdigest()},
        "capture_helper": {
            "name": "l2-capture-helper",
            "bytes": capture.stat().st_size,
            "sha256": hashlib.sha256(capture.read_bytes()).hexdigest(),
        },
        "active_helper": {
            "name": "l2solver-active-helper",
            "bytes": helper.stat().st_size,
            "sha256": hashlib.sha256(helper.read_bytes()).hexdigest(),
            "required_capability": "cap_net_raw",
        },
    }


def test_package_minimal_checkout(tmp_path):
    source = tmp_path / "source"
    (source / "benchmarks").mkdir(parents=True)
    # Load the packager from a tree containing only its required metadata
    shutil.copyfile(packager.__file__, source / "benchmarks/package_release.py")
    shutil.copyfile(packager.NOTICE_PATH, source / "NOTICE-JEMALLOC")
    isolated = runpy.run_path(str(source / "benchmarks/package_release.py"))
    binary, lockfile = create_inputs(tmp_path)

    archive, _ = isolated["package_release"](binary, lockfile, tmp_path / "dist", **DEFAULT_METADATA)
    assert not (source / "docs").exists()
    with tarfile.open(archive, "r:gz") as package:
        assert set(package.getnames()) == {
            "l2solver", "l2solver-active", "l2solver-active-helper", "l2-capture-helper",
            "PROVENANCE.json", "NOTICE-JEMALLOC",
        }


def test_package_archive_is_byte_for_byte_repeatable(tmp_path):
    binary, lockfile = create_inputs(tmp_path)
    first, _ = run_package(binary, lockfile, tmp_path / "first", source_commit="b" * 40, source_tree="c" * 40)
    second, _ = run_package(binary, lockfile, tmp_path / "second", source_commit="b" * 40, source_tree="c" * 40)
    assert first.read_bytes() == second.read_bytes()


def test_package_rejects_wrong_build_record(tmp_path):
    binary, lockfile = create_inputs(tmp_path)
    record = {
        **DEFAULT_METADATA,
        "lock_sha256": hashlib.sha256(lockfile.read_bytes()).hexdigest(),
        "artifacts": dict.fromkeys(("l2solver", "l2solver-active", "l2solver-active-helper", "l2-capture-helper"), "0" * 64),
    }
    with pytest.raises(ValueError, match="build"):
        run_package(binary, lockfile, tmp_path / "dist", build_record=record)
    assert not (tmp_path / "dist").exists()


def test_package_refuses_existing_output_and_symlinked_binary(tmp_path):
    binary, lockfile = create_inputs(tmp_path)
    output = tmp_path / "existing"
    output.mkdir()
    sentinel = output / "keep.txt"
    sentinel.write_text("keep", encoding="utf-8")

    with pytest.raises(FileExistsError):
        run_package(binary, lockfile, output)
    assert sentinel.read_text(encoding="utf-8") == "keep"

    link = tmp_path / "linked-binary"
    link.symlink_to(binary)
    with pytest.raises(ValueError, match="regular executable file"):
        run_package(link, lockfile, tmp_path / "linked-output")


@pytest.mark.parametrize("target_name", ["l2solver", "l2solver-active", "l2solver-active-helper", "l2-capture-helper"])
def test_package_removes_partial_artifact_when_input_changes_during_write(tmp_path, monkeypatch, target_name):
    binary, lockfile = create_inputs(tmp_path)
    output = tmp_path / "dist"
    write_archive = packager._write_archive

    def write_then_change(*args):
        write_archive(*args)
        chosen = binary.with_name(target_name)
        chosen.write_bytes(b"changed after archiving")
        if target_name == "l2solver":
            chosen.chmod(0o755)

    monkeypatch.setattr(packager, "_write_archive", write_then_change)
    with pytest.raises(ValueError, match="inputs changed"):
        run_package(binary, lockfile, output)
    assert binary.with_name(target_name).read_bytes() == b"changed after archiving"
    assert not output.exists()


@pytest.mark.parametrize("binary_name", ["l2solver-active", "l2solver-active-helper", "l2-capture-helper"])
@pytest.mark.parametrize("kind", ["missing", "symlink", "not_executable"])
def test_package_requires_regular_executable_companion_binaries(tmp_path, binary_name, kind):
    binary, lockfile = create_inputs(tmp_path)
    target = binary.with_name(binary_name)
    target.unlink()
    if kind == "symlink":
        target.symlink_to(binary)
    elif kind == "not_executable":
        target.write_bytes(b"non-executable")
    output = tmp_path / "dist"
    with pytest.raises(FileNotFoundError if kind == "missing" else ValueError):
        run_package(binary, lockfile, output)
    assert not output.exists()


@pytest.mark.parametrize("stage", ["build", "archive"])
def test_cli_refuses_changed_source(tmp_path, monkeypatch, stage):
    changed = {**DEFAULT_METADATA, "source_tree": "c" * 40}
    states = iter([DEFAULT_METADATA, changed] if stage == "build" else [DEFAULT_METADATA, DEFAULT_METADATA, changed])
    setup_cli_env(tmp_path, monkeypatch, metadata=lambda: next(states))
    output = tmp_path / "dist"
    assert packager.main(["--output-directory", str(output)]) != 0
    assert not output.exists()


def test_cli_packages_observed_private_build(tmp_path, monkeypatch):
    observed = []

    def build(target):
        observed.append(target.stat().st_mode & 0o777)
        return build_artifacts(target)

    setup_cli_env(tmp_path, monkeypatch, build_fn=build)
    output = tmp_path / "dist"
    assert packager.main(["--output-directory", str(output)]) == 0
    assert observed == [0o700]
    with tarfile.open(output / ARCHIVE_NAME, "r:gz") as package:
        provenance = json.load(package.extractfile("PROVENANCE.json"))
    assert provenance["source_commit"] == DEFAULT_METADATA["source_commit"]
    assert provenance["build"]["command_kind"] == "observed"
    assert provenance["build"]["source_binding"] == "verified"


def test_cli_rejects_changed_build_artifact(tmp_path, monkeypatch):
    def build_and_tamper(target):
        artifacts = build_artifacts(target)
        artifacts["l2solver"][0].write_text("changed after Cargo reported the artifact")
        return artifacts

    setup_cli_env(tmp_path, monkeypatch, build_fn=build_and_tamper)
    output = tmp_path / "dist"
    assert packager.main(["--output-directory", str(output)]) != 0
    assert not output.exists()


@pytest.mark.parametrize("case", ["existing-output", "root"])
def test_cli_stops_before_build_on_existing_output_or_root(tmp_path, monkeypatch, case):
    output = tmp_path / "dist"
    if case == "existing-output":
        output.mkdir()
    else:
        monkeypatch.setattr(packager.os, "geteuid", lambda: 0)
    setup_cli_env(tmp_path, monkeypatch, build_fn=lambda _: pytest.fail("build started"))
    assert packager.main(["--output-directory", str(output)]) != 0


def setup_cargo_fixture(tmp_path, monkeypatch, case="complete"):
    source = tmp_path / "source"
    (source / "src/bin").mkdir(parents=True)
    (source / "Cargo.toml").write_text('[package]\nname = "fixture"\nversion = "0.1.0"\nedition = "2021"\n')
    names = ("l2solver", "l2solver-active", "l2solver-active-helper", "l2-capture-helper")
    for name in names[:-1] if case == "missing" else names:
        text = "invalid rust" if case == "compile-error" and name == names[0] else f'fn main() {{ println!("{name}"); }}\n'
        (source / "src/bin" / f"{name}.rs").write_text(text)
    if case != "wrong-features":
        with (source / "Cargo.toml").open("a") as manifest:
            manifest.write("[features]\nworkbench=[]\nimage-analysis=[]\nlive=[]\nplaybook=[]\ndaemon=[]\n")
    monkeypatch.setattr(packager, "ROOT", source)
    monkeypatch.setattr(packager, "OBSERVED_BUILD_COMMAND", (
        "cargo", "build", "--offline", "--bins", "--all-features", "--message-format=json-render-diagnostics",
    ))
    return names


@pytest.mark.parametrize("case", ["complete", "missing", "compile-error", "wrong-features"])
def test_private_cargo_build_artifacts(tmp_path, monkeypatch, case):
    names = setup_cargo_fixture(tmp_path, monkeypatch, case)
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    foreign_build = tmp_path / "shared-build"
    monkeypatch.setenv("CARGO_BUILD_BUILD_DIR", str(foreign_build))
    monkeypatch.setenv("CARGO_BUILD_TARGET_DIR", str(tmp_path / "shared-target"))
    if case != "complete":
        expected = {"missing": "complete executable set", "compile-error": "locked release build failed",
                    "wrong-features": "CLI features"}[case]
        with pytest.raises(ValueError, match=expected):
            packager._build_candidate(target)
    else:
        artifacts = packager._build_candidate(target)
        assert set(artifacts) == set(names)
        for name, (path, digest) in artifacts.items():
            assert path.is_relative_to(target)
            assert digest == hashlib.sha256(path.read_bytes()).hexdigest()
            assert subprocess.check_output([str(path)], text=True).strip() == name
    assert not foreign_build.exists() and not (tmp_path / "shared-target").exists()


def test_release_metadata_records_clean_commit_and_tree_and_rejects_untracked_source(tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "main.rs").write_text("fn main() {}\n")
    subprocess.run(["git", "add", "main.rs"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture"],
        cwd=tmp_path, check=True,
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(packager, "ROOT", tmp_path)
    metadata = packager._release_metadata()
    assert metadata["source_commit"] == subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    assert metadata["source_tree"] == subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True).strip()
    (tmp_path / "extra.rs").write_text("fn extra() {}\n")
    with pytest.raises(ValueError, match="clean working tree"):
        packager._release_metadata()


def test_release_metadata_rejects_a_different_working_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(packager, "ROOT", tmp_path / "expected-checkout")
    with pytest.raises(ValueError, match="repository root"):
        packager._release_metadata()


@pytest.mark.parametrize("source_tree", ["", "abc", "A" * 40, "a" * 39, "a" * 64])
def test_package_requires_full_lowercase_source_tree_identity(tmp_path, source_tree):
    binary, lockfile = create_inputs(tmp_path)
    with pytest.raises(ValueError, match="source tree"):
        run_package(binary, lockfile, tmp_path / "dist", source_tree=source_tree)


@pytest.mark.parametrize("kind,expected_exc,pattern", [
    ("missing", FileNotFoundError, None),
    ("symlink", ValueError, None),
    ("empty", ValueError, "notices must contain"),
    ("oversized", ValueError, "notices must contain"),
])
def test_package_rejects_invalid_allocator_notices(tmp_path, monkeypatch, kind, expected_exc, pattern):
    binary, lockfile = create_inputs(tmp_path)
    notices = tmp_path / "allocator-notices"
    if kind == "symlink":
        notices.symlink_to(lockfile)
    elif kind == "empty":
        notices.write_bytes(b"")
    elif kind == "oversized":
        notices.write_bytes(b"x" * (64 * 1024 + 1))
    monkeypatch.setattr(packager, "NOTICE_PATH", notices)
    output = tmp_path / "dist"
    with pytest.raises(expected_exc, match=pattern):
        run_package(binary, lockfile, output)
    assert not output.exists()


def test_ci_rebuilds_workspace_in_private_target(tmp_path, monkeypatch):
    setup_cargo_fixture(tmp_path, monkeypatch)
    cache = tmp_path / "release-deps"
    monkeypatch.setenv("L2_CI_RELEASE_DEPS", str(cache))
    monkeypatch.setenv("GITHUB_REF_TYPE", "branch")
    target = tmp_path / "fresh"
    artifacts = packager._build_candidate(target)
    assert (cache / "debug/deps").is_dir()
    assert all(path.is_relative_to(target) for path, _ in artifacts.values())

    # An unpruned cache contains project binaries and cannot certify a later checkout
    with pytest.raises(ValueError, match="cached workspace"):
        packager._build_candidate(tmp_path / "stale")
    monkeypatch.setenv("GITHUB_REF_TYPE", "tag")
    clean = tmp_path / "tag"
    tag_artifacts = packager._build_candidate(clean)
    assert (clean / "debug/deps").is_dir()
    assert all(path.read_bytes() == artifacts[name][0].read_bytes() for name, (path, _) in tag_artifacts.items())
