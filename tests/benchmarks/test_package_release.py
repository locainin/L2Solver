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


def create_inputs(directory):
    binary = directory / "l2solver"
    binary.write_bytes(b"#!/bin/sh\nexit 0\n")
    binary.chmod(0o755)
    active = directory / "l2solver-active"
    active.write_bytes(b"#!/bin/sh\nexit 0\n")
    active.chmod(0o755)
    helper = directory / "l2solver-active-helper"
    helper.write_bytes(b"#!/bin/sh\nexit 0\n")
    helper.chmod(0o750)
    lockfile = directory / "Cargo.lock"
    lockfile.write_bytes(b"version = 4\n")
    return binary, lockfile


def test_package_contents(tmp_path):
    binary, lockfile = create_inputs(tmp_path)
    output = tmp_path / "dist"

    archive, checksum = package_release(
        binary,
        lockfile,
        output,
        source_commit="a" * 40,
        source_tree="b" * 40,
        rustc_version="rustc 1.99.1 (sample)",
        cargo_version="cargo 1.99.1 (sample)",
    )

    assert archive.name == ARCHIVE_NAME
    archive_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    assert checksum.read_text(encoding="ascii") == f"{archive_digest}  {archive.name}\n"

    with tarfile.open(archive, "r:gz") as package:
        assert package.getnames() == [
            "l2solver", "l2solver-active", "l2solver-active-helper", "PROVENANCE.json",
            "NOTICE-JEMALLOC.txt", "RUNTIME-LINUX.txt",
        ]
        binary_info = package.getmember("l2solver")
        assert binary_info.mode == 0o755
        assert binary_info.mtime == 0
        packaged_binary = package.extractfile(binary_info)
        assert packaged_binary is not None
        assert packaged_binary.read() == binary.read_bytes()

        active = binary.with_name("l2solver-active")
        active_info = package.getmember(active.name)
        assert active_info.mode == 0o755
        assert package.extractfile(active_info).read() == active.read_bytes()

        helper = binary.with_name("l2solver-active-helper")
        helper_info = package.getmember(helper.name)
        assert helper_info.mode == 0o750
        assert helper_info.mtime == 0
        assert helper_info.pax_headers == {}
        packaged_helper = package.extractfile(helper_info)
        assert packaged_helper is not None
        assert packaged_helper.read() == helper.read_bytes()
        provenance_file = package.extractfile("PROVENANCE.json")
        assert provenance_file is not None
        provenance = json.load(provenance_file)

        notice_info = package.getmember("NOTICE-JEMALLOC.txt")
        assert notice_info.mode == 0o644
        assert notice_info.mtime == 0
        notices = package.extractfile(notice_info)
        assert notices is not None
        assert notices.read() == (
            Path(__file__).resolve().parents[2] / "NOTICE-JEMALLOC.txt"
        ).read_bytes()
        runtime = package.extractfile("RUNTIME-LINUX.txt")
        assert runtime is not None
        assert runtime.read() == (
            Path(__file__).resolve().parents[2] / "RUNTIME-LINUX.txt"
        ).read_bytes()

    build_recipe = (
        "cargo build --locked --release --package l2-cli --package l2-active-cli "
        "--package l2-active-linux --features l2-cli/live --bin l2solver --bin l2solver-active "
        "--bin l2solver-active-helper --target x86_64-unknown-linux-gnu"
    )

    assert provenance == {
        "schema_version": 4,
        "source_commit": "a" * 40,
        "source_tree": "b" * 40,
        "toolchain": {
            "rustc": "rustc 1.99.1 (sample)",
            "cargo": "cargo 1.99.1 (sample)",
        },
        "packager": {
            "python": platform.python_version(),
            "zlib": zlib.ZLIB_VERSION,
        },
        "target": "x86_64-unknown-linux-gnu",
        "dependency_lock": {
            "path": "Cargo.lock",
            "sha256": hashlib.sha256(lockfile.read_bytes()).hexdigest(),
        },
        "build": {
            "command": build_recipe,
            "command_kind": "rebuild_recipe",
            "source_binding": "unverified",
        },
        "binary": {
            "name": "l2solver",
            "bytes": binary.stat().st_size,
            "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        },
        "active_binary": {
            "name": "l2solver-active",
            "bytes": active.stat().st_size,
            "sha256": hashlib.sha256(active.read_bytes()).hexdigest(),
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
    shutil.copyfile(packager.NOTICE_PATH, source / "NOTICE-JEMALLOC.txt")
    shutil.copyfile(packager.RUNTIME_PATH, source / "RUNTIME-LINUX.txt")
    isolated_packager = runpy.run_path(str(source / "benchmarks/package_release.py"))
    binary, lockfile = create_inputs(tmp_path)

    archive, _ = isolated_packager["package_release"](
        binary, lockfile, tmp_path / "dist", source_commit="a" * 40,
        source_tree="b" * 40, rustc_version="rustc sample", cargo_version="cargo sample",
    )

    assert not (source / "docs").exists()
    with tarfile.open(archive, "r:gz") as package:
        assert set(package.getnames()) == {
            "l2solver", "l2solver-active", "l2solver-active-helper",
            "PROVENANCE.json", "NOTICE-JEMALLOC.txt", "RUNTIME-LINUX.txt",
        }


def test_package_archive_is_byte_for_byte_repeatable(tmp_path):
    binary, lockfile = create_inputs(tmp_path)
    metadata = {
        "source_commit": "b" * 40,
        "source_tree": "c" * 40,
        "rustc_version": "rustc 1.99.1 (sample)",
        "cargo_version": "cargo 1.99.1 (sample)",
    }

    first, _ = package_release(binary, lockfile, tmp_path / "first", **metadata)
    second, _ = package_release(binary, lockfile, tmp_path / "second", **metadata)

    assert first.read_bytes() == second.read_bytes()


def test_package_rejects_wrong_build_record(tmp_path):
    binary, lockfile = create_inputs(tmp_path)
    metadata = {"source_commit": "b" * 40, "source_tree": "c" * 40,
                "rustc_version": "rustc", "cargo_version": "cargo"}
    record = {**metadata, "lock_sha256": hashlib.sha256(lockfile.read_bytes()).hexdigest(),
              "artifacts": {name: "0" * 64 for name in ("l2solver", "l2solver-active", "l2solver-active-helper")}}
    with pytest.raises(ValueError, match="build"):
        package_release(binary, lockfile, tmp_path / "dist", build_record=record, **metadata)
    assert not (tmp_path / "dist").exists()


def test_package_refuses_existing_output_and_symlinked_binary(tmp_path):
    binary, lockfile = create_inputs(tmp_path)
    output = tmp_path / "existing"
    output.mkdir()
    sentinel = output / "keep.txt"
    sentinel.write_text("keep", encoding="utf-8")

    with pytest.raises(FileExistsError):
        package_release(
            binary,
            lockfile,
            output,
            source_commit="c" * 40,
            source_tree="b" * 40,
            rustc_version="rustc sample",
            cargo_version="cargo sample",
        )
    assert sentinel.read_text(encoding="utf-8") == "keep"

    link = tmp_path / "linked-binary"
    link.symlink_to(binary)
    with pytest.raises(ValueError, match="regular executable file"):
        package_release(
            link,
            lockfile,
            tmp_path / "linked-output",
            source_commit="c" * 40,
            source_tree="b" * 40,
            rustc_version="rustc sample",
            cargo_version="cargo sample",
        )


def test_package_removes_partial_artifact_when_input_changes_during_write(
    tmp_path, monkeypatch
):
    binary, lockfile = create_inputs(tmp_path)
    output = tmp_path / "changed-input"
    write_archive = packager._write_archive

    def write_then_change_binary(source, active, helper, provenance, archive):
        write_archive(source, active, helper, provenance, archive)
        source.write_bytes(b"changed after archiving")
        source.chmod(0o755)

    monkeypatch.setattr(packager, "_write_archive", write_then_change_binary)
    with pytest.raises(ValueError, match="inputs changed"):
        package_release(
            binary,
            lockfile,
            output,
            source_commit="d" * 40,
            source_tree="b" * 40,
            rustc_version="rustc sample",
            cargo_version="cargo sample",
        )

    assert not output.exists()


@pytest.mark.parametrize("kind", ["missing", "symlink", "not_executable"])
def test_package_requires_a_regular_executable_active_helper(tmp_path, kind):
    binary, lockfile = create_inputs(tmp_path)
    helper = binary.with_name("l2solver-active-helper")
    helper.unlink()
    if kind == "symlink":
        helper.symlink_to(binary)
    elif kind == "not_executable":
        helper.write_bytes(b"helper")
    output = tmp_path / "dist"
    expected = FileNotFoundError if kind == "missing" else ValueError
    with pytest.raises(expected):
        package_release(binary, lockfile, output, source_commit="a" * 40, source_tree="b" * 40,
                        rustc_version="rustc sample", cargo_version="cargo sample")
    assert not output.exists()


def test_package_refuses_helper_changes_during_write(tmp_path, monkeypatch):
    binary, lockfile = create_inputs(tmp_path)
    helper = binary.with_name("l2solver-active-helper")
    write_archive = packager._write_archive

    def write_then_change_helper(source, active, active_helper, provenance, archive):
        write_archive(source, active, active_helper, provenance, archive)
        active_helper.write_bytes(b"changed helper")

    monkeypatch.setattr(packager, "_write_archive", write_then_change_helper)
    output = tmp_path / "dist"
    with pytest.raises(ValueError, match="inputs changed"):
        package_release(binary, lockfile, output, source_commit="a" * 40, source_tree="b" * 40,
                        rustc_version="rustc sample", cargo_version="cargo sample")
    assert helper.read_bytes() == b"changed helper"
    assert not output.exists()


@pytest.mark.parametrize("kind", ["missing", "symlink", "not_executable"])
def test_package_requires_a_regular_executable_active_binary(tmp_path, kind):
    binary, lockfile = create_inputs(tmp_path)
    active = binary.with_name("l2solver-active")
    active.unlink()
    if kind == "symlink":
        active.symlink_to(binary)
    elif kind == "not_executable":
        active.write_bytes(b"active")
    with pytest.raises(FileNotFoundError if kind == "missing" else ValueError):
        package_release(binary, lockfile, tmp_path / "dist", source_commit="a" * 40,
                        source_tree="b" * 40, rustc_version="rustc sample", cargo_version="cargo sample")
    assert not (tmp_path / "dist").exists()


def test_package_refuses_active_binary_changes_during_write(tmp_path, monkeypatch):
    binary, lockfile = create_inputs(tmp_path)
    write_archive = packager._write_archive

    def write_then_change_active(source, active, helper, provenance, archive):
        write_archive(source, active, helper, provenance, archive)
        active.write_bytes(b"changed active binary")

    monkeypatch.setattr(packager, "_write_archive", write_then_change_active)
    with pytest.raises(ValueError, match="inputs changed"):
        package_release(binary, lockfile, tmp_path / "dist", source_commit="a" * 40,
                        source_tree="b" * 40, rustc_version="rustc sample", cargo_version="cargo sample")
    assert not (tmp_path / "dist").exists()


@pytest.mark.parametrize("stage", ["build", "archive"])
def test_cli_refuses_changed_source(tmp_path, monkeypatch, stage):
    create_inputs(tmp_path)
    before = {"source_commit": "a" * 40, "source_tree": "b" * 40, "rustc_version": "rustc", "cargo_version": "cargo"}
    changed = {**before, "source_tree": "c" * 40}
    states = iter([before, changed] if stage == "build" else [before, before, changed])
    monkeypatch.setattr(packager, "ROOT", tmp_path)
    monkeypatch.setattr(packager, "_release_metadata", lambda: next(states))

    def build(target):
        binary, _ = create_inputs(target)
        paths = [binary, binary.with_name("l2solver-active"), binary.with_name("l2solver-active-helper")]
        return {path.name: (path, hashlib.sha256(path.read_bytes()).hexdigest()) for path in paths}

    monkeypatch.setattr(packager, "_build_candidate", build, raising=False)
    output = tmp_path / "dist"
    result = packager.main(["--output-directory", str(output)])
    assert result != 0
    assert not output.exists()


def test_cli_packages_observed_private_build(tmp_path, monkeypatch):
    metadata = {"source_commit": "a" * 40, "source_tree": "b" * 40,
                "rustc_version": "rustc", "cargo_version": "cargo"}
    (tmp_path / "Cargo.lock").write_text("version = 4\n")
    monkeypatch.setattr(packager, "ROOT", tmp_path)
    monkeypatch.setattr(packager, "_release_metadata", lambda: metadata)
    observed = []

    def build(target):
        observed.append(target.stat().st_mode & 0o777)
        binary, _ = create_inputs(target)
        paths = [binary, binary.with_name("l2solver-active"), binary.with_name("l2solver-active-helper")]
        return {path.name: (path, hashlib.sha256(path.read_bytes()).hexdigest()) for path in paths}

    monkeypatch.setattr(packager, "_build_candidate", build, raising=False)
    output = tmp_path / "dist"
    assert packager.main(["--output-directory", str(output)]) == 0
    assert observed == [0o700]
    with tarfile.open(output / ARCHIVE_NAME, "r:gz") as package:
        provenance = json.load(package.extractfile("PROVENANCE.json"))
    assert provenance["source_commit"] == metadata["source_commit"]
    assert provenance["build"]["command_kind"] == "observed"
    assert provenance["build"]["source_binding"] == "verified"


def test_cli_rejects_changed_build_artifact(tmp_path, monkeypatch):
    metadata = {"source_commit": "a" * 40, "source_tree": "b" * 40,
                "rustc_version": "rustc", "cargo_version": "cargo"}
    (tmp_path / "Cargo.lock").write_text("version = 4\n")
    monkeypatch.setattr(packager, "ROOT", tmp_path)
    monkeypatch.setattr(packager, "_release_metadata", lambda: metadata)

    def build(target):
        binary, _ = create_inputs(target)
        paths = [binary, binary.with_name("l2solver-active"), binary.with_name("l2solver-active-helper")]
        artifacts = {path.name: (path, hashlib.sha256(path.read_bytes()).hexdigest()) for path in paths}
        binary.write_text("changed after Cargo reported the artifact")
        return artifacts

    monkeypatch.setattr(packager, "_build_candidate", build, raising=False)
    output = tmp_path / "dist"
    assert packager.main(["--output-directory", str(output)]) != 0
    assert not output.exists()


def test_cli_checks_output_before_build(tmp_path, monkeypatch):
    metadata = {"source_commit": "a" * 40, "source_tree": "b" * 40,
                "rustc_version": "rustc", "cargo_version": "cargo"}
    (tmp_path / "Cargo.lock").write_text("version = 4\n")
    output = tmp_path / "dist"
    output.mkdir()
    monkeypatch.setattr(packager, "ROOT", tmp_path)
    monkeypatch.setattr(packager, "_release_metadata", lambda: metadata)
    monkeypatch.setattr(packager, "_build_candidate", lambda _: pytest.fail("build started"))
    assert packager.main(["--output-directory", str(output)]) != 0


def test_cli_refuses_root_build(tmp_path, monkeypatch):
    monkeypatch.setattr(packager.os, "geteuid", lambda: 0)
    monkeypatch.setattr(packager, "ROOT", tmp_path)
    monkeypatch.setattr(packager, "_release_metadata", dict)
    (tmp_path / "Cargo.lock").write_text("version = 4\n")
    monkeypatch.setattr(packager, "_build_candidate", lambda _: pytest.fail("root build started"))
    assert packager.main(["--output-directory", str(tmp_path / "dist")]) != 0


@pytest.mark.parametrize("case", ["complete", "missing", "compile-error"])
def test_private_cargo_build_artifacts(tmp_path, monkeypatch, case):
    source = tmp_path / "source"
    (source / "src/bin").mkdir(parents=True)
    (source / "Cargo.toml").write_text('[package]\nname = "fixture"\nversion = "0.1.0"\nedition = "2021"\n')
    names = ("l2solver", "l2solver-active", "l2solver-active-helper")
    for name in names[:-1] if case == "missing" else names:
        text = "invalid rust" if case == "compile-error" and name == names[0] else f'fn main() {{ println!("{name}"); }}\n'
        (source / "src/bin" / f"{name}.rs").write_text(text)
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    foreign_build = tmp_path / "shared-build"
    monkeypatch.setenv("CARGO_BUILD_BUILD_DIR", str(foreign_build))
    monkeypatch.setenv("CARGO_BUILD_TARGET_DIR", str(tmp_path / "shared-target"))
    monkeypatch.setattr(packager, "ROOT", source)
    monkeypatch.setattr(packager, "OBSERVED_BUILD_COMMAND", (
        "cargo", "build", "--offline", "--bins", "--message-format=json-render-diagnostics",
    ))
    if case != "complete":
        expected = "complete executable set" if case == "missing" else "locked release build failed"
        with pytest.raises(ValueError, match=expected):
            packager._build_candidate(target)
    else:
        artifacts = packager._build_candidate(target)
        assert set(artifacts) == set(names)
        for name, (path, digest) in artifacts.items():
            assert path.is_relative_to(target)
            assert digest == hashlib.sha256(path.read_bytes()).hexdigest()
            assert subprocess.check_output([str(path)], text=True).strip() == name
    assert not foreign_build.exists()
    assert not (tmp_path / "shared-target").exists()


def test_release_metadata_records_clean_commit_and_tree_and_rejects_untracked_source(tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "main.rs").write_text("fn main() {}\n")
    subprocess.run(["git", "add", "main.rs"], cwd=tmp_path, check=True)
    subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                    "commit", "-qm", "fixture"], cwd=tmp_path, check=True)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(packager, "ROOT", tmp_path)
    metadata = packager._release_metadata()
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True).strip()
    assert metadata["source_commit"] == commit
    assert metadata["source_tree"] == tree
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
        package_release(binary, lockfile, tmp_path / "dist", source_commit="a" * 40,
                        source_tree=source_tree, rustc_version="rustc sample", cargo_version="cargo sample")


@pytest.mark.parametrize("kind", ["missing", "symlink"])
def test_package_requires_regular_allocator_notices(tmp_path, monkeypatch, kind):
    binary, lockfile = create_inputs(tmp_path)
    notices = tmp_path / "allocator-notices"
    if kind == "symlink":
        notices.symlink_to(lockfile)
    monkeypatch.setattr(packager, "NOTICE_PATH", notices)
    output = tmp_path / "dist"

    expected = FileNotFoundError if kind == "missing" else ValueError
    with pytest.raises(expected):
        package_release(
            binary,
            lockfile,
            output,
            source_commit="e" * 40,
            source_tree="b" * 40,
            rustc_version="rustc sample",
            cargo_version="cargo sample",
        )

    assert not output.exists()


@pytest.mark.parametrize("byte_length", [0, 64 * 1024 + 1])
def test_package_rejects_empty_or_oversized_allocator_notices(
    tmp_path, monkeypatch, byte_length
):
    binary, lockfile = create_inputs(tmp_path)
    notices = tmp_path / "allocator-notices"
    notices.write_bytes(b"x" * byte_length)
    monkeypatch.setattr(packager, "NOTICE_PATH", notices)
    output = tmp_path / "dist"

    with pytest.raises(ValueError, match="notices must contain"):
        package_release(
            binary,
            lockfile,
            output,
            source_commit="f" * 40,
            source_tree="b" * 40,
            rustc_version="rustc sample",
            cargo_version="cargo sample",
        )

    assert not output.exists()
