"""Create a deterministic Linux release archive with embedded build provenance."""

import argparse
import gzip
import hashlib
import io
import json
import os
import platform
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib
from pathlib import Path

TARGET = "x86_64-unknown-linux-gnu"
ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_NAME = f"l2solver-{TARGET}.tar.gz"
PROVENANCE_NAME = "PROVENANCE.json"
NOTICE_PATH = ROOT / "NOTICE-JEMALLOC"
HELPER_NAME = "l2solver-active-helper"
ACTIVE_NAME = "l2solver-active"
CAPTURE_NAME = "l2-capture-helper"
PRODUCTION_FEATURES = ("workbench", "image-analysis", "live", "playbook", "daemon")
# Archive order, provenance keys and permissions are shared with qualification
EXECUTABLES = {
    "l2solver": ("binary", 0o755),
    ACTIVE_NAME: ("active_binary", 0o755),
    HELPER_NAME: ("active_helper", 0o750),
    CAPTURE_NAME: ("capture_helper", 0o755),
}
BUILD_COMMAND = (
    "cargo", "build", "--locked", "--release", "--package", "l2-cli",
    "--package", "l2-active-cli", "--package", "l2-active-linux",
    "--package", "l2-helper", "--no-default-features",
    "--features", ",".join(f"l2-cli/{feature}" for feature in PRODUCTION_FEATURES),
    *(arg for name in EXECUTABLES for arg in ("--bin", name)),
    "--target", TARGET,
)
OBSERVED_BUILD_COMMAND = (*BUILD_COMMAND, "--message-format=json-render-diagnostics")


def _regular_file(path, description, *, executable=False):
    path = Path(path)
    # Inspect the directory entry itself so a symlink cannot redirect an input
    information = path.lstat()
    if not stat.S_ISREG(information.st_mode):
        qualifier = "executable " if executable else ""
        raise ValueError(f"{description} must be a regular {qualifier}file: {path}")
    if executable and information.st_mode & 0o111 == 0:
        raise ValueError(f"{description} must be executable: {path}")
    return path.resolve(strict=True), information


def _hash_file(path):
    digest = hashlib.sha256()
    # Stream large binaries through a fixed buffer rather than loading them whole
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _provenance(executables, lockfile, metadata):
    # Keep the target fixed to the release workflow's only supported artifact
    for name in ("source_commit", "source_tree"):
        value = metadata[name]
        if not isinstance(value, str) or re.fullmatch(
            r"(?:[0-9a-f]{40}|[0-9a-f]{64})", value
        ) is None:
            raise ValueError(f"{name.replace('_', ' ')} must be a full lowercase Git object id")
    if len(metadata["source_tree"]) != len(metadata["source_commit"]):
        raise ValueError("source tree and commit must use the same Git object format")

    for name in ("rustc_version", "cargo_version"):
        value = metadata[name]
        if not isinstance(value, str) or not value or "\n" in value or "\r" in value:
            raise ValueError(f"{name.replace('_', ' ')} must be one nonempty line")

    # Record only portable identifiers and digests, never local filesystem paths
    return {
        "schema_version": 5,
        "source_commit": metadata["source_commit"],
        "source_tree": metadata["source_tree"],
        "toolchain": {
            "rustc": metadata["rustc_version"],
            "cargo": metadata["cargo_version"],
        },
        "packager": {
            "python": platform.python_version(),
            "zlib": zlib.ZLIB_VERSION,
        },
        "target": TARGET,
        "dependency_lock": {
            "path": "Cargo.lock",
            "sha256": _hash_file(lockfile),
        },
        "build": {
            "command_kind": "observed" if metadata["observed"] else "rebuild_recipe",
            "source_binding": "verified" if metadata["observed"] else "unverified",
            "command": " ".join(OBSERVED_BUILD_COMMAND)
            if metadata["observed"] else " ".join(BUILD_COMMAND),
        },
        **{
            key: {
                "name": name,
                "bytes": executables[name].stat().st_size,
                "sha256": _hash_file(executables[name]),
                **({"required_capability": "cap_net_raw"} if name == HELPER_NAME else {}),
            }
            for name, (key, _) in EXECUTABLES.items()
        },
    }


def _tar_entry(name, size, mode):
    entry = tarfile.TarInfo(name)
    # Normalize header fields so local owner ids and build times do not leak in
    entry.size = size
    entry.mode = mode
    entry.mtime = 0
    entry.uid = 0
    entry.gid = 0
    entry.uname = ""
    entry.gname = ""
    return entry


def _metadata_bytes(path, description):
    path, _ = _regular_file(path, description)
    with path.open("rb") as source:
        contents = source.read(64 * 1024 + 1)
    if not contents or len(contents) > 64 * 1024:
        raise ValueError(f"{description} must contain between 1 and 65536 bytes")
    return contents


def _write_archive(executables, provenance, archive):
    provenance_bytes = (json.dumps(provenance, indent=2, sort_keys=True) + "\n").encode(
        "utf-8"
    )
    # Distribute the native allocator and Rust binding notices with the linked executable
    notices = _metadata_bytes(NOTICE_PATH, "allocator notices")

    # Fixed gzip and tar metadata make the package bytes independent of the clock
    with (
        archive.open("xb") as destination,
        gzip.GzipFile(
            filename="", mode="wb", fileobj=destination, compresslevel=9, mtime=0
        ) as compressed,
        tarfile.open(
            fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT
        ) as package,
    ):
        # Only the active helper has restricted execution permissions
        for name, (_, mode) in EXECUTABLES.items():
            path = executables[name]
            with path.open("rb") as source:
                package.addfile(_tar_entry(name, path.stat().st_size, mode), source)
        package.addfile(
            _tar_entry(PROVENANCE_NAME, len(provenance_bytes), 0o644),
            io.BytesIO(provenance_bytes),
        )
        package.addfile(
            _tar_entry(NOTICE_PATH.name, len(notices), 0o644),
            io.BytesIO(notices),
        )


def package_release(
    binary,
    lockfile,
    output_directory,
    *,
    active_binary=None,
    helper_binary=None,
    capture_binary=None,
    source_commit,
    source_tree,
    rustc_version,
    cargo_version,
    build_record=None,
    check_source=None,
):
    """Package matching Linux executables with provenance and a SHA-256 sidecar."""
    binary, _ = _regular_file(binary, "binary", executable=True)
    executables = {"l2solver": binary}
    for name, supplied in (
        (ACTIVE_NAME, active_binary), (HELPER_NAME, helper_binary), (CAPTURE_NAME, capture_binary),
    ):
        path = binary.with_name(name) if supplied is None else supplied
        executables[name], _ = _regular_file(path, name, executable=True)
    lockfile, lockfile_information = _regular_file(lockfile, "dependency lockfile")
    output_directory = Path(output_directory)
    if output_directory.exists() or output_directory.is_symlink():
        raise FileExistsError(f"output directory already exists: {output_directory}")
    output_directory.parent.mkdir(parents=True, exist_ok=True)

    # Hash the input once for provenance, then confirm it stayed fixed during packaging
    provenance = _provenance(
        executables,
        lockfile,
        {
            "source_commit": source_commit,
            "source_tree": source_tree,
            "rustc_version": rustc_version,
            "cargo_version": cargo_version,
            "observed": build_record is not None,
        },
    )
    if build_record is not None:
        expected = {
            "source_commit": source_commit, "source_tree": source_tree,
            "rustc_version": rustc_version, "cargo_version": cargo_version,
            "lock_sha256": provenance["dependency_lock"]["sha256"],
            "artifacts": {
                name: provenance[key]["sha256"] for name, (key, _) in EXECUTABLES.items()
            },
        }
        if build_record != expected:
            raise ValueError("package inputs differ from the observed build")
    with tempfile.TemporaryDirectory(
        prefix=".l2solver-release-", dir=output_directory.parent
    ) as staging_name:
        staging = Path(staging_name)
        archive = staging / ARCHIVE_NAME
        checksum = staging / f"{ARCHIVE_NAME}.sha256"
        _write_archive(executables, provenance, archive)

        if (
            any(
                executables[name].stat().st_size != provenance[key]["bytes"]
                or _hash_file(executables[name]) != provenance[key]["sha256"]
                for name, (key, _) in EXECUTABLES.items()
            )
            or _hash_file(lockfile) != provenance["dependency_lock"]["sha256"]
            or lockfile.stat().st_size != lockfile_information.st_size
        ):
            raise ValueError(
                "release inputs changed while the package was being written"
            )
        if check_source is not None:
            check_source()

        # The archive is the single downloadable artifact covered by this sidecar
        checksum.write_text(
            f"{_hash_file(archive)}  {archive.name}\n", encoding="ascii"
        )
        output_directory.mkdir(exist_ok=False)
        published = []
        try:
            # Link staged files so publication cannot overwrite an existing file
            for staged in (archive, checksum):
                destination = output_directory / staged.name
                os.link(staged, destination, follow_symlinks=False)
                published.append(destination)
        except BaseException:
            for path in published:
                path.unlink(missing_ok=True)
            try:
                output_directory.rmdir()
            except OSError:
                pass
            raise

    return output_directory / ARCHIVE_NAME, output_directory / f"{ARCHIVE_NAME}.sha256"


def _command_output(arguments):
    # Keep command output out of logs and forward only the requested version or id
    result = subprocess.run(
        arguments,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _release_metadata():
    # Reject untracked files before recording this committed checkout
    if Path.cwd().resolve() != ROOT or Path(
        _command_output(["git", "rev-parse", "--show-toplevel"])
    ).resolve() != ROOT:
        raise ValueError("run release packaging from the repository root")
    if _command_output(["git", "status", "--porcelain", "--untracked-files=all"]):
        raise ValueError("release packaging requires a clean working tree")

    toolchain = _command_output(["rustc", "-vV"])
    host = next(
        (
            line.removeprefix("host: ")
            for line in toolchain.splitlines()
            if line.startswith("host: ")
        ),
        None,
    )
    if host != TARGET:
        raise ValueError(f"release packaging requires the {TARGET} host toolchain")

    return {
        "source_commit": _command_output(["git", "rev-parse", "HEAD"]),
        "source_tree": _command_output(["git", "rev-parse", "HEAD^{tree}"]),
        "rustc_version": _command_output(["rustc", "--version"]),
        "cargo_version": _command_output(["cargo", "--version"]),
    }


def _build_candidate(target):
    artifacts = {}
    # CI may restore dependency intermediates, but every executable has a private destination
    build_dir = os.environ.get("L2_CI_RELEASE_DEPS") if os.environ.get("GITHUB_REF_TYPE") != "tag" else None
    with subprocess.Popen(OBSERVED_BUILD_COMMAND, cwd=ROOT, stdout=subprocess.PIPE, text=True,
                          env={**os.environ, "CARGO_TARGET_DIR": str(target),
                               "CARGO_BUILD_BUILD_DIR": build_dir or str(target)}) as process:
        for line in process.stdout:
            message = json.loads(line)
            if message.get("reason") != "compiler-artifact":
                continue
            # The dependency cache must never supply a project library or executable
            if message["fresh"] and message["package_id"].startswith("path+"):
                raise ValueError("Cargo reused a cached workspace artifact")
            if not message.get("executable"):
                continue
            name = message["target"]["name"]
            if name not in EXECUTABLES:
                continue
            if name == "l2solver" and sorted(message.get("features", [])) != sorted(PRODUCTION_FEATURES):
                raise ValueError("Cargo CLI features differ from the production profile")
            path, _ = _regular_file(message["executable"], name, executable=True)
            if not path.is_relative_to(target.resolve()):
                raise ValueError("Cargo artifact is outside the private target")
            artifacts[name] = (path, _hash_file(path))
        if process.wait() != 0:
            raise ValueError("locked release build failed")
    if artifacts.keys() != EXECUTABLES.keys():
        raise ValueError("Cargo did not produce the complete executable set")
    return artifacts


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-directory", type=Path, required=True)
    options = parser.parse_args(arguments)

    try:
        if os.geteuid() == 0:
            raise ValueError("run the release build as an ordinary user")
        if options.output_directory.exists() or options.output_directory.is_symlink():
            raise FileExistsError(f"output directory already exists: {options.output_directory}")
        metadata = _release_metadata()

        lockfile = ROOT / "Cargo.lock"
        lock_sha256 = _hash_file(lockfile)

        def check_source():
            if _release_metadata() != metadata or _hash_file(lockfile) != lock_sha256:
                raise ValueError("source or toolchain changed during packaging")

        with tempfile.TemporaryDirectory(prefix="l2solver-release-build-") as directory:
            artifacts = _build_candidate(Path(directory))
            check_source()
            record = {**metadata, "lock_sha256": lock_sha256,
                      "artifacts": {name: item[1] for name, item in artifacts.items()}}
            archive, checksum = package_release(
                artifacts["l2solver"][0], lockfile, options.output_directory,
                active_binary=artifacts[ACTIVE_NAME][0], helper_binary=artifacts[HELPER_NAME][0],
                capture_binary=artifacts[CAPTURE_NAME][0],
                build_record=record, check_source=check_source, **metadata,
            )
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"release package: {error}", file=sys.stderr)
        return 2

    print(f"artifact {archive}")
    print(f"checksum {checksum}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
