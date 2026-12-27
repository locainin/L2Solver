"""Offline feature selection and private source snapshots for rebuilds."""

import json
import shutil
import subprocess
from itertools import combinations

from benchmarks.package_release import PRODUCTION_FEATURES

PROFILES = {
    "production": PRODUCTION_FEATURES,
    "lean": ("live",),
    "reporting": (),
}

VARIANTS = {**PROFILES, "workbench": ("workbench",)}
# Keep installer names for existing history and omit development-only fixtures
for size in range(1, len(PROFILES["production"])):
    for group in combinations(PROFILES["production"], size):
        # Cargo enables workbench implicitly for image analysis, so count that build once
        if "image-analysis" in group and "workbench" not in group:
            continue
        if group not in VARIANTS.values():
            VARIANTS["-".join(group)] = group


def selection(variant):
    options = ["--locked", "--offline", "-p", "l2-cli", "--no-default-features"]
    if features := VARIANTS[variant]:
        options.extend(["--features", ",".join(features)])
    return options


def build_command(directory, variant, jobs, profile):
    command = [
        "cargo",
        "build",
        *selection(variant),
        "--jobs",
        str(jobs),
        "--target-dir",
        str(directory / variant),
        "--bin",
        "l2solver",
    ]
    if profile == "release":
        command.append("--release")
    return command


def dependencies(root, variant):
    tree = subprocess.check_output(
        [
            "cargo",
            "tree",
            *selection(variant),
            "--edges",
            "normal,build",
            "--prefix",
            "none",
            "--charset",
            "ascii",
        ],
        cwd=root,
        text=True,
    )
    # Cargo marks repeated subtrees, count each package identity only once
    return {line.removesuffix(" (*)") for line in tree.splitlines()[1:]}


def snapshot(root, destination):
    destination.mkdir()
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(root / name, destination / name)
    for name in ("crates", "xtask", ".cargo"):
        source = root / name
        if source.exists():
            if source.is_symlink() or any(p.is_symlink() for p in source.rglob("*")):
                raise ValueError(f"cannot snapshot linked sources in {name}")
            shutil.copytree(source, destination / name)
    return destination


def edit_source(root, crate):
    # A size change invalidates Cargo fingerprints even on coarse clocks
    source = root / "crates" / crate / "src"
    path = source / ("main.rs" if crate == "l2-cli" else "lib.rs")
    with path.open("a", encoding="utf-8") as stream:
        stream.write("\n// Incremental compilation benchmark\n")


def verify_rebuild(output, crate):
    with output.open() as stream:
        for line in stream:
            event = json.loads(line)
            if (
                event["reason"] == "compiler-artifact"
                and not event["fresh"]
                and event["target"]["name"]
                == ("l2solver" if crate == "l2-cli" else crate.replace("-", "_"))
            ):
                return
    raise ValueError(f"Cargo did not rebuild {crate}")
