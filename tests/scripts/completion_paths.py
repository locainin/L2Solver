"""Check that shell completion discovery respects the selected install prefix."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def discovery(script_loader, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    return script_loader("completion_paths", "scripts/completion_paths.py")


def write_executable(path, content):
    path.write_text(content)
    path.chmod(0o755)


def test_first_safe_reported_path(discovery, tmp_path):
    prefix = tmp_path / "prefix"
    reported = [
        "/usr/share/fish/vendor_completions.d",
        str(prefix / "share/custom/fish"),
        str(prefix / "share/fish/vendor_completions.d"),
    ]
    assert discovery.select_directory(prefix, "fish", reported) == ("share/custom/fish", True)


def test_unsafe_reported_paths_fall_back(discovery, tmp_path):
    prefix = tmp_path / "prefix"
    reported = [
        "/usr/share/zsh/site-functions",
        str(prefix / "share/l2solver/inside"),
        str(prefix / "share/.l2solver-transaction/inside"),
        str(prefix / "share/.l2solver-transaction-new/inside"),
        str(prefix / "share/.l2solver-stage/inside"),
        str(prefix / "share/.l2solver-quarantine/inside"),
        str(prefix / "share/../escape"),
        "relative/path",
    ]
    assert discovery.select_directory(prefix, "zsh", reported) == ("share/zsh/site-functions", False)


def test_probes_use_isolated_user_config(discovery, tmp_path, monkeypatch):
    prefix = tmp_path / "prefix"
    commands = tmp_path / "commands"
    commands.mkdir()
    marker = tmp_path / "observed-homes"
    shell = shutil.which("sh")
    assert shell is not None
    for name, directory in (("zsh", "share/custom/zsh"), ("fish", "share/custom/fish")):
        write_executable(
            commands / name,
            f'#!{shell}\nprintf "%s\\n" "$HOME" >> "$PROBE_MARKER"\nprintf "%s\\n" "$PROBE_PREFIX/{directory}"\n',
        )
    write_executable(commands / "pkg-config", f'#!{shell}\nprintf "%s\\n" "$PROBE_PREFIX/share/custom/bash"\n')
    monkeypatch.setenv("PATH", str(commands) + os.pathsep + os.defpath)
    monkeypatch.setenv("PROBE_PREFIX", str(prefix))
    monkeypatch.setenv("PROBE_MARKER", str(marker))
    assert discovery.discover(prefix) == {
        "bash": "share/custom/bash",
        "zsh": "share/custom/zsh",
        "fish": "share/custom/fish",
    }
    homes = marker.read_text().splitlines()
    assert len(homes) == 2
    assert all(home != os.environ.get("HOME") for home in homes)


@pytest.mark.parametrize(
    "output, status, accepted",
    [
        ("b'x' * 65536", 0, True),
        ("b'x' * 65537", 0, False),
        ("b'valid path'", 1, False),
        (r"b'invalid\xff'", 0, False),
    ],
    ids=["exact-limit", "one-byte-over", "failed-process", "invalid-utf8"],
)
def test_probe_requires_complete_valid_output(discovery, output, status, accepted):
    command = [sys.executable, "-c", f"import sys; sys.stdout.buffer.write({output}); sys.exit({status})"]
    assert discovery.probe(command, dict(os.environ)) == (["x" * 65536] if accepted else [])


def test_probe_stops_program_when_output_exceeds_its_limit(discovery, tmp_path):
    marker = tmp_path / "finished-output"
    program = tmp_path / "noisy-program"
    write_executable(
        program,
        f"#!{shutil.which('python3')}\nimport os\nfrom pathlib import Path\n"
        f"for _ in range(64):\n    os.write(1, b'x' * 65536)\nPath({str(marker)!r}).touch()\n",
    )
    assert discovery.probe([str(program)], dict(os.environ)) == []
    assert not marker.exists()


@pytest.mark.parametrize("shell", ["bash", "zsh", "fish"])
def test_shell_loads_reported_prefix_path(discovery, tmp_path, monkeypatch, shell):
    if not shutil.which(shell):
        pytest.skip(f"{shell} is unavailable for completion loading")
    prefix = tmp_path / "prefix"
    paths = {
        "bash": prefix / "share/bash-completion/completions",
        "zsh": prefix / "share/zsh/custom",
        "fish": prefix / "share/fish/vendor_completions.d",
    }
    for directory in paths.values():
        directory.mkdir(parents=True)
    binary = prefix / "bin/l2solver"
    binary.parent.mkdir()
    write_executable(binary, f"#!{shutil.which('sh')}\n")
    (paths["bash"] / "l2solver").write_text("complete -W example_option l2solver\n")
    (paths["zsh"] / "_l2solver").write_text('#compdef l2solver\n_arguments "1:choice:(example_option)"\n')
    (paths["fish"] / "l2solver.fish").write_text("complete -c l2solver -f -a example_option\n")
    for var, value in {
        "HOME": str(tmp_path), "ZDOTDIR": str(tmp_path),
        "XDG_CONFIG_HOME": str(tmp_path / "config"), "XDG_DATA_HOME": str(tmp_path / "data"),
        "XDG_CACHE_HOME": str(tmp_path / "cache"), "XDG_DATA_DIRS": f"{prefix}/share:/usr/share",
        "PATH": f"{prefix}/bin{os.pathsep}{os.defpath}",
    }.items():
        monkeypatch.setenv(var, value)
    if shutil.which("zsh"):
        defaults = subprocess.check_output(["zsh", "-f", "-c", "print -rl -- $fpath"], text=True).splitlines()
        monkeypatch.setenv("FPATH", os.pathsep.join([str(paths["zsh"]), *defaults]))
    selected = discovery.discover(prefix)
    if shell == "bash":
        metadata = subprocess.run(["pkg-config", "--variable=datadir", "bash-completion"], text=True, capture_output=True, check=False)
        runtime = Path(metadata.stdout.strip()) / "bash-completion/bash_completion"
        if metadata.returncode or not runtime.is_file():
            pytest.skip("bash-completion runtime and pkg-config metadata are unavailable")
        command = [
            "bash", "--noprofile", "--norc", "-c",
            'source "$1"; if declare -F _comp_load >/dev/null; then _comp_load l2solver; else _completion_loader l2solver; fi; complete -p l2solver',
            "bash", str(runtime),
        ]
    elif shell == "zsh":
        command = ["zsh", "-f", "-c", "autoload -Uz compinit; compinit -i -D; whence -w _l2solver"]
    else:
        command = ["fish", "-c", 'complete -C "l2solver exa"']
    assert selected[shell] == str(paths[shell].relative_to(prefix))
    result = subprocess.run(command, text=True, capture_output=True, timeout=10, check=True)
    assert ("_l2solver: function" if shell == "zsh" else "example_option") in result.stdout
