"""Exercise the release workflow's generated shell completion checks."""

import os
import shutil
import subprocess

import pytest

SHELLS = ("bash", "zsh", "fish")
missing_shells = [shell for shell in SHELLS if shutil.which(shell) is None]
pytestmark = pytest.mark.skipif(
    bool(missing_shells), reason=f"native shell parsers unavailable: {missing_shells}",
)


@pytest.fixture
def completion_check(workflow_doc, step_named, tmp_path):
    step = step_named(workflow_doc["jobs"]["package"]["steps"], "Check generated completion syntax")
    assert step.get("shell") == "bash"
    binary = tmp_path / "l2solver-candidate/l2solver"
    binary.parent.mkdir(parents=True)
    # A small fake generator lets each real shell exercise its own syntax errors
    binary.write_text(
        "#!/bin/sh\n"
        'if [ "$2" = "$L2_TEST_BAD_SHELL" ]; then\n'
        '    if [ "$L2_TEST_BAD_MODE" = generator ]; then exit 7; fi\n'
        '    if [ "$L2_TEST_BAD_MODE" = empty ]; then exit 0; fi\n'
        "    printf 'if true\\n'\n"
        "else\n"
        "    printf 'echo complete\\n'\n"
        "fi\n"
    )
    binary.chmod(0o755)
    return step["run"]


def run_check(script, root, *, shell="", mode=""):
    return subprocess.run(
        ["bash", "-e", "-o", "pipefail", "-c", script],
        cwd=root,
        env={**os.environ, "RUNNER_TEMP": str(root), "L2_TEST_BAD_SHELL": shell, "L2_TEST_BAD_MODE": mode},
        capture_output=True, text=True, timeout=20, check=False,
    )


def test_release_completion_check_accepts_valid_scripts(completion_check, tmp_path):
    result = run_check(completion_check, tmp_path)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("mode", ["syntax", "generator", "empty"])
@pytest.mark.parametrize("shell", SHELLS)
def test_release_completion_check_rejects_broken_completions(completion_check, tmp_path, shell, mode):
    result = run_check(completion_check, tmp_path, shell=shell, mode=mode)
    assert result.returncode != 0, f"{shell} failed to reject {mode} error"
