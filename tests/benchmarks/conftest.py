"""Shared workflow-loading fixtures for release workflow verification tests."""

import shlex
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_PATH = ROOT / ".github/workflows/release-linux.yml"
RUNNER_ACTION_PATH = ROOT / ".github/actions/prepare-test-runner/action.yml"
CACHE_ACTION_PATH = ROOT / ".github/actions/cache-rust-build/action.yml"


def _step_named(steps, name):
    matches = [step for step in steps if step.get("name") == name]
    assert len(matches) == 1, f"expected one step named {name}"
    return matches[0]


def _step_index(steps, name):
    return steps.index(_step_named(steps, name))


def _step_commands(step):
    # The checked install steps contain simple commands, not shell control flow
    lines = step["run"].replace("\\\n", " ").splitlines()
    return [words for line in lines if (words := shlex.split(line, comments=True))]


def _all_steps(*documents):
    for document in documents:
        if "jobs" in document:
            for job in document["jobs"].values():
                yield from job["steps"]
        else:
            yield from document["runs"]["steps"]


@pytest.fixture
def workflow_text():
    return WORKFLOW_PATH.read_text()


@pytest.fixture
def workflow_doc(workflow_text):
    return yaml.safe_load(workflow_text)


@pytest.fixture
def runner_text():
    return RUNNER_ACTION_PATH.read_text()


@pytest.fixture
def runner_doc(runner_text):
    return yaml.safe_load(runner_text)


@pytest.fixture
def cache_text():
    return CACHE_ACTION_PATH.read_text()


@pytest.fixture
def cache_doc(cache_text):
    return yaml.safe_load(cache_text)


@pytest.fixture
def step_named():
    return _step_named


@pytest.fixture
def step_index():
    return _step_index


@pytest.fixture
def step_commands():
    return _step_commands


@pytest.fixture
def all_steps():
    return _all_steps
