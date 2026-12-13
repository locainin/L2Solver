"""A successful review artifact must follow the explicit candidate checks."""


def test_review_upload_follows_candidate_checks_and_is_labeled_unqualified(
    workflow_doc, step_named, step_index,
):
    pkg_steps = workflow_doc["jobs"]["package"]["steps"]
    assert (
        step_index(pkg_steps, "Qualify delegated-scope Python cases")
        < step_index(pkg_steps, "Build Linux release candidate")
        < step_index(pkg_steps, "Check packaged executable and record blocked release work")
    )
    assert "benchmarks.package_release" in step_named(pkg_steps, "Build Linux release candidate")["run"]
    candidate_run = step_named(pkg_steps, "Check packaged executable and record blocked release work")["run"]
    assert "benchmarks.qualification" in candidate_run and "--candidate-only" in candidate_run

    review = workflow_doc["jobs"]["review"]
    assert "package" in review["needs"]
    assert review["if"] == "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')"
    upload = step_named(review["steps"], "Upload unqualified review candidate")
    assert "unqualified-review" in upload["with"]["name"]
    for path in (
        "qualification.json",
        "l2solver-qualification/elf-*/*.txt",
        "l2solver-qualification/startup/*/stdout.log",
        "l2solver-qualification/startup/*/stderr.log",
    ):
        assert path in upload["with"]["path"]


def test_workflow_validates_development_pushes_and_pull_requests(workflow_doc):
    events = workflow_doc["on"]
    assert events["push"] == {"branches": ["dev"], "tags": ["v*"]}
    assert "dev" in events["pull_request"]["branches"]
    assert "workflow_dispatch" in events


def test_frozen_dependency_checks_fetch_both_locked_workspaces_first(workflow_doc, step_named):
    policy = step_named(workflow_doc["jobs"]["dependencies"]["steps"], "Check dependency policy")["run"]
    commands = [line.strip() for line in policy.splitlines() if line.strip()]
    first_check = commands.index("cargo deny --frozen check")
    for command in ("cargo fetch --locked", "cargo fetch --locked --manifest-path fuzz/Cargo.toml"):
        assert command in commands and commands.index(command) < first_check
    assert "cargo deny --frozen --manifest-path fuzz/Cargo.toml check" in commands


def test_namespace_permission_scope(workflow_text, runner_doc, step_named):
    setup = step_named(runner_doc["runs"]["steps"], "Permit isolated test namespaces")["run"]
    assert "profile l2solver-ci-unshare /usr/bin/unshare flags=(unconfined)" in setup
    assert "userns," in setup
    assert "apparmor_restrict_unprivileged_userns" not in workflow_text
    assert "systemctl stop apparmor" not in workflow_text


def test_review_workflow_runs_python_doctests_and_warning_checked_rustdoc(workflow_text):
    for required in (
        "pytest -q tests/benchmarks",
        "-p subtests",
        "Qualify delegated-scope Python cases",
        "-p Delegate=yes -p CPUQuota=100%",
        "L2_TEST_DELEGATED_SCOPE=1",
        "cargo test --workspace --doc --all-features --locked",
        "cargo doc --workspace --all-features --no-deps --locked",
    ):
        assert required in workflow_text
    assert "--ignore=tests/benchmarks/test_cgroup_enforcement.py" not in workflow_text
    assert "--ignore=tests/benchmarks/test_filesystem_fault_runner.py" not in workflow_text
    assert workflow_text.count("RUSTDOCFLAGS: -D warnings") >= 2
