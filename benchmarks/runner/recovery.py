"""Validate recovery progress, cache state, and published artifact receipts."""

import hashlib
import json
import os
import re
import stat
from pathlib import Path

from .catalogue import read_json
from .process import DEFAULT_MAX_LOG_BYTES
from .recovery_acceptance import (
    DEFAULT_MAX_RECOVERY_ARTIFACT_BYTES,
    _valid_text,
)

DEFAULT_MAX_OUTPUT_BYTES = DEFAULT_MAX_RECOVERY_ARTIFACT_BYTES
DEFAULT_MAX_MANIFEST_BYTES = 64 * 1024 * 1024
PROFILES = ("fast", "normal", "deep")
DEFAULT_MEMORY_LIMIT = "512MiB"
SEARCH_PHASES = (
    "framing_record_discovery",
    "transform_discovery",
    "assembly_validation",
    "expansion",
)
_CACHE_STAT_LINES = {
    "Cache entries": "entries",
    "Cached stage bytes": "entry_bytes",
    "Job checkpoints": "checkpoints",
}
_CACHE_BYTES_VALUE = re.compile(
    r"([0-9]+)(?: \([0-9]+(?:\.[0-9]+)? (?:B|KiB|MiB|GiB|TiB|PiB|EiB)\))?"
)
_RECOVERY_WORKER_POOL = re.compile(
    r"Analyzing capture with up to ([1-9][0-9]*) recovery worker\(s\)"
)


def build_extract_command(
    binary,
    capture,
    output,
    *,
    profile="normal",
    jobs=None,
    strict_cache=False,
):
    if profile not in PROFILES:
        raise ValueError("profile must be fast, normal, or deep")
    if jobs is not None and (type(jobs) is not int or jobs <= 0):
        raise ValueError("jobs must be a positive integer")
    if type(strict_cache) is not bool:
        raise ValueError("strict_cache must be a boolean")

    command = [
        str(binary),
        "extract",
        str(capture),
        "--output",
        str(output),
        "--profile",
        profile,
        "--progress",
        "json",
        "--memory-limit",
        DEFAULT_MEMORY_LIMIT,
    ]
    if jobs is not None:
        command.extend(("--jobs", str(jobs)))
    if strict_cache:
        command.append("--strict-cache")
    return command


def parse_cache_stats(output):
    values = {}
    for line in output.splitlines():
        label, separator, value = line.partition(":")
        key = _CACHE_STAT_LINES.get(label)
        if key is None:
            continue
        if not separator or key in values:
            raise ValueError(f"invalid cache stats line for {label}")
        value = value.strip()
        if key == "entry_bytes":
            byte_count = _CACHE_BYTES_VALUE.fullmatch(value)
            if byte_count is None:
                raise ValueError(f"invalid cache stats line for {label}")
            values[key] = int(byte_count.group(1))
        elif re.fullmatch(r"[0-9]+", value):
            values[key] = int(value)
        else:
            raise ValueError(f"invalid cache stats line for {label}")

    missing = set(_CACHE_STAT_LINES.values()) - values.keys()
    if missing:
        raise ValueError(
            f"cache stats are missing required fields: {', '.join(sorted(missing))}"
        )
    return values


def _decode_progress_event(line):
    try:
        event = json.loads(line)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(event, dict) or not isinstance(event.get("counters"), dict):
        return None
    if not isinstance(event.get("phases"), list):
        return None
    phase = event.get("current_phase")
    if phase is not None and not isinstance(phase, str):
        return None
    return event


def _pre_restore_placeholder(event, identity):
    if not (
        event.get("created_at_unix_ms") == identity
        and type(event.get("elapsed_ms")) is int
        and event["elapsed_ms"] >= 0
        and bool(event["phases"])
        and all(
            isinstance(phase, dict)
            and type(phase.get("completed")) is int
            and phase["completed"] == 0
            for phase in event["phases"]
        )
        and bool(event["counters"])
        and all(
            type(value) is int and value == 0 for value in event["counters"].values()
        )
    ):
        return False

    # The first progress sample can land while the cache is opening, before
    # the checkpoint supplies its original job identity and counters
    started = [phase for phase in event["phases"] if phase.get("state") != "pending"]
    match event.get("current_phase"), started:
        case None, []:
            return True
        case "preparation", [
            {"phase": "preparation", "state": "in_progress", "message": "opening recovery cache"}
        ]:
            return True
        case _:
            return False


def _memory_admission_summary(events):
    summary = None
    for event in events:
        memory = event.get("memory_admission")
        match memory:
            case None:
                continue
            case {"working_sets": dict() as working_sets}:
                values = {
                    "limit_bytes": memory.get("limit_bytes"),
                    "peak_charged_bytes": memory.get("peak_bytes"),
                    "peak_active_cases": working_sets.get("peak_active_cases"),
                    "admitted_cases": working_sets.get("admitted_cases"),
                }
            case _:
                raise ValueError("invalid memory admission snapshot")
        if any(type(value) is not int or value < 0 for value in values.values()):
            raise ValueError("invalid memory admission measurements")
        if (
            values["limit_bytes"] == 0
            or values["peak_charged_bytes"] > values["limit_bytes"]
            or values["peak_active_cases"] > values["admitted_cases"]
        ):
            raise ValueError("inconsistent memory admission measurements")
        if summary is None:
            summary = {"samples": 1, **values}
            continue
        if values["limit_bytes"] != summary["limit_bytes"]:
            raise ValueError("memory admission limit changed within one run")
        summary["samples"] += 1
        for key in ("peak_charged_bytes", "peak_active_cases", "admitted_cases"):
            summary[key] = max(summary[key], values[key])
    return summary


def read_progress_log(path, maximum_bytes=DEFAULT_MAX_LOG_BYTES):
    if type(maximum_bytes) is not int or maximum_bytes <= 0:
        raise ValueError("progress log budget must be a positive integer")
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > maximum_bytes:
        raise ValueError("progress log is not a bounded regular file")

    events = []
    ignored_lines = 0
    with path.open("rb") as stream:
        for raw_line in stream:
            try:
                line = raw_line.decode("utf-8").strip()
            except UnicodeDecodeError:
                ignored_lines += 1
                continue
            event = _decode_progress_event(line)
            if event is None:
                if line:
                    ignored_lines += 1
                continue
            events.append(event)

    cache_hits = []
    cache_misses = []
    phases = set()
    job_identity_transitions = []
    worker_pool_sizes = set()
    index_cache_hit = False
    for event in events:
        created_at = event.get("created_at_unix_ms")
        if created_at is not None:
            if type(created_at) is not int or created_at < 0:
                raise ValueError("progress log contains an invalid job identity")
            if (
                not job_identity_transitions
                or job_identity_transitions[-1] != created_at
            ):
                job_identity_transitions.append(created_at)
        for field, values in (
            ("cache_hits", cache_hits),
            ("cache_misses", cache_misses),
        ):
            value = event["counters"].get(field)
            if type(value) is int and value >= 0:
                values.append(value)
        current = event.get("current_phase")
        if current is not None:
            phases.add(current)
        for phase in event["phases"]:
            if not isinstance(phase, dict) or phase.get("phase") != "expansion":
                continue
            message = phase.get("message")
            match = _RECOVERY_WORKER_POOL.fullmatch(message) if isinstance(message, str) else None
            if match is not None:
                worker_pool_sizes.add(int(match.group(1)))
        # The capture-index cache path records its hit and skips ingestion together
        ingestion_skipped = any(
            isinstance(phase, dict)
            and phase.get("phase") == "ingestion"
            and phase.get("state") == "skipped"
            for phase in event["phases"]
        )
        event_cache_hits = event["counters"].get("cache_hits")
        if ingestion_skipped and type(event_cache_hits) is int and event_cache_hits > 0:
            index_cache_hit = True

    if len(worker_pool_sizes) > 1:
        raise ValueError("progress log contains inconsistent recovery worker pool sizes")

    pending_initial_job = None
    if len(job_identity_transitions) > 1:
        # Only the initial placeholder may give way to a restored job
        if len(job_identity_transitions) != 2:
            raise ValueError("progress log contains multiple job identities")
        initial_identity, restored_identity = job_identity_transitions
        first_restored = next(
            index
            for index, event in enumerate(events)
            if event.get("created_at_unix_ms") == restored_identity
        )
        placeholders = events[:first_restored]
        if not placeholders or not all(
            _pre_restore_placeholder(event, initial_identity) for event in placeholders
        ):
            raise ValueError("progress log contains multiple job identities")
        pending_initial_job = job_identity_transitions[0]

    return {
        "events": len(events),
        "ignored_lines": ignored_lines,
        "cache_hits": max(cache_hits, default=0),
        "cache_misses": max(cache_misses, default=0),
        "index_cache_hit": index_cache_hit,
        "job_created_at_unix_ms": (
            job_identity_transitions[-1] if job_identity_transitions else None
        ),
        "pending_initial_job_created_at_unix_ms": pending_initial_job,
        "phases_seen": sorted(phases),
        "memory_admission": _memory_admission_summary(events),
        "recovery_worker_pool_size": next(iter(worker_pool_sizes), None),
    }


class ProgressWatcher:
    """Interrupt after active search progress reports completed or examined work."""

    def __init__(
        self,
        phase,
        *,
        minimum_completed=1,
        minimum_candidates_examined=None,
        maximum_bytes=DEFAULT_MAX_LOG_BYTES,
    ):
        if phase not in SEARCH_PHASES:
            raise ValueError(
                "interrupt phase must name an active recovery search stage"
            )
        if type(minimum_completed) is not int or minimum_completed <= 0:
            raise ValueError("minimum completed work must be a positive integer")
        if minimum_candidates_examined is not None and (
            type(minimum_candidates_examined) is not int
            or minimum_candidates_examined <= 0
        ):
            raise ValueError("minimum candidates examined must be a positive integer")
        if type(maximum_bytes) is not int or maximum_bytes <= 0:
            raise ValueError("progress log budget must be a positive integer")
        self.phase = phase
        self.minimum_completed = minimum_completed
        self.minimum_candidates_examined = minimum_candidates_examined
        self.maximum_bytes = maximum_bytes
        self.offset = 0
        self.pending = b""
        self.trigger_event = None

    def should_interrupt(self, logs):
        if self.trigger_event is not None:
            return True
        path = logs.get("stderr")
        if path is None or not path.exists():
            return False
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size < self.offset:
            raise ValueError("progress log changed while observing recovery")
        if metadata.st_size > self.maximum_bytes:
            raise ValueError("progress log exceeded the configured byte budget")

        with path.open("rb") as stream:
            stream.seek(self.offset)
            self.pending += stream.read()
        self.offset = metadata.st_size

        complete_lines = self.pending.split(b"\n")
        self.pending = complete_lines.pop()
        for raw_line in complete_lines:
            event = _decode_progress_event(
                raw_line.decode("utf-8", errors="replace").strip()
            )
            if event is None or event.get("current_phase") != self.phase:
                continue
            active_phase = next(
                (
                    phase
                    for phase in event["phases"]
                    if isinstance(phase, dict)
                    and phase.get("phase") == self.phase
                    and phase.get("state") == "in_progress"
                ),
                None,
            )
            if active_phase is None:
                continue
            completed = active_phase.get("completed")
            completed_work = (
                type(completed) is int and completed >= self.minimum_completed
            )
            candidates_examined = event["counters"].get("candidates_examined")
            # Search work can advance while the phase completed count stays at zero
            candidate_work = (
                self.minimum_candidates_examined is not None
                and type(candidates_examined) is int
                and candidates_examined >= self.minimum_candidates_examined
            )
            if completed_work or candidate_work:
                self.trigger_event = event
                return True
        return False


def _safe_name(value):
    return (
        isinstance(value, str)
        and value not in ("", ".", "..")
        and Path(value).name == value
        and "/" not in value
        and "\\" not in value
        and "\x00" not in value
    )


def _hash_regular_file(path, expected_stat):
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_dev, opened.st_ino) != (
            expected_stat.st_dev,
            expected_stat.st_ino,
        ):
            raise ValueError(f"output file changed while opening: {path.name}")
        while chunk := stream.read(1024 * 1024):
            total += len(chunk)
            digest.update(chunk)
        after = os.fstat(stream.fileno())
    if (
        total != expected_stat.st_size
        or (after.st_dev, after.st_ino) != (expected_stat.st_dev, expected_stat.st_ino)
        or after.st_size != expected_stat.st_size
        or after.st_mtime_ns != expected_stat.st_mtime_ns
    ):
        raise ValueError(f"output file changed while hashing: {path.name}")
    return digest.hexdigest()


def _artifact_origins(manifest_artifact):
    origins = []
    provenance = manifest_artifact.get("provenance", [])
    if not isinstance(provenance, list):
        return origins

    for reference in provenance:
        if not isinstance(reference, dict):
            continue
        case_id = reference.get("case_id")
        node = reference.get("node")
        if not _valid_text(case_id, 256) or not isinstance(node, dict):
            continue
        node_id = node.get("id")
        node_kind = node.get("kind")
        blob_id = node.get("blob")
        if type(node_id) is not int or not 0 < node_id <= 2**64 - 1:
            continue
        if not _valid_text(node_kind, 128):
            continue
        if (
            not isinstance(blob_id, str)
            or re.fullmatch(r"sha256:[0-9a-f]{64}", blob_id) is None
        ):
            continue

        origin = {
            "case_id": case_id,
            "node_id": node_id,
            "node_kind": node_kind,
            "blob_id": blob_id,
        }
        if node_kind == "archive_member":
            details = node.get("details")
            if not isinstance(details, dict):
                continue
            parent_node_id = details.get("archive_node")
            member_name = details.get("utf8_name")
            if (
                type(parent_node_id) is not int
                or not 0 < parent_node_id <= 2**64 - 1
                or not _valid_text(member_name, 4096)
                or "\x00" in member_name
            ):
                continue
            origin["parent_node_id"] = parent_node_id
            origin["member_name"] = member_name
        origins.append(origin)
    return origins


def validate_export_output(
    directory,
    *,
    exit_code,
    max_output_bytes=DEFAULT_MAX_OUTPUT_BYTES,
    max_manifest_bytes=DEFAULT_MAX_MANIFEST_BYTES,
):
    if type(max_output_bytes) is not int or max_output_bytes <= 0:
        raise ValueError("output byte budget must be a positive integer")
    if type(max_manifest_bytes) is not int or max_manifest_bytes <= 0:
        raise ValueError("manifest byte budget must be a positive integer")
    if not stat.S_ISDIR(directory.lstat().st_mode):
        raise ValueError("export output must be a real directory")

    manifest = read_json(directory / "manifest.json", max_manifest_bytes)
    if (
        not isinstance(manifest, dict)
        or type(manifest.get("schema_version")) is not int
        or manifest["schema_version"] != 1
        or manifest.get("export_status") not in ("complete", "partial")
        or not isinstance(manifest.get("artifacts"), list)
        or not isinstance(manifest.get("evidence"), dict)
    ):
        raise ValueError("export manifest has an unsupported schema")
    if (exit_code == 0 and manifest["export_status"] != "complete") or (
        exit_code == 3 and manifest["export_status"] != "partial"
    ):
        raise ValueError("export status does not match the process exit status")
    if exit_code not in (0, 3):
        raise ValueError("export output can only be validated after status 0 or 3")

    evidence = manifest["evidence"]
    evidence_name = evidence.get("file")
    coverage = evidence.get("coverage")
    if not _safe_name(evidence_name) or not isinstance(coverage, dict):
        raise ValueError("export manifest has invalid evidence metadata")
    retained_evidence_bytes = coverage.get("retained_bytes")
    if type(retained_evidence_bytes) is not int or retained_evidence_bytes < 0:
        raise ValueError("export manifest has an invalid evidence byte count")

    artifacts_by_name = {}
    origins_by_name = {}
    reserved_names = {"manifest.json", "summary.txt", "limitations.txt", evidence_name}
    for artifact in manifest["artifacts"]:
        if not isinstance(artifact, dict) or not _safe_name(artifact.get("file")):
            raise ValueError("export manifest has an unsafe artifact path")
        name = artifact["file"]
        byte_length = artifact.get("byte_length")
        if type(byte_length) is not int or byte_length < 0:
            raise ValueError("export manifest has an invalid artifact byte length")
        if name in artifacts_by_name or name in reserved_names:
            raise ValueError(
                "export manifest lists a duplicate or reserved artifact path"
            )
        artifacts_by_name[name] = byte_length
        origins_by_name[name] = _artifact_origins(artifact)

    required = {"manifest.json", "summary.txt", evidence_name, *artifacts_by_name}
    optional = {"limitations.txt"}
    inventory = []
    total_bytes = 0
    names = set()
    for entry in directory.iterdir():
        metadata = entry.lstat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise ValueError("export output contains a non-regular or linked file")
        if entry.name not in required | optional:
            raise ValueError(f"export output contains an unlisted file: {entry.name}")
        names.add(entry.name)
        total_bytes += metadata.st_size
        if total_bytes > max_output_bytes:
            raise ValueError("export output exceeds the configured byte budget")
        inventory.append((entry, metadata))

    if not required.issubset(names):
        missing = sorted(required - names)
        raise ValueError(
            f"export output is missing required files: {', '.join(missing)}"
        )

    files = []
    artifact_hashes = {}
    evidence_file_bytes = None
    for path, metadata in sorted(inventory, key=lambda item: item[0].name):
        digest = _hash_regular_file(path, metadata)
        files.append(
            {"path": path.name, "byte_length": metadata.st_size, "sha256": digest}
        )
        if path.name == evidence_name:
            evidence_file_bytes = metadata.st_size
        if path.name in artifacts_by_name:
            if metadata.st_size != artifacts_by_name[path.name]:
                raise ValueError(
                    f"artifact byte length does not match manifest: {path.name}"
                )
            artifact_hashes[path.name] = digest

    if evidence_file_bytes != retained_evidence_bytes:
        raise ValueError("evidence sidecar byte length does not match manifest")
    artifacts = [
        {
            "file": name,
            "byte_length": artifacts_by_name[name],
            "sha256": artifact_hashes[name],
            "origins": origins_by_name[name],
        }
        for name in sorted(artifacts_by_name)
    ]
    return {
        "export_status": manifest["export_status"],
        "artifact_count": len(artifacts),
        "output_bytes": total_bytes,
        "evidence_sidecar_bytes": evidence_file_bytes,
        "recovered_artifact_bytes": sum(artifacts_by_name.values()),
        "evidence_bytes": evidence_file_bytes + sum(artifacts_by_name.values()),
        "files": files,
        "artifacts": artifacts,
        # Preserve the manifest's exact distinctions between missing, omitted, and unsampled work
        "coverage": {
            "full_source": manifest.get("full_source_coverage"),
            "discovery": manifest.get("discovery_coverage"),
            "evidence": coverage,
            "omitted_artifact_references": manifest.get("omitted_artifact_references"),
            "incomplete_components": manifest.get("incomplete_components"),
        },
    }


def directory_snapshot(directory):
    try:
        root_stat = directory.lstat()
    except FileNotFoundError:
        return {
            "exists": False,
            "file_count": 0,
            "file_bytes": 0,
            "metadata_sha256": hashlib.sha256(b"[]").hexdigest(),
        }
    if not stat.S_ISDIR(root_stat.st_mode):
        raise ValueError(f"cache root must be a real directory: {directory}")

    entries = []
    file_count = 0
    file_bytes = 0
    for path in sorted(directory.rglob("*")):
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            raise ValueError("cache tree contains a symbolic link")
        if stat.S_ISDIR(metadata.st_mode):
            kind = "directory"
        elif stat.S_ISREG(metadata.st_mode):
            kind = "file"
            file_count += 1
            file_bytes += metadata.st_size
        else:
            raise ValueError("cache tree contains an unsupported filesystem object")
        entries.append(
            {
                "path": path.relative_to(directory).as_posix(),
                "kind": kind,
                "mode": stat.S_IMODE(metadata.st_mode),
                "bytes": metadata.st_size if kind == "file" else 0,
                "mtime_ns": metadata.st_mtime_ns,
            }
        )
    encoded = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode()
    return {
        "exists": True,
        "file_count": file_count,
        "file_bytes": file_bytes,
        "metadata_sha256": hashlib.sha256(encoded).hexdigest(),
    }


def cache_snapshot(cache_home, state_home, stats=None):
    result = {
        "cache": directory_snapshot(cache_home),
        "state": directory_snapshot(state_home),
    }
    if stats is not None:
        result["stats"] = stats
    return result


def xdg_environment(cache_home, state_home):
    environment = os.environ.copy()
    environment["XDG_CACHE_HOME"] = str(cache_home)
    environment["XDG_STATE_HOME"] = str(state_home)
    return environment
