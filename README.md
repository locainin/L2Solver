<div align="center">

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/seven-loop/spine/oblique-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/seven-loop/spine/oblique-light.svg" />
    <img alt="L2Solver" src="assets/seven-loop/spine/oblique-light.svg" width="380" />
  </picture>
</p>

**Analyze packet captures, recover artifacts, and audit wired Layer 2 & 802.11 networks.**

`Rust 2024` · `MSRV 1.96+` · `unsafe_code = "forbid"` · `Linux`

<p>
  <a href="#installation">Installation</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#capabilities">Capabilities</a> ·
  <a href="#security-and-architecture">Security &amp; Architecture</a>
</p>

</div>

---

## Installation

Requires **Linux**, **Rust 1.96+**, Cargo, `cc`, and `make`.

```sh
git clone https://github.com/locainin/L2Solver.git
cd L2Solver
cargo xtask install

# Verify the installation
l2solver version --features
l2solver doctor
```

The binaries go in `$CARGO_HOME/bin` (usually `~/.cargo/bin`). Run `cargo xtask uninstall` to remove them. If you install with `--root <DIR>`, use the same prefix when uninstalling.

Use `l2solver --version` to distinguish executables with the same package version. For regression records, `l2solver version --json` includes the running binary's SHA-256 in `executable_sha256`. The value is `null` if the process cannot read its executable.

> Offline analysis runs without root. Live capture and active Layer 2 checks require `CAP_NET_RAW` on their respective helpers.

---

## Quick Start

Replace `traffic.pcapng` with a PCAP or PCAPNG file.

### Audit & inspect captures

```sh
# Show policy findings and passive exposures with packet references
l2solver assess traffic.pcapng --evidence

# Trace MAC/IP, ARP, DNS, and transport relationships across packets
l2solver relationships traffic.pcapng

# HTML report for CI (exit 3 if incomplete, otherwise 4 for confirmed policy failures)
l2solver assess traffic.pcapng --format html --output report.html --evidence --fail-on-findings
```

### Saved capture and report limits

| Command or resource | Limit |
| --- | --- |
| Saved input to `assess`, `history`, `air-history`, `capture fields`, `capture compare` and `capture tcp-range` | 4,294,967,295 records and 2⁶³ − 1 bytes per file. Packet numbers start at 1. The reader validates through the end of the capture. |
| Capture records | 65,535 bytes per frame and 1 MiB per PCAPNG block |
| Wired assessment inventory | 64 interfaces, 65,536 MAC facts, 16,384 forensic records and 1,024 DNS messages |
| Evidence in a wired assessment | 131,072 packet references and up to 256 embedded packets totaling at most 4 MiB |
| Wired assessment JSON | 32 MiB per report including the final newline |
| `history` and `air-history` | 4,096 occupied windows, each 1,000 ms by default |
| `aggregate` | 2–16 sensor reports, each at most 32 MiB |
| `evidence` | Up to 1 GiB of combined payloads, 256 artifacts and 1,024 links. PEM keys must be nonempty and at most 64 KiB. |
| `extract` and `refine` | Recovery memory defaults to automatic sizing on Linux and 512 MiB elsewhere. Stage files default to 2 GiB. Refinement allows 4 GiB of source reads by default. |

The streaming commands keep their own retention limits. The library's default `CaptureSource::new` reader still limits input to 1,000,000 records and 256 MiB. A recovery memory budget covers the specified work and does not cap total process RSS.

Linux builds with `workbench` ask jemalloc to use regular pages for application data. This can reduce peak RSS on hosts that automatically allocate transparent huge pages. For large inventories, the host page policy can improve CPU time at the cost of more memory. To compare one run with that policy, use `_RJEM_MALLOC_CONF=thp:default l2solver assess traffic.pcapng --format json`. The override applies only to that process.

**Wired JSON** defaults to the full schema 8 report. An oversized report exits 1 without emitting a partial document or replacing a destination. To keep counts and outcomes for a large inventory, request a summary explicitly.

```sh
l2solver assess traffic.pcapng --format json --summary-only --output summary.json
l2solver report-validate summary.json
```

Schema 9 identifies the summary with `report_kind = "wired_summary"`. It retains frame and protocol counts, finding IDs and verdicts, exposure IDs, severities, quality, limits and completion status. The `omitted` field lists the excluded details, including the inventory, policy, coverage and packet evidence. Summary mode runs the same policy checks and accounts for the same retention limits. It skips building packet references, copying raw evidence and formatting individual communication and ARP rows. The summary uses the same exit status and works with `report-validate`, `aggregate` and the local report service. Check `analysis_complete` and `resource_limits.reached` separately. Exhausting optional packet storage alone can leave analysis complete.

**History exit status** describes source collection by default. Frames beyond the window limit still contribute to totals. Check `unbinned_limit` in wired JSON or `overflow_frames` in wireless text. Add `--strict-windows` to return 3 on window overflow while preserving the report. Increase `--window-ms` to cover a longer interval. Untimed frames have separate counters.

```sh
l2solver history traffic.pcapng --strict-windows --window-ms 2000
l2solver air-history wlan.pcapng --strict-windows --window-ms 2000
```

### Recover artifacts and investigate captures

| Goal | Start here |
| --- | --- |
| Recover native downloads and carve files | `l2solver extract traffic.pcapng -o recovered` |
| Assemble related transfers and follow nested captures | `l2solver investigate traffic.pcapng -o case` |
| Find blocked transfers and child captures | `l2solver unresolved case --summary` |
| Check a published result against its input | `l2solver verify recovered --source traffic.pcapng` |
| Examine a standalone file | `l2solver refine suspect.bin --dry-run` |
| Select packets, inspect nodes or apply an explicit recipe | `l2solver workbench --help` |

A workbench capture index stores packets for reconstruction. Create one with `l2solver workbench index traffic.pcapng --directory packets` and inspect it with `l2solver workbench indexed packets relationships`. The separate `l2solver index case -o search.db` command indexes a published investigation for searching.

**Memory.** On Linux, `--memory-limit auto` takes one quarter of the smaller of `MemAvailable` and the remaining headroom under each visible cgroup v2 high or maximum limit. It rounds down to a power of two in MiB. For example, 14 GiB available gives a 2 GiB recovery budget. This is a ceiling for tracked allocations. Streams, candidate files, evidence and parallel work can together exceed the capture size. Check `summary.txt` for the selected budget. Use an explicit value such as `--memory-limit 2GiB` for repeatable settings across runs. A change in the resolved budget can require `--refresh` for an existing output directory.

**Worker count.** `--jobs` sets an upper bound. Before starting the pool, extraction limits workers to the available CPUs and one worker per 64 MiB of execution memory, with a minimum of one. This leaves room for the index, native Cases and reports. The pool size does not reserve those bytes. Each worker still needs admission against measured pressure and live allocations.

**TCP coverage.** The default per-range limits are 4 MiB and 4,096 observations, including control packets and retransmissions. The application parsers accept contiguous inputs up to the same 4 MiB ceiling. Ordinary evidence nodes retain up to 4,096 source ranges. HTTP bodies can reference a separate input-range receipt and retain exact dechunked source mappings within the Case budget. The HTTP parser counts up to 65,536 data chunks separately from its 256 message, header and trailer entries per direction. The overall Case limit stays at 131,072 ranges. Older readers that enforce the previous 1,024-range ceiling can reject evidence containing larger nodes.

**Adaptive discovery.** Normal and deep recovery use the resolved memory budget to size the pending task queue, record learning sample and field-pair search. The fast profile keeps its smaller search limits. It uses native boundaries for completely covered HTTP messages, strictly recognized SMTP exchanges and validated decoded ustar archives. The evidence records the framing choice. Unrecognized or partially covered streams, explicit interpretations and the normal and deep profiles keep general wire framing. When testing record identifiers, a unique prefix rules out every wider identifier at that offset. The tool spends the remaining checks on other offsets. A larger budget cannot supply missing sessions or remove evidence graph limits.

**HTTP chunk limits.** Fast recovery skips speculative wire framing on a single recognized HTTP response when its parser receipts confirm chunk exhaustion. The original stream and unparsed suffix remain available. The export stays partial. To try broader framing, repeat extraction into a fresh directory with `--profile normal` or `--profile deep`. Both keep the same native parser limits.

**Framing evidence.** Bootstrap reports keep the first 256 ranges per candidate by default. For longer runs, `additional_fixed_frames` counts consecutive frames of the stated fixed size. For variable sizes, decode `additional_lengths_uleb128_hex` as hex bytes containing unsigned LEB128 lengths. Start at the end of the last explicit range (zero if absent) and advance by each length. `omitted_frames` counts only ranges absent from both representations. The trailing partial range stays separate.

**Repeating a search under different memory budgets.** Set `--memory-limit` to the same explicit value for each extraction to freeze memory-dependent search settings. For example, `--memory-limit 512MiB --execution-memory-limit 128MiB` uses the 512 MiB analysis plan with a 128 MiB budget for tracked allocations. The execution override applies only to the current invocation. If the budget is too small, work may still block. The job records its actual budget and peak separately from the plan. Existing valid outputs can be reused, so compare fresh output paths when measuring runs.

**Disk-backed framing.** Dense fixed-width TCP partitions and delimiter runs with verified uniform spacing can use private scratch files and a SQLite queue under export staging. The executor checks the spooled bytes against the source, retains the final short tail separately and visits pending partitions in round-robin order. The input, offsets, hashes and ordered queue survive through a compatible recovery checkpoint. The scheduler checks each row against its digest and cursor, then reconciles the number of rows before saving or draining the queue. Scratch files close when their work finishes. An ordinary `--no-cache` run discards the recovery state when the process exits. Use an explicit workspace to keep it.

A `framing_evidence_page` describes consecutive frames. Frame numbers start at zero. Frame `i` starts at `stream_start + (i - first_frame) * frame_width` in the input. One-byte hypotheses use a mapped representative for each distinct byte where the graph budget permits. Denser partitions can use a fully indexed interval with its own analysis receipt. For wider partitions the scheduler shares the available graph budget across discovery groups and framing rules. A bounded prefix goes through individual analysis and the remaining occurrences receive file checks in pages of at most 4 KiB. Explicit recipes and record schemas keep individual inputs.

**Interpreting a file check.** A `framing_analysis` receipt covers the half-open interval from `first_frame` to `end_frame`. The sum of `content_negative`, `scheduled_children` and `inconclusive` equals its length. A negative refers only to the file checks performed. A scheduled child has its own evidence and may still fail validation. The `bitmap_hex` field of a `framing_search_gaps` record identifies inconclusive transforms. Decode the hex pairs in order. Bit zero of the first byte corresponds to `first_frame`, with one bit per ordinal and the least significant bit first. Inspect `unexamined_frame_occurrences`, `inconclusive_frame_transforms`, `record_learning_frames_not_sampled` and `omitted_record_input_frames` separately in `discovery_coverage.recovery`. One occurrence can be included in several categories.

**Record coverage.** The `paged_inputs` section of a discovery report describes the original fixed-width runs and any selected frames beyond the learning sample. An existing family selector can select an indexed frame even when its session contributed no matching prefix. Frames skipped during learning can still be tested during application. A missing schema, a failed parse and unavailable inputs have different meanings. For larger fixed-width families, a `record_application_run` can describe the source, frame layout and frozen selector without a node for each selected frame. Parse receipts retain original frame ordinals, including rejected records. A short final fragment stays outside the complete-frame index. Sampling, per-session parsing limits and resource admission can still leave analysis incomplete.

The `record_applications` counters in the recovery ledger report assemblies, selected inputs, parsed records, rejected inputs and pages. Each application of a rule counts separately. A resumed rule checks its cursor against its original source before continuing.

**Record provenance.** Use `record_assembly` and the parse receipt for ordered inputs, schema, group identifiers and contradictions. Dense, unresolved candidates with one record per frame can share a node when their ordered source frames, group ordinal and output bytes agree. The node identifies its first receipt. Follow each `derived_from` edge and use the same `group_index` to inspect the other interpretations. For embedded files in mapped TCP runs, packet ranges refer to the exact source bytes. Derived files retain the operation path when direct byte offsets are unavailable.

**Independent checks.** Run `l2solver verify-extract DIRECTORY` on a copied package. Add `--source CAPTURE` to verify the input and `--manifest-sha256 DIGEST` to compare against a separately retained manifest digest. A successful check returns 0 for a complete export, 3 for a partial export or incomplete hashes, and 1 for a verification error. The JSON fields distinguish the export status, hash completeness and source verification. `exact_frame_coverage` means that the verifier could reconcile the recorded frame intervals exactly. Check the separate omission and inconclusive counts even when it is true. Older packages with insufficient interval detail and packages missing whole Cases report false. Verification checks consistency with the recorded evidence. It cannot establish who acquired the capture or prove every possible interpretation was searched.

**Recovery accounting.** Evidence version 8 records counts for each scheduler task type and state in `scope.recovery_ledger` for each Case. The verifier reconciles those counts with `discovery_coverage.recovery.stages` and checks work budgets and frame totals. A complete export cannot have queued, running, context-pending, omitted or resource-exhausted tasks. In the verifier's JSON, `recovery_ledger_verified` is false for earlier formats or when whole Cases are omitted. A verified ledger can describe a partial export. Large verification indexes use private temporary SQLite storage, so allow free space in the system temporary directory.

**Progress and diagnostics.** `--progress json` writes newline-delimited snapshots to standard error. Each snapshot includes cumulative counters and bounded transition samples. `recovery_transitions.funnel_omission_reasons.progress_view` counts cohort rows left out of that display only. In the published `manifest.json`, read `recovery_diagnostics` if present, otherwise `l2solver_result.job.recovery_transitions`. The separate field preserves retained cohort details when they exceed the receipt's metadata limits. Check the reported omission reasons and per-cohort limits for any details unavailable during recovery.

**File recovery.** L2Solver searches contiguous data and selected archive members for PDF, GIF, JPEG, boxed JPEG XL, RIFF/WAVE, MP3 and MP4 boundaries. It checks structure without decoding pixels or playing media. A bare JPEG XL signature is a hint only on an already bounded object. Complete HTTP bodies, FTP candidates and validated archive members retain their original bytes even when the type is unknown. The summary and manifest flag conflicting member extensions, some one-byte header differences and possible GIF or JPEG files with replaced headers. The exporter never repairs the original bytes.

An `extract` exit status of **3** means the export is partial. Check the incomplete components at the top of `summary.txt`. The human-readable limitations report puts recovery coverage first and groups repeated Case caveats by reason. Match the listed Case ordinals to headers in `evidence.jsonl.gz` for the original observations. If a protocol parser reaches a separate limit, `limitations.txt` identifies the parser and the limit. The `application_checks` evidence records the untested ranges. If `recovery_memory` appears, retry with `l2solver extract traffic.pcapng --output recovered --refresh --jobs 1`. The previous export is retained. A capture with missing packets can remain partial even after a successful retry.

`--no-cache` skips shared recovery cache reads and writes. An existing matching output directory can still be reused. Use `--refresh` to recompute it.

**Decoded archives.** In the fast profile, an independently decoded POSIX ustar archive can supply its own frame boundaries. The reader validates the whole archive before accepting any members. It retains the original bytes and member offsets and schedules each nonempty member for content analysis. Incomplete archives, unsupported headers and shared learning cohorts keep generic framing. Normal and deep profiles retain the speculative search over the original decoded bytes. Explicit framing selections remain available.

**Continuing an investigation.** The default private workspace is `case.job`. Use `l2solver resume case.job` after an interruption or `l2solver extend case.job -o deeper --max-depth 12` to keep the original result and follow more levels. See [collection recovery, storage, search and provenance](docs/capture-regressions.md) for the workflow.

**ZIP integrity.** The ordinary extraction summary groups observations by ZIP payload digest. A containing stream can have a nonzero prefix and a different full file hash. Check verified, failed and unchecked member counts before relying on the container. A CRC warning applies even when the structure is recognized.

**Resuming an extraction on Linux.** Use separate paths for the original capture, a new private job directory and the published output. The parent directories must exist. The first command below creates a durable job. Run the second after an interruption. The final command checks the exported package without the workspace.

```sh
l2solver extract --workspace case.job --no-cache traffic.pcapng -o recovered
l2solver extract --resume case.job --jobs 1
l2solver verify-extract recovered --source traffic.pcapng --json
```

The workspace name first appears with its source-bound plan. An interruption before that commit can leave a private staging directory. Restart with the original command if the job name is absent. The workspace stores original paths, the source SHA-256, resolved memory budget, profile, analysis versions and tool settings in `plan.json`. Resume restores that plan. Use `--jobs` to change worker count and `--execution-memory-limit` to change the working budget for one attempt. For example, `l2solver extract --resume case.job --execution-memory-limit 4GiB` retries with a 4 GiB budget and the original search settings. Only one process may open a job for writing. Keep the original paths available. `status.json` records the attempt number, state and reuse count. A published attempt also records completeness and the manifest SHA-256. Retain a copy of that digest independently. Before replacing the output, the job records the candidate digest in `staged_publication` and keeps the previous digest. If interrupted during replacement, resume accepts an existing package matching either recorded publication. A hard stop can leave the state marked `running` until the next attempt.

Recovery stage 52 uses checkpoint version 15. At the end of a cross-session application, a due checkpoint retains the applied cohort and remaining budgets. Resume can advance to the next cohort or publish the finished result. It records an ordered disposition for each scheduler candidate and counts grouped negative frame checks separately. The verifier checks those counts against the decoder links in each Case. The native cache uses version 11 for 64-bit extraction and version 10 for standalone workbench operations. On 64-bit systems, disposable, shared-cache and workspace extraction share the same graph limits. Cases beyond the legacy node, blob, mapping, detail or relationship limits require SQLite for checkpoints and worker handoff. The same applies when a live Case moves a large compressed report to a private file. SQLite preserves those bytes in checked chunks. Start a new workspace for a job created with an incompatible analysis version. Keep the previous workspace and publication until their contents have been checked. The verifier can still read supported older packages.

Plain resume verifies and reuses an existing complete result. If a partial package records a recovery memory denial, resume retries the unfinished work. An explicit `--execution-memory-limit` also retries a verified partial result. Completed stages remain available, and the prior package stays in place until the next one is ready. A partial result caused by the frozen analysis policy can remain partial with more memory.

Extraction from a regular file pins its SHA-256 and streams every admitted Case into the evidence sidecar, including runs with caching disabled. Allow disk space for evidence to grow larger than the capture. Standard input retains a 512 MiB aggregate sidecar budget. A failed write aborts publication. With a workspace, previously committed stages remain available for retry.

The workspace can contain copies of sensitive bytes and can grow well beyond the capture size. It stays outside the shared cache and survives shared cache pruning. Allow space for private staging, the last good generation and its replacement. The initial `--cache-max-bytes` setting also bounds a workspace checkpoint, including its graph, even with `--no-cache`. The default is 2 GiB. Resume preserves that setting. Keep the job through verification. A successful restart cannot supply bytes missing from the input. See [forensic storage and qualification](docs/forensic-recovery-architecture.md) for the operating limits.

> [!CAUTION]
> **Treat recovered files as untrusted.** Review `recovered/summary.txt` and `recovered/manifest.json` before opening extracted files.

### Wi-Fi, baselines & bounded Linux Layer 2 checks

```sh
# Evaluate an 802.11 wireless capture against a security policy
l2solver wifi assess wlan.pcapng --policy wifi-policy.json --format html --output wifi.html

# Create a golden network baseline and detect drift (exits 4 on change)
l2solver baseline create golden.pcapng baseline.json
l2solver baseline compare baseline.json current.pcapng --fail-on-change

# Passive observation or bounded active STP assessment on Linux (dual consent required for TX)
l2solver active stp observe -i eth0 --timeout-ms 5000
l2solver active stp guard-assess -i eth0 --allow-superior-bpdu --dedicated-interface
```

---

## Capabilities

- **Passive L2/L3/L4 auditing** — Decodes 25+ wired protocols across PCAP/PCAPNG, diffs baselines, and outputs Text, JSON, HTML, NDJSON, or CSV with CI exit gating.
- **Forensic workbench & recovery** — Streams multi-GiB captures into a hardened SQLite index, reassembles IP/TCP streams, carves and validates archives & binaries under zip-bomb budgets, runs explicit decode recipes, and supports optional TShark enrichment (`--tls-keylog`).
- **Bounded active L2 (Linux)** — 40+ typed observe and active checks across switching, redundancy, DHCP, 802.1X/MACsec, VLAN/QinQ, MPLS/VXLAN, IPv6 NDP, and HMAC canaries with dual consent and mandatory cleanup frames ([red-team parity](docs/red-team-parity.md)).
- **802.11 wireless assessment** — Decodes Radiotap and RSN/WPA2/WPA3/PMF/WPS frames, evaluates 20 exposures & policy checks, and queries Linux `nl80211` read-only.

<details>
<summary>Supported protocols &amp; command groups</summary>

- **Wired protocols:** Ethernet II, 802.3, 802.1Q/802.1ad QinQ, ISL, MPLS, Linux SLL/SLL2, STP/RSTP/MSTP/PVST+, LLDP/LLDP-MED/DCBX, CDP, DTP, VTP, LACP/PAgP/UDLD, 802.1X/EAPOL/MKA, ARP, IPv4/IPv6, ICMPv6 ND/RA, IGMP/MLD, HSRP/VRRP/GLBP, BGP EVPN Type 2, TCP/UDP, DHCPv4/v6, DNS/mDNS/SSDP/NetBIOS.
- **Recovery & carving:** HTTP/1, FTP, DNS-TCP, SMB2, ZIP, PNG, PE, ELF, ASN.1 DER, `aes_gcm`, `scrypt`, `xor_repeat`, `zlib`/`gzip`, bit-plane carriers.
  - PNG recovery works by default. Pixel analysis requires `image-analysis`, included in the standard install and Linux package.
- **Offline commands:** `assess`, `wifi assess`, `relationships`, `capture`, `baseline`, `policy`, `history`, `air-history`, `controls`, `report-validate`.
- **Recovery and review** — Run `l2solver --help` for task groups and `l2solver workbench --help` for individual evidence operations.
- **Active & ops commands:** `active`, `interfaces`, `aggregate`, `evidence`, `playbook`, `daemon`, `reports`, `version`, `doctor`, `completions`.

</details>

---

## Security and Architecture

L2Solver forbids `unsafe` in its own Rust code. The CLI runs unprivileged and delegates packet socket access to separate Linux helpers. The processes communicate over Unix sockets and verify peer identity with `SO_PEERCRED`.

| Binary | Role | Privilege |
| :--- | :--- | :--- |
| **`l2solver`** | Primary CLI | Unprivileged |
| **`l2solver-active`** | Standalone active L2 CLI | Unprivileged |
| **`l2-capture-helper`** | Linux receive-only capture | Drops `CAP_NET_RAW` pre-read |
| **`l2solver-active-helper`** | Linux typed active checks | Drops caps post-bind |

<details>
<summary>Helper hardening details</summary>

- **`l2-capture-helper`** — Pinned via `O_PATH | O_NOFOLLOW`, verified with `SO_PEERCRED`, runs with `PR_SET_NO_NEW_PRIVS` and `PR_SET_DUMPABLE=0`, opens a non-promiscuous `AF_PACKET` socket pinned to `nsfs`/`sysfs`, and has no transmit opcode in its wire protocol.
- **`l2solver-active-helper`** — Rejects arbitrary raw frames, accepts only sealed typed intent tags (`1..=64`), attaches narrow cBPF filters, revalidates netns/sysfs/interface identity before every transmit, enforces pacing, and sends mandatory restoration/withdrawal frames on exit or cancellation.

</details>

---

On Linux with a systemd user session, run [the extraction regression suite](scripts/test-extraction.sh) with `scripts/test-extraction.sh`. It starts the tests in a neutral scope inside the current slice so the TShark tests can exercise both permitted and refused launches. Use `scripts/test-extraction.sh --scale` for the generated flow sweep and `scripts/test-extraction.sh --graph-scale` for optimized graph qualification.

Run `scripts/test-extraction.sh --qualification` on Linux with repository and generated inputs. It runs the workbench and extraction test targets, both graph scale tests, frame screening, the memory sweep, workspace interruption and relational analysis. The large tests use temporary disk space. The optional [capture regressions](docs/capture-regressions.md) run separately.

Run `l2solver --help` or `l2solver <command> --help` for full usage.

**Exit codes:** `0` ok · `1` error · `2` usage · `3` incomplete / budget limit · `4` findings or baseline drift · `130` interrupted

See [NOTICE-JEMALLOC](NOTICE-JEMALLOC) for the BSD/MIT license terms covering the bundled `jemalloc` allocator (`tikv-jemallocator`).
