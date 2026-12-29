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

### Recover artifacts & index large captures

```sh
# Recover HTTP/FTP payloads, validated archives, and carved files (+ optional TShark enrichment)
l2solver extract traffic.pcapng --output recovered

# Inspect a standalone binary or export directory (preview first with --dry-run)
l2solver refine suspect.bin --dry-run

# Index a multi-GiB capture into bounded SQLite and query DNS-to-destination chains
l2solver workbench index capture.pcapng --directory case-index
l2solver workbench indexed case-index relationships
```

**Memory.** On Linux, `--memory-limit auto` takes one quarter of the smaller of `MemAvailable` and the remaining headroom under each visible cgroup v2 high or maximum limit. It rounds down to a power of two in MiB. For example, 14 GiB available gives a 2 GiB recovery budget. This is a ceiling for tracked allocations. Streams, candidate files, evidence and parallel work can together exceed the capture size. Check `summary.txt` for the selected budget. Use an explicit value such as `--memory-limit 2GiB` for repeatable settings across runs. A change in the resolved budget can require `--refresh` for an existing output directory.

**TCP coverage.** The default per-range limits are 4 MiB and 4,096 observations, including control packets and retransmissions. The application parsers accept contiguous inputs up to the same 4 MiB ceiling. A single evidence node can retain up to 4,096 source ranges. The overall Case limit stays at 131,072 ranges. Older readers that enforce the previous 1,024-range ceiling can reject evidence containing larger nodes.

**Adaptive discovery.** Normal and deep recovery use the resolved memory budget to size the pending task queue, record learning sample and field-pair search. The fast profile keeps its smaller search limits. When testing record identifiers, a unique prefix rules out every wider identifier at that offset. The tool spends the remaining checks on other offsets. A larger budget cannot supply missing sessions or remove evidence graph limits.

**Framing evidence.** Bootstrap reports keep the first 256 ranges per candidate by default. For longer runs, `additional_fixed_frames` counts consecutive frames of the stated fixed size. For variable sizes, decode `additional_lengths_uleb128_hex` as hex bytes containing unsigned LEB128 lengths. Start at the end of the last explicit range (zero if absent) and advance by each length. `omitted_frames` counts only ranges absent from both representations. The trailing partial range stays separate.

**File recovery.** L2Solver searches contiguous data and selected archive members for PDF, GIF, JPEG, boxed JPEG XL, RIFF/WAVE, MP3 and MP4 boundaries. It checks structure without decoding pixels or playing media. A bare JPEG XL signature is a hint only on an already bounded object. Complete HTTP bodies, FTP candidates and validated archive members retain their original bytes even when the type is unknown. The summary and manifest flag conflicting member extensions, some one-byte header differences and possible GIF or JPEG files with replaced headers. The exporter never repairs the original bytes.

An `extract` exit status of **3** means the export is partial. Check the incomplete components at the top of `summary.txt`. If a protocol parser reaches a separate limit, `limitations.txt` identifies the parser and the limit. The `application_checks` evidence records the untested ranges. If `recovery_memory` appears, retry with `l2solver extract traffic.pcapng --output recovered --refresh --jobs 1`. The previous export is retained. A capture with missing packets can remain partial even after a successful retry.

`--no-cache` skips recovery cache reads and writes. An existing matching output directory can still be reused. Use `--refresh` to recompute it.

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
- **Workbench commands:** `extract`, `refine`, `cache`, `workbench {index, indexed, build, stream, query, records, decode, expand, image-reachability, carrier*, tshark, endpoint, journal, correlate, review}`.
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

On Linux with a systemd user session, run [the extraction regression suite](scripts/test-extraction.sh) with `scripts/test-extraction.sh`. It starts the tests in a neutral scope inside the current slice so the TShark tests can exercise both permitted and refused launches.

Run `l2solver --help` or `l2solver <command> --help` for full usage.

**Exit codes:** `0` ok · `1` error · `2` usage · `3` incomplete / budget limit · `4` findings or baseline drift · `130` interrupted

See [NOTICE-JEMALLOC](NOTICE-JEMALLOC) for the BSD/MIT license terms covering the bundled `jemalloc` allocator (`tikv-jemallocator`).
