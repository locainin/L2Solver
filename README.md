<div align="center">

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/seven-loop/spine/oblique-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/seven-loop/spine/oblique-light.svg" />
    <img alt="L2Solver" src="assets/seven-loop/spine/oblique-light.svg" width="380" />
  </picture>
</p>

**Analyze packet captures, recover artifacts, and audit wired Layer 2 & 802.11 networks.**

`Rust 2024` · `MSRV 1.96+` · `unsafe_code = "forbid"` · `Offline PCAP/PCAPNG & Linux`

<p>
  <a href="#installation">Installation</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#run-the-benchmarks">Benchmarks</a> ·
  <a href="#capabilities">Capabilities</a> ·
  <a href="#security-and-architecture">Security &amp; Architecture</a>
</p>

</div>

---

## Installation

Requires **Rust 1.96+**, Cargo, `cc`, and `make`. Installs `l2solver` with all supported production features for your platform (plus Linux helpers) into `$CARGO_HOME/bin` (default `~/.cargo/bin`; pass `--root <DIR>` for a custom prefix).

```sh
git clone https://github.com/locainin/L2Solver.git
cd L2Solver
cargo xtask install
```

Verify the install:

```sh
l2solver version --features
l2solver doctor
```

Uninstall:

```sh
cargo xtask uninstall
```

Use the same `--root <DIR>` for installation and removal. The installer tracks filenames in `bin/.l2solver-installed`. Upgrades and removal also affect local replacements at those paths.

> Offline analysis runs without root. Linux live capture and active Layer 2 probing require `CAP_NET_RAW` on the helper binaries; see `scripts/install.sh` and `scripts/system_install.py` for audited `/usr/local` deployment with rollback and shell completions.

---

## Quick Start

Replace `traffic.pcapng` with any PCAP or PCAPNG capture. All offline workflows run without root access.

### Audit & inspect captures

```sh
# Findings with packet numbers and evidence index
l2solver assess traffic.pcapng --evidence

# Generate a standalone HTML report and exit 4 on confirmed findings (CI gating)
l2solver assess traffic.pcapng --format html --output report.html --evidence --fail-on-findings

# Trace MAC/IP, ARP, DNS, and transport relationships across packets
l2solver relationships traffic.pcapng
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

> [!CAUTION]
> **Treat recovered files as untrusted.** HTTP and FTP payloads, carved binaries, and archive members may be malicious. Review `recovered/summary.txt` and `recovered/manifest.json` before opening extracted files.

---

## Run the benchmarks

The benchmark tools stay in the repository. To repeat the Linux CI workload from a checkout, use Python 3.11+, GNU `time`, and an installed `l2solver` on your `PATH`.

```sh
python3 -m benchmarks.cli_resources --binary "$(command -v l2solver)" --suite --records 10000
```

The suite generates its own captures and prints JSON with throughput, elapsed time and peak memory. Compare runs on the same machine with the same build profile and feature set.

---

## Capabilities

- **Passive L2/L3/L4 auditing** — Decodes 25+ wired protocols across PCAP/PCAPNG, diffs baselines, and outputs Text, JSON, HTML, NDJSON, or CSV with CI exit gating.
- **Forensic workbench & recovery** — Streams multi-GiB captures into a hardened SQLite index, reassembles IP/TCP streams, carves and validates archives & binaries under zip-bomb budgets, runs explicit decode recipes, and supports optional TShark enrichment (`--tls-keylog`).
- **Bounded active L2 (Linux)** — 40+ typed observe and active checks across switching, redundancy, DHCP, 802.1X/MACsec, VLAN/QinQ, MPLS/VXLAN, IPv6 NDP, and HMAC canaries with dual consent and mandatory cleanup frames ([red-team parity](docs/red-team-parity.md)).
- **802.11 wireless assessment** — Decodes Radiotap and RSN/WPA2/WPA3/PMF/WPS frames, evaluates 20 exposures & policy checks, queries Linux `nl80211` read-only, and includes an offline radio simulator.

<details>
<summary>Supported protocols &amp; command groups</summary>

- **Wired protocols:** Ethernet II, 802.3, 802.1Q/802.1ad QinQ, ISL, MPLS, Linux SLL/SLL2, STP/RSTP/MSTP/PVST+, LLDP/LLDP-MED/DCBX, CDP, DTP, VTP, LACP/PAgP/UDLD, 802.1X/EAPOL/MKA, ARP, IPv4/IPv6, ICMPv6 ND/RA, IGMP/MLD, HSRP/VRRP/GLBP, BGP EVPN Type 2, TCP/UDP, DHCPv4/v6, DNS/mDNS/SSDP/NetBIOS.
- **Recovery & carving:** HTTP/1, FTP, DNS-TCP, SMB2, ZIP, PNG (`image-reachability`), PE, ELF, ASN.1 DER, `aes_gcm`, `scrypt`, `xor_repeat`, `zlib`/`gzip`, bit-plane carriers.
- **Offline commands:** `assess`, `wifi assess`, `relationships`, `capture`, `baseline`, `policy`, `history`, `air-history`, `controls`, `report-validate`.
- **Workbench commands:** `extract`, `refine`, `cache`, `workbench {index, indexed, build, stream, query, records, decode, expand, image-reachability, carrier*, tshark, endpoint, journal, correlate, review}`.
- **Active & ops commands:** `active`, `interfaces`, `aggregate`, `evidence`, `playbook`, `daemon`, `reports`, `version`, `doctor`, `completions`.

</details>

---

## Security and Architecture

All parsing, indexing, auditing, and reporting run unprivileged in 100% safe Rust (`unsafe_code = "forbid"`). Linux packet sockets sit behind an `AF_UNIX` + `SO_PEERCRED` boundary in minimal helpers that drop capabilities immediately after binding.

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

Run `l2solver --help` or `l2solver <command> --help` for full usage.

**Exit codes:** `0` ok · `1` error · `2` usage · `3` incomplete / budget limit · `4` findings or baseline drift · `130` interrupted

See [NOTICE-JEMALLOC](NOTICE-JEMALLOC) for the BSD/MIT license terms covering the bundled `jemalloc` allocator (`tikv-jemallocator`).
