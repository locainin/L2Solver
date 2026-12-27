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

Run `l2solver --help` or `l2solver <command> --help` for full usage.

**Exit codes:** `0` ok · `1` error · `2` usage · `3` incomplete / budget limit · `4` findings or baseline drift · `130` interrupted

See [NOTICE-JEMALLOC](NOTICE-JEMALLOC) for the BSD/MIT license terms covering the bundled `jemalloc` allocator (`tikv-jemallocator`).
