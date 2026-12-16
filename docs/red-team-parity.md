# Yersinia red-team parity

This document is the implementation ledger for active Layer 2 assessments. The
comparison target is Yersinia 0.8.2 as documented by its man page and upstream
attack list. A row is complete only when L2Solver has a real wire encoder, a
typed privileged-helper intent, bounded execution, packet-backed evidence, CLI
output, and regression coverage.

## Definition of done

Every Yersinia attack row has an L2Solver assessment that exercises the same
network control or proves the same weakness on real Linux packet sockets. The
assessment must report an observed outcome instead of treating successful
transmission as proof. Sustained or destructive attacks use finite budgets and
must not expose an arbitrary frame or unrestricted flood primitive.

## Baseline

| Protocol | Yersinia 0.8.2 attack surface | L2Solver baseline | State |
| --- | --- | --- | --- |
| STP | Configuration BPDU, TCN BPDU, both floods, root claim, other-role claim, dual-homed root/MITM | End-to-end priority-zero Configuration BPDU and TCN assessments; bounded multi-identity and alternate-role cores; MSTP and PVST+ cores | Bounded control-plane coverage; unrestricted floods and dual-homed forwarding are deliberately excluded |
| CDP | Raw advertisement, neighbor-table flood, virtual device | End-to-end custom advertisement and deterministic 2–16 identity load; richer typed profile/refresh core | Bounded equivalent implemented; table exhaustion is not claimed without device telemetry |
| HSRP | Raw advertisement, become active, active-router MITM | End-to-end Coup, Active Hello, and gratuitous-ARP sequence; learned-profile maintenance core | Role-claim coverage implemented; transparent traffic forwarding/MITM is deliberately excluded |
| DHCPv4 | Raw packet, Discover starvation, rogue server, Release exhaustion | End-to-end 2–16 identity Discover load, exact one-client Discover→Offer→Request→ACK/NAK server exchange, and one-shot DHCPRELEASE | Bounded typed equivalents implemented; unbounded starvation/exhaustion is deliberately excluded |
| DTP | Raw advertisement, enable trunking | End-to-end three-frame Dynamic Desirable assessment plus peer-adaptive typed core | Bounded typed assessment implemented |
| 802.1Q | Raw tagged frame, double-tagged frame, tagged ARP poisoning | End-to-end authenticated single- and double-tag canaries; typed tagged ARP claim/restoration and provider-QinQ cores | Encapsulation reachability is end to end; ARP mutation remains core-only |
| VTP | Raw advertisement, delete all VLANs, delete one VLAN, add one VLAN, Catalyst crash | End-to-end VTPv1/v2 Summary→Subset add-one, delete-one, and delete-all transactions with complete database/TLV preservation | Database transactions implemented; malformed crash payload is deliberately excluded |
| 802.1X | Raw EAPOL packet, two-interface MITM | End-to-end EAPOL-Start and bounded transparent relay with strict peer identities and terminal correlation; EAPOL-Key posture core | Bounded relay implemented; credential/key forgery is excluded |
| MPLS | TCP, UDP, and ICMP over single and double label stacks | End-to-end UDP, TCP SYN, and ICMP Echo under one or two typed labels | Implemented as bounded exact transports |
| ISL | No upstream Yersinia attack implementation | Receive-only monitor plus authenticated active-canary core | Upstream parity; active canary is an additional core capability |

This working tree implements bounded typed equivalents for the meaningful
state-changing actions in every Yersinia protocol family. It does not expose
Yersinia's arbitrary raw-packet editor, indefinite floods, malformed Catalyst
crash action, or transparent dual-homed traffic forwarding. Those are explicit
design exclusions rather than placeholders. A protocol core is not called
end-to-end until it also has helper reconstruction, CLI exposure, packet-backed
evidence, and regression coverage.

## Post-Yersinia Layer 2 coverage

| Capability | Current level | Boundary |
| --- | --- | --- |
| IPv6 Router Advertisement Guard assessment | Core | Plain and Destination-Options RA, finite withdrawal, no fragmented NDP |
| DHCPv6 Shield assessment | Core | Typed Advertise/Reply correlation |
| NDP Override assessment | Core | Claim and restoration frames |
| LLDP-MED network-policy assessment | Core | Voice and voice-signaling policy refresh |
| LACP assessment | Core | Exact typed finite partner/system advertisements |
| MACsec/MKA posture | Core | EAPOL/MKA posture only; no keys or ICV forgery |
| EAPOL-Key posture and relay | Core | Pinned finite relay; no credential derivation |
| VXLAN VNI and MAC-mobility assessment | Core | Authenticated injection and bounded 2–8 identity mobility |
| Provider QinQ | Core | Per-tag TPID, PCP, DEI, intact/outer-pop/all-pop classification |
| VRRPv3 IPv4/IPv6 | Core | Finite advertisements and priority-zero withdrawal |
| PPPoE discovery | Core | Host-Uniq-correlated PADI/PADO; no session hijacking |
| PAgP | Core | Bounded typed negotiation posture |
| UDLD | Core | RFC 5171 typed Probe/Echo with exact checksum and peer correlation |
| GLBP | Core | Strict monitor and unauthenticated learned-profile Hello; no takeover claim |
| MSTP and PVST+ | Core | Bounded region/VLAN-specific control-plane assessments |
| DCBX ETS/PFC/Application Priority | Core | Typed posture and finite LLDP advertisements |
| EVPN Route Type 2 and MAC Mobility | Read-only analyzer | No BGP session or route injection |

## Delivery order

1. Double-tagged authenticated VLAN-hop assessment
2. Active DTP trunk-negotiation assessment
3. STP edge-port, BPDU-Guard, Root Guard, and root-election assessment
4. CDP virtual-device acceptance assessment
5. HSRP election-resilience assessment
6. Controlled DHCP rogue-server and lease-control assessments
7. MPLS single/double-label authenticated transport assessments
8. VTP and 802.1X stateful assessments where a packet-backed verdict is possible
9. Finite availability-control trials for the Yersinia flood cases

## Design constraints

- Each operation is a distinct typed intent reconstructed by the privileged helper
- Interface identity and mutable link scope are revalidated immediately before transmission
- Packet, byte, rate, and deadline budgets are part of the intent
- Spoofed values are explicit typed fields and are included in the evidence record
- No command accepts arbitrary frame bytes or an unbounded transmit loop
- Silence is inconclusive unless a complete loss-free control observation makes it evidence

## Implemented active assessments

### Double-tagged VLAN hop

`canary assess --outer-vlan <VID> --inner-vlan <VID>` emits one authenticated
canary with two exact 802.1Q headers. The helper reconstructs both VLAN IDs and
the signed payload, refuses VLAN subinterfaces, and admits only that frame. A
separate receiver admits the exact double-tag stack, a target-VLAN single-tag
egress, or an access-port untagged egress. Linux auxiliary VLAN metadata remains
scoped to either configured VLAN. In every form the receiver requires the exact
per-run HMAC before declaring arrival; transmit success alone is not a hop verdict.

### DTP trunk negotiation

`dtp negotiate` emits exactly three DTPv1 Dynamic Desirable advertisements to
the Cisco multicast group. The frame contains the Cisco SNAP PID, a bounded
operator domain, status `0x03`, 802.1Q trunk type `0xa5`, and the selected local
MAC as sender ID. The helper independently reconstructs the frame, enforces the
declared interval, and admits no fourth send. Advertisements observed during the
window that claim a trunk or negotiable administrative state are findings;
silence remains inconclusive.

### STP guard and root election

`stp guard-assess` emits exactly three classic 802.1D Configuration BPDUs with
priority zero and the selected local MAC as root and bridge ID. An interface-down
event is reported as a guard response. An inbound priority-zero root claim that
matches the probe is a finding. Other decoded root advertisements are reported
only as peer observations, not as proof that the superior claim was resisted;
silence remains inconclusive because it cannot distinguish filtering, Root
Guard, BPDU Guard, or lack of STP visibility.

### CDP virtual device

`discovery advertise-cdp` emits exactly three checksum-valid `CDPv2`
advertisements with bounded printable Device ID and Port ID fields, Router
capability, and a 180-second hold time. The helper reconstructs both identities
and the frame, enforces 100-millisecond spacing, and admits no fourth send.
Runtime output reports socket acceptance separately from physical delivery and
does not claim that a neighbor table was populated without control-plane proof.

### HSRP Active-role election

`hsrp claim-active` emits a checksum-valid priority-255 Coup from the physical
identity, an Active Hello from `00:00:0c:07:ac:<group>`, and a gratuitous ARP
announcing the virtual IPv4 address from that virtual MAC. The helper
reconstructs and admits only those three frames in order. A matching nonlocal
peer Resign is reported as temporally associated observed evidence, not proof
of causality or forwarding ownership. Authentication can be read from a file,
and credential bytes are redacted from debug and structured output.

### STP topology-change notification

`stp tcn-assess` emits exactly three IEEE 802.1D TCN BPDUs with fixed
100-millisecond spacing. A decoded Configuration BPDU with the topology-change
acknowledgement bit is reported as an observed protocol response; the report
does not infer CAM flushing or topology propagation without control-plane data.

### CDP bounded neighbor load

`discovery load-cdp` emits 2 through 16 checksum-valid `CDPv2` advertisements
with deterministic distinct local-unicast source MACs and Device IDs. The
helper authorizes the exact indexed sequence and a 50-millisecond interval.
Completion means the bounded sequence was submitted, not that a switch table
was exhausted or that existing neighbors were evicted.

### DHCP lease release

`dhcp release` emits one exact unicast `DHCPRELEASE` from an assigned client
address to an explicitly identified on-link server MAC and IPv4 address. The
helper reconstructs the DHCP options and admits one send. Because DHCP does not
acknowledge RELEASE, the report requires independent server-side verification
before claiming lease deletion.

### DHCP Discover load and one-client server exchange

`dhcp discover-load` emits an exact deterministic sequence of 2 through 16
DHCPDISCOVER messages with distinct local-unicast client identities and
transactions. `dhcp server-assess` waits for one pinned client/XID Discover,
submits one typed Offer, accepts only the matching Request, then submits one
ACK or NAK. Both operations require disruption and dedicated-interface
acknowledgements at the CLI and helper API, use DHCP-specific receive filters,
and distinguish submitted frames from client or server state changes.

### VTP database transactions

The VTP transaction commands accept an explicit complete database snapshot and
emit exactly one digest-consistent Summary advertisement followed by one
complete Subset advertisement. VTPv1/v2 VLAN records and unknown TLVs are
preserved while add-one, delete-one, and delete-all produce the requested next
revision. The helper reconstructs both ordered frames and admits no third send.
Peer traffic and socket acceptance remain observations; installation on a
switch requires independent control-plane verification.

### MPLS typed transports

`mpls probe` emits one Ethernet MPLS-unicast frame with one or two ordinary
labels and a checksum-valid inner IPv4 UDP, TCP SYN, or ICMP Echo packet. The
helper reconstructs the label stack and typed inner transport, then admits
exactly one send. UDP carries an authenticated canary. Receipt and
authentication remain distinct from transmit acceptance.

### 802.1X bounded relay

The 802.1X relay uses two explicitly dedicated interfaces, preserves learned
peer MAC identities, pins the expected identities after learning, rejects local
reflections and loops, and stops on correlated terminal EAP Success or Failure
or the finite packet/deadline limits. Kernel send acceptance and a terminal EAP
message are not reported as proof of authentication or authorization.

## Sources

- Network World: https://www.networkworld.com/article/765039/cisco-subnet-yersinia-coolest-layer-2-hacking-tool.html
- Yersinia upstream: https://github.com/tomac/yersinia
- Kali Linux package documentation: https://www.kali.org/tools/yersinia/
