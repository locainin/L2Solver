//! File-order comparisons of saved Ethernet observations. A difference does not
//! establish a configuration change, elapsed lifetime or physical peer identity.

use super::timing::MAX_KEYS;
use l2_capture::{CapturedFrame, InterfaceId};
use l2_codecs::{CdpLimits, LldpFrame, MAX_CDP_BYTES, decode_cdp, passive};
use l2_core::{EthernetFrame, FrameField, MAX_VLAN_TAGS, VlanTag};
use serde::Serialize;
use std::collections::{BTreeMap, btree_map::Entry};

type Fields = BTreeMap<&'static str, u64>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Stack {
    tags: [(u16, u16); MAX_VLAN_TAGS],
    len: u8,
}

impl Stack {
    fn from_tags(input: &[VlanTag]) -> Self {
        let mut tags = [(0, 0); MAX_VLAN_TAGS];
        let mut len = 0_u8;
        for (slot, tag) in tags.iter_mut().zip(input) {
            *slot = (tag.tpid, tag.tci & 0xfff);
            len += 1;
        }
        Self { tags, len }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Sender {
    interface: InterfaceId,
    source: [u8; 6],
    stack: Stack,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Encapsulation {
    Ethernet(u16),
    Snap([u8; 8]),
    Llc([u8; 3]),
}

impl Encapsulation {
    fn of(frame: &EthernetFrame<'_>) -> Option<Self> {
        Some(match frame.field {
            FrameField::EtherType(kind) => Self::Ethernet(kind),
            FrameField::Length(_) => match frame.payload.first_chunk()? {
                [170, 170, 3] => Self::Snap(*frame.payload.first_chunk()?),
                header => Self::Llc(*header),
            },
        })
    }
}

#[derive(Default, Serialize)]
struct Counts {
    comparisons: u64,
    changed: u64,
    limit: u64,
}

impl Counts {
    // Each table has its own budget so ordinary traffic cannot starve control
    // protocols. Count skipped observations and keep existing keys comparable
    fn slot<'a, K: Ord, V: Default>(
        &mut self,
        table: &'a mut BTreeMap<K, V>,
        key: K,
    ) -> Option<&'a mut V> {
        let full = table.len() >= MAX_KEYS;
        match table.entry(key) {
            Entry::Occupied(entry) => Some(entry.into_mut()),
            Entry::Vacant(entry) if !full => Some(entry.insert(V::default())),
            Entry::Vacant(_) => {
                self.limit += 1;
                None
            }
        }
    }

    fn compare(&mut self, different: bool, event: &'static str) -> Option<&'static str> {
        self.comparisons += 1;
        self.changed += u64::from(different);
        different.then_some(event)
    }

    fn update<K: Ord, V: Eq>(
        &mut self,
        table: &mut BTreeMap<K, Option<V>>,
        key: K,
        value: V,
        event: &'static str,
    ) -> Option<&'static str> {
        let slot = self.slot(table, key)?;
        let different = slot.as_ref().map(|old| old != &value);
        *slot = Some(value);
        self.compare(different?, event)
    }
}

#[derive(Default)]
struct Ports {
    lldp: Option<Vec<u8>>,
    cdp: Option<Vec<u8>>,
}

type Flow = (InterfaceId, [u8; 6], [u8; 6], Encapsulation);
type Domain = (Sender, u64, Vec<u8>);
type Actor = (Sender, [u8; 6], [u8; 2]);

// Private keys and values have no serialization implementation. The codec
// bounds tag depth, identity sizes and the set of projected RA fields
#[derive(Default)]
struct Baselines {
    stacks: BTreeMap<Flow, Option<Stack>>,
    ports: BTreeMap<Sender, Ports>,
    revisions: BTreeMap<Domain, Option<u64>>,
    states: BTreeMap<Actor, Option<(u64, u64)>>,
    routers: BTreeMap<(Sender, passive::NetworkAddress), Option<Fields>>,
}

#[derive(Default, Serialize)]
pub(super) struct Changes {
    vlan_stack: Counts,
    lldp_cdp_port: Counts,
    vtp_revision: Counts,
    lacp_state: Counts,
    ipv6_ra: Counts,
    #[serde(skip)]
    previous: Baselines,
}

impl Changes {
    pub(super) fn observe(
        &mut self,
        packet: &CapturedFrame,
        frame: &EthernetFrame<'_>,
        fields: &Fields,
        lldp: Option<&LldpFrame<'_>>,
    ) -> [Option<&'static str>; 2] {
        if packet.is_truncated() {
            return [None, None];
        }
        // Compare ordered TPID/VID pairs, ignoring per-packet priority and drop eligibility
        let sender = Sender {
            interface: packet.metadata().interface(),
            source: frame.source,
            stack: Stack::from_tags(&frame.vlan_tags),
        };
        let stack_event = Encapsulation::of(frame).and_then(|kind| {
            let flow = (sender.interface, sender.source, frame.destination, kind);
            self.vlan_stack.update(
                &mut self.previous.stacks,
                flow,
                sender.stack,
                "vlan_stack_change",
            )
        });
        [stack_event, self.control(sender, frame, fields, lldp)]
    }

    fn control(
        &mut self,
        sender: Sender,
        frame: &EthernetFrame<'_>,
        fields: &Fields,
        lldp: Option<&LldpFrame<'_>>,
    ) -> Option<&'static str> {
        let data = frame.payload;
        if frame.field == FrameField::EtherType(0x88cc) || fields.contains_key("cdp.version") {
            return self.discovery(sender, frame, lldp);
        }
        if let Some(&revision) = fields.get("vtp.revision") {
            let key = domain(sender, data, fields)?;
            return self.vtp_revision.update(
                &mut self.previous.revisions,
                key,
                revision,
                "vtp_revision_change",
            );
        }
        if let Some(&actor) = fields.get("lacp.actor_state") {
            return self.lacp(sender, data, fields, actor);
        }
        if fields.contains_key("ra.router_lifetime_seconds") {
            return self.router(sender, frame, fields);
        }
        None
    }

    fn lacp(
        &mut self,
        sender: Sender,
        data: &[u8],
        fields: &Fields,
        actor: u64,
    ) -> Option<&'static str> {
        // System MAC and port number identify a member independently of
        // priority, key and partner selection in the validated actor TLV
        let key = (
            sender,
            *data.get(6..)?.first_chunk()?,
            *data.get(16..)?.first_chunk()?,
        );
        let state = (actor, *fields.get("lacp.partner_state")?);
        self.lacp_state
            .update(&mut self.previous.states, key, state, "lacp_state_change")
    }

    fn router(
        &mut self,
        sender: Sender,
        frame: &EthernetFrame<'_>,
        fields: &Fields,
    ) -> Option<&'static str> {
        let data = frame.payload;
        let header = passive::ip_header(frame)?;
        // Compare projected timers and option summaries plus hop limit
        // and flags. Equal counts cannot prove prefix or DNS identity
        let mut state: Fields = fields
            .iter()
            .filter(|(name, _)| name.starts_with("ra."))
            .map(|(&name, &value)| (name, value))
            .collect();
        let [hop, flags] = *data.get(header.header_len + 4..)?.first_chunk()?;
        state.insert("hop", hop.into());
        state.insert("flags", flags.into());
        self.ipv6_ra.update(
            &mut self.previous.routers,
            (sender, header.source),
            state,
            "ipv6_ra_change",
        )
    }

    fn discovery(
        &mut self,
        sender: Sender,
        frame: &EthernetFrame<'_>,
        decoded_lldp: Option<&LldpFrame<'_>>,
    ) -> Option<&'static str> {
        // Compare each advertisement with the most recent opposite protocol
        // in file order. Withdrawals and incompatible subtypes clear that side
        let lldp = frame.field == FrameField::EtherType(0x88cc);
        let name = port_name(lldp, frame.payload, decoded_lldp).ok()?;
        let ports = if name.is_some() {
            self.lldp_cdp_port.slot(&mut self.previous.ports, sender)?
        } else {
            // A withdrawal alone cannot establish a comparable baseline
            self.previous.ports.get_mut(&sender)?
        };
        let (current, other) = if lldp {
            (&mut ports.lldp, &ports.cdp)
        } else {
            (&mut ports.cdp, &ports.lldp)
        };
        *current = name.map(<[u8]>::to_vec);
        self.lldp_cdp_port
            .compare(name? != other.as_deref()?, "lldp_cdp_port_mismatch")
    }
}

fn domain(sender: Sender, data: &[u8], fields: &Fields) -> Option<Domain> {
    // The validated SNAP advertisement includes a fixed 32-byte domain
    // buffer. Ignore its padding and requests without a revision
    let len = usize::from(*data.get(11)?);
    let domain = data.get(12..12 + len)?;
    Some((sender, *fields.get("vtp.version")?, domain.to_vec()))
}

// Decode errors leave the previous observation intact, while a valid
// withdrawal replaces the previous name with an empty value
fn port_name<'a>(
    lldp: bool,
    payload: &'a [u8],
    decoded_lldp: Option<&'a LldpFrame<'a>>,
) -> Result<Option<&'a [u8]>, ()> {
    if lldp {
        let message = decoded_lldp.ok_or(())?;
        let ttl = message.ttl_seconds().ok_or(())?;
        Ok(message
            .find_tlv(2)
            .ok_or(())?
            .value
            .strip_prefix(&[5])
            .filter(|_| ttl != 0))
    } else {
        let limits = CdpLimits::new(MAX_CDP_BYTES / 4, MAX_CDP_BYTES);
        let message = decode_cdp(payload.get(8..).ok_or(())?, limits).map_err(|_| ())?;
        Ok((message.hold_seconds != 0).then_some(message.port.value))
    }
}
