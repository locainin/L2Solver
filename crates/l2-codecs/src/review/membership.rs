//! Membership messages share record framing but differ in address width

use super::Fields;
use crate::passive::igmp::parse_membership_report;

#[derive(Clone, Copy)]
pub(super) enum Family {
    Igmp,
    Mld,
}

impl Family {
    pub(super) fn parse(self, body: &[u8]) -> Option<Fields> {
        let &kind = body.first()?;
        let (width, type_key, records_key, sources_key) = match self {
            Self::Igmp => (4, "igmp.type", "igmp.record_count", "igmp.source_count"),
            Self::Mld => (16, "mld.type", "mld.record_count", "mld.source_count"),
        };
        let mut fields = Fields::from([(type_key, kind.into())]);
        match (self, kind, body.len()) {
            (Self::Igmp, 0x11 | 0x12 | 0x16 | 0x17, 8) | (Self::Mld, 130..=132, 24) => (),
            (Self::Igmp, 0x11, _) | (Self::Mld, 130, _) => {
                let offset = match self {
                    Self::Igmp => 10,
                    Self::Mld => 26,
                };
                fields.insert(sources_key, query(body.get(offset..)?, width)?);
            }
            (Self::Igmp, 0x22, _) | (Self::Mld, 143, _) => {
                let (records, sources) = parse_membership_report(body, width).ok()?;
                fields.insert(records_key, records.into());
                fields.insert(sources_key, sources);
            }
            _ => return None,
        }
        Some(fields)
    }
}

fn query(data: &[u8], width: usize) -> Option<u64> {
    let (count, sources) = data.split_first_chunk::<2>()?;
    let count = u16::from_be_bytes(*count);
    (sources.len() == usize::from(count) * width).then_some(count.into())
}
