//! Membership messages share record framing but differ in address width

use super::Fields;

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
                let report = Report::parse(body, width)?;
                fields.insert(records_key, report.records.into());
                fields.insert(sources_key, report.sources);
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

struct Report {
    records: u16,
    sources: u64,
}

impl Report {
    fn parse(body: &[u8], width: usize) -> Option<Self> {
        let (count, mut rest) = body.get(6..)?.split_first_chunk::<2>()?;
        let records = u16::from_be_bytes(*count);
        if records > 256 {
            return None;
        }
        let mut sources = 0;
        for _ in 0..records {
            let (&[1..=6, words, hi, lo], addresses) = rest.split_first_chunk::<4>()? else {
                return None;
            };
            let count = u16::from_be_bytes([hi, lo]);
            // One group address precedes the sources and optional auxiliary words
            rest = addresses.get((1 + usize::from(count)) * width + usize::from(words) * 4..)?;
            sources += u64::from(count);
        }
        rest.is_empty().then_some(Self { records, sources })
    }
}
