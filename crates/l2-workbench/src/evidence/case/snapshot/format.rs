//! Versioned snapshot records and bounded JSON text decoding

use super::super::super::bounded;
use super::super::super::model::EvidenceStatus;
use super::super::{CaseResourceLimits, MAX_SOURCE_ALIASES, MAX_TOTAL_SOURCE_RANGES};
use serde::{Deserialize, Serialize, de::IgnoredAny};
use serde_json::value::RawValue;
use std::borrow::Cow;

pub(super) const SNAPSHOT_FORMAT_VERSION: u32 = 1;
pub(super) const GROUPED_SNAPSHOT_VERSION: u32 = 2;
// Each canonical extent has a SHA-256 identity, at most three u64s and
// fixed field names. Line buffers grow on demand under the snapshot budget
pub(super) const MAX_SNAPSHOT_RECORD_BYTES: usize = MAX_TOTAL_SOURCE_RANGES * 192 + 256 * 1024;
pub(super) const SNAPSHOT_BUFFER_CAPACITY: usize = 16 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SnapshotHeader {
    pub(super) format_version: u32,
    pub(super) schema_version: u32,
    pub(super) collection_complete: bool,
    pub(super) resource_limits: CaseResourceLimits,
    pub(super) source_count: u64,
    pub(super) blob_count: u64,
    pub(super) node_count: u64,
    pub(super) edge_count: u64,
    pub(super) limitation_count: u64,
    pub(super) blob_pack_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SnapshotBlob {
    pub(super) id: String,
    pub(super) offset: u64,
    pub(super) length: u64,
}

#[derive(Serialize)]
pub(super) struct SnapshotBlobRef<'a> {
    pub(super) id: &'a str,
    pub(super) offset: u64,
    pub(super) length: u64,
}

#[derive(Deserialize)]
#[serde(
    tag = "record",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(super) enum RawSnapshotRecord<'a> {
    #[serde(borrow)]
    Header(&'a RawValue),
    #[serde(borrow)]
    Source(&'a RawValue),
    #[serde(borrow)]
    Blob(&'a RawValue),
    #[serde(borrow)]
    Node(&'a RawValue),
    #[serde(borrow)]
    Edge(&'a RawValue),
    #[serde(borrow)]
    Limitation(&'a RawValue),
}

#[derive(Deserialize)]
#[serde(transparent)]
pub(super) struct RawLimitation<'a>(#[serde(borrow)] pub(super) SnapshotText<'a>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawSource<'a> {
    #[serde(borrow)]
    pub(super) id: SnapshotText<'a>,
    #[serde(borrow)]
    pub(super) label: SnapshotText<'a>,
    #[serde(borrow, deserialize_with = "deserialize_aliases")]
    pub(super) aliases: Vec<SnapshotText<'a>>,
    #[serde(borrow)]
    pub(super) kind: SnapshotText<'a>,
    #[serde(rename = "length")]
    _length: u64,
    #[serde(borrow)]
    pub(super) blob: Option<SnapshotText<'a>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawNode<'a> {
    pub(super) id: u64,
    #[serde(borrow)]
    pub(super) kind: SnapshotText<'a>,
    #[serde(borrow)]
    pub(super) blob: Option<SnapshotText<'a>>,
    #[serde(borrow)]
    pub(super) ranges: &'a RawValue,
    #[serde(borrow)]
    pub(super) details: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawEdge<'a> {
    #[serde(rename = "from")]
    _from: u64,
    #[serde(rename = "to")]
    _to: u64,
    #[serde(borrow)]
    pub(super) relation: SnapshotText<'a>,
    #[serde(rename = "status")]
    _status: EvidenceStatus,
    #[serde(borrow)]
    pub(super) reason: SnapshotText<'a>,
}

pub(super) type SnapshotText<'a> = Cow<'a, str>;

pub(super) struct RangeCount(pub(super) usize);

impl<'de> Deserialize<'de> for RangeCount {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RangeCountVisitor;

        impl<'de> serde::de::Visitor<'de> for RangeCountVisitor {
            type Value = RangeCount;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a bounded source-range array")
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut count = 0_usize;
                while sequence.next_element::<IgnoredAny>()?.is_some() {
                    count = count
                        .checked_add(1)
                        .ok_or_else(|| serde::de::Error::custom("source-range count overflow"))?;
                    if count > MAX_TOTAL_SOURCE_RANGES {
                        return Err(serde::de::Error::custom("too many source ranges"));
                    }
                }
                Ok(RangeCount(count))
            }
        }

        deserializer.deserialize_seq(RangeCountVisitor)
    }
}

fn deserialize_aliases<'de, D>(deserializer: D) -> Result<Vec<SnapshotText<'de>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded::deserialize_vec::<D, SnapshotText<'de>, MAX_SOURCE_ALIASES>(deserializer)
}
