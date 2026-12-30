//! Versioned records and bounded dictionary references

use super::super::{EvidenceStatus, Source};
use serde::{
    Deserialize, Serialize,
    de::{self, SeqAccess, Visitor},
};
use serde_json::{Value, value::RawValue};
use std::{fmt, io};

use super::details_budget::count_details;

pub(super) const LEGACY_VERSION: u32 = 3;
pub(super) const COMPACT_VERSION: u32 = 4;
pub(super) const INDEX_VERSION: u32 = 5;
pub(super) const RUN_VERSION: u32 = 6;
pub(super) const GROUPED_VERSION: u32 = 7;
pub(super) const VERSION: u32 = 8;
// The writer splits long runs at page boundaries, bounding expansion per record
pub(super) const PAGE: usize = 1024;
pub(super) const MAX_STRINGS: usize = 4096;
pub(super) const MAX_DICTIONARY_BYTES: usize = 512 * 1024;

#[derive(Serialize)]
pub(super) struct HeaderRef<'a> {
    pub(super) version: u32,
    pub(super) case_id: &'a str,
    pub(super) ordinal: u64,
    pub(super) scope: &'a Value,
    pub(super) metadata: &'a super::canonical::Metadata,
    pub(super) strings: &'a [String],
    pub(super) counts: Counts,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Counts {
    pub(super) sources: usize,
    pub(super) blobs: usize,
    pub(super) nodes: usize,
    pub(super) edges: usize,
    pub(super) limitations: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Header {
    pub(super) version: u32,
    pub(super) case_id: String,
    pub(super) ordinal: u64,
    pub(super) scope: Box<RawValue>,
    pub(super) metadata: Metadata,
    pub(super) strings: Dictionary,
    pub(super) counts: Counts,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Metadata {
    pub(super) schema_version: u32,
    pub(super) collection_complete: bool,
    pub(super) blob_byte_limit: Option<usize>,
}

pub(super) struct Dictionary(pub(super) Vec<String>);

impl<'de> Deserialize<'de> for Dictionary {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DictionaryVisitor;
        impl<'de> Visitor<'de> for DictionaryVisitor {
            type Value = Dictionary;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded string dictionary")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut strings = Vec::new();
                let mut bytes = 0_usize;
                while let Some(string) = seq.next_element::<String>()? {
                    bytes = bytes
                        .checked_add(string.len())
                        .ok_or_else(|| de::Error::custom("dictionary size overflow"))?;
                    if strings.len() == MAX_STRINGS || bytes > MAX_DICTIONARY_BYTES {
                        return Err(de::Error::custom("dictionary exceeds its limit"));
                    }
                    strings.push(string);
                }
                Ok(Dictionary(strings))
            }
        }
        deserializer.deserialize_seq(DictionaryVisitor)
    }
}

#[derive(Deserialize)]
#[serde(
    tag = "record",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(super) enum Record {
    Header(Header),
    Source(Source),
    Blob(Blob),
    Node(Node),
    Edge(Edge),
    EdgeRun(EdgeRun),
    Limitation(String),
    End,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Blob {
    pub(super) id: String,
    pub(super) byte_length: usize,
    #[serde(default, deserialize_with = "present_raw")]
    pub(super) inline_payload: Option<Box<RawValue>>,
    #[serde(default, deserialize_with = "present_raw")]
    pub(super) schema_payload: Option<Box<RawValue>>,
}

impl Serialize for Blob {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut output = serializer.serialize_struct(
            "BlobRecord",
            if self.inline_payload.is_some() || self.schema_payload.is_some() {
                3
            } else {
                2
            },
        )?;
        output.serialize_field("id", &self.id)?;
        output.serialize_field("byte_length", &self.byte_length)?;
        match (&self.inline_payload, &self.schema_payload) {
            (Some(_), Some(_)) => {
                return Err(serde::ser::Error::custom("multiple receipt payloads"));
            }
            (Some(raw), None) => output.serialize_field("inline_payload", raw)?,
            (None, Some(raw)) => {
                output.serialize_field("inline_payload", &super::schema::DecodedSchemaJson(raw))?;
            }
            (None, None) => {}
        }
        output.end()
    }
}

fn present_raw<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Box<RawValue>>, D::Error> {
    Box::<RawValue>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
pub(super) enum Text {
    Index(usize),
    Inline(String),
}

type Range = (usize, Option<u64>, u64, u64);

impl Text {
    fn borrowed<'a>(&'a self, dictionary: &'a [String]) -> io::Result<&'a str> {
        match self {
            Self::Index(index) => dictionary
                .get(*index)
                .map(String::as_str)
                .ok_or_else(|| io::Error::other("missing evidence dictionary reference")),
            Self::Inline(value) => Ok(value),
        }
    }

    pub(super) fn resolve(self, dictionary: &[String]) -> io::Result<String> {
        match self {
            Self::Index(index) => dictionary
                .get(index)
                .cloned()
                .ok_or_else(|| io::Error::other("missing evidence dictionary reference")),
            Self::Inline(value) => Ok(value),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum BlobReference {
    Index(usize),
    Id(String),
}

#[derive(Deserialize)]
pub(super) struct Node(
    pub(super) u64,
    pub(super) Text,
    pub(super) Option<BlobReference>,
    #[serde(deserialize_with = "deserialize_ranges")] pub(super) Vec<Range>,
    pub(super) Box<RawValue>,
);

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(super) enum Details {
    Object(#[serde(deserialize_with = "deserialize_details")] Vec<(Text, DetailValue)>),
    Value(Box<RawValue>),
}

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(super) enum DetailValue {
    Text(Text),
    Value(Box<RawValue>),
}

#[derive(Deserialize)]
struct CompactField(Text, u8, Box<RawValue>);

struct CompactFields(Vec<CompactField>);

impl<'de> Deserialize<'de> for CompactFields {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        super::super::bounded::deserialize_vec::<
            D,
            CompactField,
            { super::super::MAX_NODE_DETAILS_BYTES },
        >(deserializer)
        .map(Self)
    }
}

pub(super) fn expand_compact_details(
    raw: &RawValue,
    dictionary: &[String],
    blob: Option<&str>,
    version: u32,
) -> io::Result<(Value, usize)> {
    let (kind, contents): (u8, Box<RawValue>) =
        serde_json::from_str(raw.get()).map_err(io::Error::other)?;
    match kind {
        0 => {
            let fields: CompactFields =
                serde_json::from_str(contents.get()).map_err(io::Error::other)?;
            let length = count_details(|budget| {
                budget.begin_object()?;
                for CompactField(key, kind, value) in &fields.0 {
                    let key = key.borrowed(dictionary)?;
                    match kind {
                        0 if value.get().starts_with('"') => budget.raw_field(key, value)?,
                        0 => {
                            let index: usize =
                                serde_json::from_str(value.get()).map_err(io::Error::other)?;
                            let text = dictionary.get(index).ok_or_else(|| {
                                io::Error::other("missing evidence dictionary reference")
                            })?;
                            budget.field(key, text)?;
                        }
                        1 => budget.raw_field(key, value)?,
                        2 if version >= INDEX_VERSION => {
                            budget.field(key, digest_reference(value, blob)?)?;
                        }
                        _ => return Err(io::Error::other("invalid evidence detail field kind")),
                    }
                }
                budget.end_object()
            })?;
            let mut output = serde_json::Map::new();
            for CompactField(key, kind, value) in fields.0 {
                let key = key.resolve(dictionary)?;
                let value = match kind {
                    0 => Value::String(
                        serde_json::from_str::<Text>(value.get())
                            .map_err(io::Error::other)?
                            .resolve(dictionary)?,
                    ),
                    1 => serde_json::from_str(value.get()).map_err(io::Error::other)?,
                    2 if version >= INDEX_VERSION => {
                        Value::String(digest_reference(&value, blob)?.to_owned())
                    }
                    _ => return Err(io::Error::other("invalid evidence detail field kind")),
                };
                if output.insert(key, value).is_some() {
                    return Err(io::Error::other("duplicate evidence detail field"));
                }
            }
            Ok((Value::Object(output), length))
        }
        1 => {
            let length = count_details(|budget| budget.raw(&contents))?;
            let value = serde_json::from_str(contents.get()).map_err(io::Error::other)?;
            Ok((value, length))
        }
        _ => Err(io::Error::other("invalid evidence details kind")),
    }
}

fn digest_reference<'a>(value: &RawValue, blob: Option<&'a str>) -> io::Result<&'a str> {
    // The marker has no payload, so reject extra data
    serde_json::from_str::<()>(value.get()).map_err(io::Error::other)?;
    blob.and_then(|id| id.strip_prefix("sha256:"))
        .ok_or_else(|| io::Error::other("missing evidence blob digest"))
}

fn deserialize_details<'de, D>(deserializer: D) -> Result<Vec<(Text, DetailValue)>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    super::super::bounded::deserialize_vec::<D, _, { super::super::MAX_NODE_DETAILS_BYTES }>(
        deserializer,
    )
}

impl Details {
    pub(super) fn expand(self, dictionary: &[String]) -> io::Result<(Value, usize)> {
        let length = count_details(|budget| match &self {
            Self::Value(raw) => budget.raw(raw),
            Self::Object(fields) => {
                budget.begin_object()?;
                for (key, value) in fields {
                    let key = key.borrowed(dictionary)?;
                    match value {
                        DetailValue::Text(text) => budget.field(key, text.borrowed(dictionary)?)?,
                        DetailValue::Value(raw) => budget.raw_field(key, raw)?,
                    }
                }
                budget.end_object()
            }
        })?;
        let value = match self {
            Self::Value(raw) => serde_json::from_str(raw.get()).map_err(io::Error::other)?,
            Self::Object(fields) => {
                let mut output = serde_json::Map::new();
                for (key, value) in fields {
                    let key = key.resolve(dictionary)?;
                    let value = match value {
                        DetailValue::Text(text) => Value::String(text.resolve(dictionary)?),
                        DetailValue::Value(raw) => {
                            serde_json::from_str(raw.get()).map_err(io::Error::other)?
                        }
                    };
                    if output.insert(key, value).is_some() {
                        return Err(io::Error::other("duplicate evidence detail field"));
                    }
                }
                Value::Object(output)
            }
        };
        Ok((value, length))
    }
}

fn deserialize_ranges<'de, D>(deserializer: D) -> Result<Vec<Range>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    super::super::bounded::deserialize_vec::<D, _, { super::super::MAX_TOTAL_SOURCE_RANGES }>(
        deserializer,
    )
}

#[derive(Deserialize)]
pub(super) struct Edge(
    pub(super) u64,
    pub(super) u64,
    pub(super) Text,
    pub(super) EvidenceStatus,
    pub(super) Text,
);

// A run preserves the edge order while advancing each endpoint by at most one
#[derive(Deserialize)]
pub(super) struct EdgeRun(
    pub(super) u64,
    pub(super) u64,
    pub(super) i8,
    pub(super) i8,
    pub(super) usize,
    pub(super) Text,
    pub(super) EvidenceStatus,
    pub(super) Text,
);
