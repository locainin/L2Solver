use l2_workbench::job::cache::SourceIdentity;
use l2_workbench::job::{JobSnapshot, MemoryBudget};
use serde::{Deserialize, Deserializer, de};
use std::{error::Error, fmt, io, marker::PhantomData};

use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};

const MAX_SETTINGS_NODES: usize = 16_384;
pub(super) const MAX_SETTINGS_ITEMS: usize = 4_096;
const MAX_SETTINGS_DEPTH: usize = 32;
const MAX_SETTINGS_STRING_BYTES: usize = 64 * 1024;
const MAX_SETTINGS_TOTAL_STRING_BYTES: usize = 512 * 1024;
const MAX_SOURCE_IDENTITY_NODES: usize = 32;
const MAX_SOURCE_IDENTITY_ITEMS: usize = 16;
const MAX_SOURCE_IDENTITY_DEPTH: usize = 8;
const MAX_SOURCE_IDENTITY_STRING_BYTES: usize = 256;
const MAX_SOURCE_IDENTITY_TOTAL_STRING_BYTES: usize = 2 * 1024;
const MAX_JOB_SNAPSHOT_NODES: usize = 8_192;
const MAX_JOB_SNAPSHOT_ITEMS: usize = 128;
const MAX_JOB_SNAPSHOT_DEPTH: usize = 8;
const MAX_JOB_SNAPSHOT_STRING_BYTES: usize = 4 * 1024;
const MAX_JOB_SNAPSHOT_TOTAL_STRING_BYTES: usize = 128 * 1024;
const MAX_JOB_SNAPSHOT_ENCODED_BYTES: usize = 1024 * 1024;
const MAX_FILE_NAME_BYTES: usize = 255;
const MAX_SOURCE_ID_BYTES: usize = 7 + 64;

#[derive(Clone, Copy)]
struct ValueLimits {
    nodes: usize,
    items: usize,
    depth: usize,
    string_bytes: usize,
    total_string_bytes: usize,
}

const SETTINGS_LIMITS: ValueLimits = ValueLimits {
    nodes: MAX_SETTINGS_NODES,
    items: MAX_SETTINGS_ITEMS,
    depth: MAX_SETTINGS_DEPTH,
    string_bytes: MAX_SETTINGS_STRING_BYTES,
    total_string_bytes: MAX_SETTINGS_TOTAL_STRING_BYTES,
};

const SOURCE_IDENTITY_LIMITS: ValueLimits = ValueLimits {
    nodes: MAX_SOURCE_IDENTITY_NODES,
    items: MAX_SOURCE_IDENTITY_ITEMS,
    depth: MAX_SOURCE_IDENTITY_DEPTH,
    string_bytes: MAX_SOURCE_IDENTITY_STRING_BYTES,
    total_string_bytes: MAX_SOURCE_IDENTITY_TOTAL_STRING_BYTES,
};

const JOB_SNAPSHOT_LIMITS: ValueLimits = ValueLimits {
    nodes: MAX_JOB_SNAPSHOT_NODES,
    items: MAX_JOB_SNAPSHOT_ITEMS,
    depth: MAX_JOB_SNAPSHOT_DEPTH,
    string_bytes: MAX_JOB_SNAPSHOT_STRING_BYTES,
    total_string_bytes: MAX_JOB_SNAPSHOT_TOTAL_STRING_BYTES,
};

struct ValueBudget {
    limits: ValueLimits,
    nodes: usize,
    string_bytes: usize,
    limit_reached: bool,
}

impl ValueBudget {
    const fn new(limits: ValueLimits) -> Self {
        Self {
            limits,
            nodes: 0,
            string_bytes: 0,
            limit_reached: false,
        }
    }

    fn record_node<E: de::Error>(&mut self, depth: usize) -> Result<(), E> {
        if depth > self.limits.depth {
            self.limit_reached = true;
            return Err(E::custom("metadata nesting depth limit exceeded"));
        }
        self.nodes = self
            .nodes
            .checked_add(1)
            .ok_or_else(|| E::custom("metadata node count overflow"))?;
        if self.nodes > self.limits.nodes {
            self.limit_reached = true;
            return Err(E::custom("metadata node limit exceeded"));
        }
        Ok(())
    }

    fn record_string<E: de::Error>(&mut self, depth: usize, length: usize) -> Result<(), E> {
        self.record_node(depth)?;
        if length > self.limits.string_bytes {
            self.limit_reached = true;
            return Err(E::custom("metadata string size limit exceeded"));
        }
        self.string_bytes = self
            .string_bytes
            .checked_add(length)
            .ok_or_else(|| E::custom("metadata string size overflow"))?;
        if self.string_bytes > self.limits.total_string_bytes {
            self.limit_reached = true;
            return Err(E::custom("metadata string budget exceeded"));
        }
        Ok(())
    }
}

struct BoundedValueSeed<'a> {
    budget: &'a mut ValueBudget,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedValueSeed<'_> {
    type Value = serde_json::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(BoundedValueVisitor {
            budget: self.budget,
            depth: self.depth,
        })
    }
}

struct BoundedValueVisitor<'a> {
    budget: &'a mut ValueBudget,
    depth: usize,
}

impl<'de> Visitor<'de> for BoundedValueVisitor<'_> {
    type Value = serde_json::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("bounded JSON metadata")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.record_node(self.depth)?;
        Ok(serde_json::Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.record_node(self.depth)?;
        Ok(serde_json::Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.record_node(self.depth)?;
        Ok(serde_json::Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.record_node(self.depth)?;
        serde_json::Number::from_f64(value)
            .map(serde_json::Value::Number)
            .ok_or_else(|| E::custom("metadata contains an invalid number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.record_string(self.depth, value.len())?;
        Ok(serde_json::Value::String(copy_bounded_string::<E>(value)?))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.record_string(self.depth, value.len())?;
        Ok(serde_json::Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.visit_unit()
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.record_node(self.depth)?;
        Ok(serde_json::Value::Null)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        self.budget.record_node(self.depth)?;
        let capacity = sequence
            .size_hint()
            .unwrap_or_default()
            .min(self.budget.limits.items);
        let mut values = Vec::new();
        values.try_reserve(capacity).map_err(de::Error::custom)?;
        let child_depth = next_depth(self.depth).map_err(de::Error::custom)?;
        while values.len() < self.budget.limits.items {
            let Some(value) = sequence.next_element_seed(BoundedValueSeed {
                budget: self.budget,
                depth: child_depth,
            })?
            else {
                return Ok(serde_json::Value::Array(values));
            };
            values.push(value);
        }
        if sequence.next_element::<IgnoredAny>()?.is_some() {
            self.budget.limit_reached = true;
            return Err(de::Error::custom("metadata sequence item limit exceeded"));
        }
        Ok(serde_json::Value::Array(values))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        self.budget.record_node(self.depth)?;
        let child_depth = next_depth(self.depth).map_err(de::Error::custom)?;
        let mut values = serde_json::Map::new();
        let mut count = 0;
        while count < self.budget.limits.items {
            let Some(key) = map.next_key_seed(BoundedStringSeed {
                budget: self.budget,
                depth: child_depth,
            })?
            else {
                return Ok(serde_json::Value::Object(values));
            };
            let value = map.next_value_seed(BoundedValueSeed {
                budget: self.budget,
                depth: child_depth,
            })?;
            values.insert(key, value);
            count += 1;
        }
        if map.next_key::<IgnoredAny>()?.is_some() {
            self.budget.limit_reached = true;
            return Err(de::Error::custom("metadata map entry limit exceeded"));
        }
        Ok(serde_json::Value::Object(values))
    }
}

struct BoundedStringSeed<'a> {
    budget: &'a mut ValueBudget,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedStringSeed<'_> {
    type Value = String;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_string(BoundedStringVisitor {
            budget: self.budget,
            depth: self.depth,
        })
    }
}

struct BoundedStringVisitor<'a> {
    budget: &'a mut ValueBudget,
    depth: usize,
}

impl Visitor<'_> for BoundedStringVisitor<'_> {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded string")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.record_string(self.depth, value.len())?;
        copy_bounded_string::<E>(value)
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.record_string(self.depth, value.len())?;
        Ok(value)
    }
}

struct LimitedString<const MAXIMUM: usize>(String);

impl<const MAXIMUM: usize> LimitedString<MAXIMUM> {
    fn parse<E: de::Error>(value: String) -> Result<Self, E> {
        if value.len() > MAXIMUM {
            return Err(E::custom("metadata string size limit exceeded"));
        }
        Ok(Self(value))
    }
}

impl<'de, const MAXIMUM: usize> Deserialize<'de> for LimitedString<MAXIMUM> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct LimitedStringVisitor<const MAXIMUM: usize>;

        impl<const MAXIMUM: usize> Visitor<'_> for LimitedStringVisitor<MAXIMUM> {
            type Value = LimitedString<MAXIMUM>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "a string with at most {MAXIMUM} bytes")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if value.len() > MAXIMUM {
                    return Err(E::custom("metadata string size limit exceeded"));
                }
                copy_bounded_string::<E>(value).map(LimitedString)
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                LimitedString::parse(value)
            }
        }

        deserializer.deserialize_string(LimitedStringVisitor::<MAXIMUM>)
    }
}

struct LimitedSequence<T, const MAXIMUM: usize>(Vec<T>);

impl<'de, T, const MAXIMUM: usize> Deserialize<'de> for LimitedSequence<T, MAXIMUM>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct LimitedSequenceVisitor<T, const MAXIMUM: usize>(PhantomData<T>);

        impl<'de, T, const MAXIMUM: usize> Visitor<'de> for LimitedSequenceVisitor<T, MAXIMUM>
        where
            T: Deserialize<'de>,
        {
            type Value = LimitedSequence<T, MAXIMUM>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "a sequence with at most {MAXIMUM} entries")
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let capacity = sequence.size_hint().unwrap_or_default().min(MAXIMUM);
                let mut values = Vec::new();
                values.try_reserve(capacity).map_err(de::Error::custom)?;
                while values.len() < MAXIMUM {
                    let Some(value) = sequence.next_element()? else {
                        return Ok(LimitedSequence(values));
                    };
                    values.push(value);
                }
                if sequence.next_element::<IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom("manifest sequence item limit exceeded"));
                }
                Ok(LimitedSequence(values))
            }
        }

        deserializer.deserialize_seq(LimitedSequenceVisitor::<T, MAXIMUM>(PhantomData))
    }
}

pub(super) fn deserialize_settings<'de, D>(deserializer: D) -> Result<serde_json::Value, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_bounded_value(deserializer, SETTINGS_LIMITS)
}

pub(super) fn deserialize_source_identity<'de, D>(
    deserializer: D,
) -> Result<SourceIdentity, D::Error>
where
    D: Deserializer<'de>,
{
    let value = deserialize_bounded_value(deserializer, SOURCE_IDENTITY_LIMITS)?;
    let identity = serde_json::from_value(value).map_err(de::Error::custom)?;
    let digest = match &identity {
        SourceIdentity::Fast(fingerprint) => &fingerprint.sample_sha256,
        SourceIdentity::Sha256(digest) => digest,
        SourceIdentity::Unavailable => return Ok(identity),
        _ => {
            return Err(de::Error::custom(
                "metadata has an unsupported source identity",
            ));
        }
    };
    validate_sha256_value::<D::Error>(digest)?;
    Ok(identity)
}

pub(super) fn deserialize_job_snapshot<'de, D>(deserializer: D) -> Result<JobSnapshot, D::Error>
where
    D: Deserializer<'de>,
{
    let value = deserialize_bounded_value(deserializer, JOB_SNAPSHOT_LIMITS)?;
    let snapshot: JobSnapshot = serde_json::from_value(value).map_err(de::Error::custom)?;
    if !snapshot.is_valid_checkpoint() {
        return Err(de::Error::custom(
            "job phase topology or progress is invalid",
        ));
    }
    Ok(snapshot)
}

pub(super) fn job_snapshot_fits(
    snapshot: &JobSnapshot,
    _memory: Option<&MemoryBudget>,
) -> Result<bool, Box<dyn Error>> {
    // Stream serialized JSON directly into a zero-alloc structural and byte counter
    let mut counter = JsonBudgetWriter::new(JOB_SNAPSHOT_LIMITS, MAX_JOB_SNAPSHOT_ENCODED_BYTES);
    match serde_json::to_writer(&mut counter, snapshot) {
        Ok(()) => Ok(!counter.limit_reached),
        Err(error) if error.is_io() && counter.limit_reached => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[derive(Clone, Copy)]
enum ContainerState {
    Array { items: usize, expect_value: bool },
    Object { items: usize, expect_key: bool },
}

enum StringState {
    Outside,
    Inside {
        len: usize,
        escaped: bool,
        unicode_digits: u8,
        unicode_value: u16,
        pending_high_surrogate: bool,
    },
}

struct JsonBudgetWriter {
    limits: ValueLimits,
    max_encoded_bytes: usize,
    encoded_bytes: usize,
    nodes: usize,
    string_bytes: usize,
    limit_reached: bool,
    in_primitive: bool,
    string: StringState,
    stack: [ContainerState; MAX_JOB_SNAPSHOT_DEPTH + 1],
    depth: usize,
}

impl JsonBudgetWriter {
    const fn new(limits: ValueLimits, max_encoded_bytes: usize) -> Self {
        Self {
            limits,
            max_encoded_bytes,
            encoded_bytes: 0,
            nodes: 0,
            string_bytes: 0,
            limit_reached: false,
            in_primitive: false,
            string: StringState::Outside,
            stack: [ContainerState::Array {
                items: 0,
                expect_value: false,
            }; MAX_JOB_SNAPSHOT_DEPTH + 1],
            depth: 0,
        }
    }

    fn fail_limit(&mut self) -> io::Error {
        self.limit_reached = true;
        io::Error::other("job snapshot budget exceeded")
    }

    fn record_node(&mut self) -> io::Result<()> {
        if self.depth > self.limits.depth {
            return Err(self.fail_limit());
        }
        let Some(nodes) = self.nodes.checked_add(1) else {
            return Err(self.fail_limit());
        };
        if nodes > self.limits.nodes {
            return Err(self.fail_limit());
        }
        self.nodes = nodes;
        Ok(())
    }

    fn record_string(&mut self, length: usize) -> io::Result<()> {
        self.record_node()?;
        if length > self.limits.string_bytes {
            return Err(self.fail_limit());
        }
        let Some(total) = self.string_bytes.checked_add(length) else {
            return Err(self.fail_limit());
        };
        if total > self.limits.total_string_bytes {
            return Err(self.fail_limit());
        }
        self.string_bytes = total;
        Ok(())
    }

    fn record_item_start(&mut self) -> io::Result<()> {
        let Some(top) = self
            .depth
            .checked_sub(1)
            .and_then(|i| self.stack.get_mut(i))
        else {
            return Ok(());
        };
        match top {
            ContainerState::Array {
                items,
                expect_value,
            } if *expect_value => {
                *expect_value = false;
                *items += 1;
                if *items > self.limits.items {
                    return Err(self.fail_limit());
                }
            }
            ContainerState::Object { items, expect_key } if *expect_key => {
                *expect_key = false;
                *items += 1;
                if *items > self.limits.items {
                    return Err(self.fail_limit());
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn push_container(&mut self, container: ContainerState) -> io::Result<()> {
        self.record_item_start()?;
        self.record_node()?;
        let Some(slot) = self.stack.get_mut(self.depth) else {
            return Err(self.fail_limit());
        };
        *slot = container;
        self.depth += 1;
        Ok(())
    }

    fn feed_string_byte(&mut self, byte: u8) -> io::Result<()> {
        let StringState::Inside {
            ref mut len,
            ref mut escaped,
            ref mut unicode_digits,
            ref mut unicode_value,
            ref mut pending_high_surrogate,
        } = self.string
        else {
            return Ok(());
        };
        if *unicode_digits > 0 {
            let nibble = match byte {
                b'0'..=b'9' => u16::from(byte - b'0'),
                b'a'..=b'f' => u16::from(byte - b'a' + 10),
                b'A'..=b'F' => u16::from(byte - b'A' + 10),
                _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid hex")),
            };
            *unicode_value = (*unicode_value << 4) | nibble;
            *unicode_digits -= 1;
            if *unicode_digits == 0 {
                let code = *unicode_value;
                if *pending_high_surrogate {
                    *pending_high_surrogate = false;
                    *len += 4;
                } else if (0xD800..=0xDBFF).contains(&code) {
                    *pending_high_surrogate = true;
                } else if code <= 0x7F {
                    *len += 1;
                } else if code <= 0x7FF {
                    *len += 2;
                } else {
                    *len += 3;
                }
            }
            return Ok(());
        }
        if *escaped {
            *escaped = false;
            if byte == b'u' {
                *unicode_digits = 4;
                *unicode_value = 0;
            } else {
                *len += 1;
            }
            return Ok(());
        }
        match byte {
            b'\\' => *escaped = true,
            b'"' => {
                let string_len = *len;
                self.string = StringState::Outside;
                self.record_string(string_len)?;
            }
            _ => *len += 1,
        }
        Ok(())
    }

    fn feed_byte(&mut self, byte: u8) -> io::Result<()> {
        if matches!(self.string, StringState::Inside { .. }) {
            return self.feed_string_byte(byte);
        }
        match byte {
            b'"' => {
                self.in_primitive = false;
                self.record_item_start()?;
                self.string = StringState::Inside {
                    len: 0,
                    escaped: false,
                    unicode_digits: 0,
                    unicode_value: 0,
                    pending_high_surrogate: false,
                };
            }
            b'{' => {
                self.in_primitive = false;
                self.push_container(ContainerState::Object {
                    items: 0,
                    expect_key: true,
                })?;
            }
            b'[' => {
                self.in_primitive = false;
                self.push_container(ContainerState::Array {
                    items: 0,
                    expect_value: true,
                })?;
            }
            b'}' | b']' => {
                self.in_primitive = false;
                self.depth = self.depth.saturating_sub(1);
            }
            b',' => {
                self.in_primitive = false;
                if let Some(top) = self
                    .depth
                    .checked_sub(1)
                    .and_then(|i| self.stack.get_mut(i))
                {
                    match top {
                        ContainerState::Array { expect_value, .. } => *expect_value = true,
                        ContainerState::Object { expect_key, .. } => *expect_key = true,
                    }
                }
            }
            b':' | b' ' | b'\n' | b'\r' | b'\t' => {
                self.in_primitive = false;
            }
            _ if !self.in_primitive => {
                self.in_primitive = true;
                self.record_item_start()?;
                self.record_node()?;
            }
            _ => {}
        }
        Ok(())
    }
}

impl io::Write for JsonBudgetWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(next) = self.encoded_bytes.checked_add(buf.len()) else {
            return Err(self.fail_limit());
        };
        if next > self.max_encoded_bytes {
            return Err(self.fail_limit());
        }
        self.encoded_bytes = next;
        for &byte in buf {
            self.feed_byte(byte)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn deserialize_bounded_value<'de, D>(
    deserializer: D,
    limits: ValueLimits,
) -> Result<serde_json::Value, D::Error>
where
    D: Deserializer<'de>,
{
    let mut budget = ValueBudget::new(limits);
    BoundedValueSeed {
        budget: &mut budget,
        depth: 0,
    }
    .deserialize(deserializer)
}

pub(super) fn deserialize_limited_seq<'de, D, T, const MAXIMUM: usize>(
    deserializer: D,
) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    LimitedSequence::<T, MAXIMUM>::deserialize(deserializer).map(|sequence| sequence.0)
}

pub(super) fn deserialize_optional_seq<'de, D, T, const MAXIMUM: usize>(
    deserializer: D,
) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<LimitedSequence<T, MAXIMUM>>::deserialize(deserializer)
        .map(|items| items.map(|items| items.0))
}

pub(super) fn deserialize_limited_string<'de, D, const MAXIMUM: usize>(
    deserializer: D,
) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    LimitedString::<MAXIMUM>::deserialize(deserializer).map(|value| value.0)
}

pub(super) fn deserialize_optional_limited_string<'de, D, const MAXIMUM: usize>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<LimitedString<MAXIMUM>>::deserialize(deserializer)
        .map(|value| value.map(|value| value.0))
}

pub(super) fn deserialize_source_digests<'de, D>(
    deserializer: D,
) -> Result<Vec<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    let LimitedSequence::<Option<LimitedString<64>>, { super::manifest::MAX_RESULT_SOURCES }>(
        digests,
    ) = LimitedSequence::deserialize(deserializer)?;
    digests
        .into_iter()
        .map(|digest| {
            digest
                .map(|digest| validate_sha256::<D::Error>(digest.0))
                .transpose()
        })
        .collect()
}

pub(super) fn deserialize_file_name<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_limited_string::<D, MAX_FILE_NAME_BYTES>(deserializer)
}

pub(super) fn deserialize_source_id<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_limited_string::<D, MAX_SOURCE_ID_BYTES>(deserializer)
}

pub(super) fn deserialize_optional_sha256<'de, D>(
    deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<LimitedString<64>>::deserialize(deserializer)?
        .map(|digest| validate_sha256::<D::Error>(digest.0))
        .transpose()
}

pub(super) fn is_lowercase_sha256(digest: &str) -> bool {
    crate::safe_filename::is_lowercase_sha256(digest)
}

fn validate_sha256<E: de::Error>(digest: String) -> Result<String, E> {
    validate_sha256_value::<E>(&digest)?;
    Ok(digest)
}

fn validate_sha256_value<E: de::Error>(digest: &str) -> Result<(), E> {
    if !is_lowercase_sha256(digest) {
        return Err(E::custom("metadata contains an invalid SHA-256 digest"));
    }
    Ok(())
}

fn next_depth(depth: usize) -> Result<usize, &'static str> {
    depth
        .checked_add(1)
        .ok_or("metadata nesting depth overflow")
}

fn copy_bounded_string<E: de::Error>(value: &str) -> Result<String, E> {
    let mut copy = String::new();
    copy.try_reserve_exact(value.len()).map_err(E::custom)?;
    copy.push_str(value);
    Ok(copy)
}

#[cfg(test)]
#[path = "../../tests/result_directory/recovery_transition_snapshot.rs"]
mod recovery_transition_snapshot_tests;

#[cfg(test)]
mod streaming_budget_tests {
    use super::*;
    use l2_workbench::job::Job;

    #[test]
    fn streaming_job_snapshot_fits_matches_deserializer_limits() -> Result<(), Box<dyn Error>> {
        let job = Job::new("normal job");
        let snapshot = job.snapshot()?;
        assert!(job_snapshot_fits(&snapshot, None)?);

        // Oversized string field (> 4 KiB) must be rejected without allocating a Value DOM
        let mut oversized = snapshot;
        oversized.label = "x".repeat(MAX_JOB_SNAPSHOT_STRING_BYTES + 1);
        assert!(!job_snapshot_fits(&oversized, None)?);
        Ok(())
    }
}
