// Bound shape metadata independently of receipt size
pub(in super::super) const MAX_SCHEMAS: usize = 1024;
pub(in super::super) const MAX_SCHEMA_BYTES: usize = 512 * 1024;
pub(in super::super) const MAX_SCHEMA_FIELDS: usize = 4096;

// Encoded containers add two JSON levels plus the outer record envelope
pub(in super::super) const MAX_SCHEMA_SOURCE_DEPTH: usize = 56;
