use super::{Result, schema};
use l2_audit::ForensicScope;
use rusqlite::Connection;
use std::collections::HashMap;

const CACHE_ENTRIES: usize = 8192;

/// The database owns all scopes; this bounded cache only avoids repeated SQL lookups
pub(super) struct Cache<'a> {
    ids: schema::IdLookup<'a>,
    values: HashMap<ForensicScope, i64>,
}

impl<'a> Cache<'a> {
    pub(super) fn new(connection: &'a Connection) -> Result<Self> {
        let ids = schema::IdLookup::new(
            connection,
            "INSERT INTO scopes(value) VALUES(?1) ON CONFLICT(value) DO NOTHING",
            "SELECT id FROM scopes WHERE value=?1",
        )?;
        Ok(Self {
            ids,
            values: HashMap::new(),
        })
    }

    pub(super) fn retain(&mut self, scope: &ForensicScope) -> Result<i64> {
        if let Some(id) = self.values.get(scope) {
            return Ok(*id);
        }
        let value = serde_json::to_vec(scope)?;
        let id = self.ids.resolve([&value])?;
        // Eviction changes lookup cost and never discards disk-resident evidence
        if self.values.len() == CACHE_ENTRIES {
            self.values.clear();
        }
        self.values.insert(scope.clone(), id);
        Ok(id)
    }
}
