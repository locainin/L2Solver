//! Read only the allocation dimensions needed before restoring replay histories

use serde::Deserialize;

pub(super) struct HistoryDimensions {
    pub(super) max_bytes: usize,
    pub(super) entry_capacity: usize,
    pub(super) marker_bytes: usize,
}

#[derive(Deserialize)]
struct Checkpoint {
    state: State,
}

#[derive(Deserialize)]
struct State {
    relational_samples: RelationalSamples,
}

#[derive(Deserialize)]
struct RelationalSamples {
    histories: Histories,
}

#[derive(Deserialize)]
struct Histories {
    slots: Vec<HistorySlot>,
}

#[derive(Deserialize)]
struct HistorySlot {
    history: SavedHistory,
}

#[derive(Deserialize)]
struct SavedHistory {
    max_bytes: usize,
    entry_capacity: usize,
    #[serde(default)]
    marker_bytes: Option<usize>,
}

pub(super) fn read(bytes: &[u8]) -> Result<Vec<HistoryDimensions>, serde_json::Error> {
    // Unknown checkpoint fields are parsed and discarded without building a JSON tree
    let checkpoint: Checkpoint = serde_json::from_slice(bytes)?;
    Ok(checkpoint
        .state
        .relational_samples
        .histories
        .slots
        .into_iter()
        .map(|slot| HistoryDimensions {
            max_bytes: slot.history.max_bytes,
            entry_capacity: slot.history.entry_capacity,
            // Older compatible histories did not record marker storage
            marker_bytes: slot.history.marker_bytes.unwrap_or(0),
        })
        .collect())
}
