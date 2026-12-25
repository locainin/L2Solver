//! Durable model checks and source-scoped event queries without copying a case per result

mod chain_deadline;
mod chains;
mod checks;
mod derivations;
mod event_reader;
mod events;
mod evidence;
mod external;
mod ledger;
mod log;
mod migration;
mod model;
mod objects;
mod receipts;
mod tool_receipts;
mod verify;

use crate::store::paths;
pub use chain_deadline::ChainDeadline;
pub(crate) use events::validate_event;
use log::{
    APPLICATION_ID, CHECK_IDENTITY_INDEX_SQL, EVENT_RECEIPTS_INDEX_SQL, VERSION, base_case_sha256,
    bounded_text, configure, encode_metadata, invalid, optional_sha256, required_sha256,
    validate_options,
};
pub use log::{Journal, Result};
pub use model::{
    Chain, ChainPlan, Check, CheckBindingOrigin, CheckKind, CheckOutcome,
    DEFAULT_MAX_TOOL_REPORT_BYTES, DerivationInput, DerivationSummary, Entry, Event, EventJoin,
    EventSelector, Hypothesis, JournalOptions, Overview, RecordedCheck, ToolReceiptSummary,
};
