// Consolidated integration test binary for l2-helper-protocol
use l2_helper_protocol::{ProtocolError, SessionId};

fn session(value: u8) -> Result<SessionId, ProtocolError> {
    SessionId::new([value; 16])
}

#[path = "protocol/binding.rs"]
mod binding;
#[path = "protocol/codec.rs"]
mod codec;
#[path = "protocol/errors.rs"]
mod errors;
#[path = "protocol/message.rs"]
mod message;
#[path = "protocol/state.rs"]
mod state;
