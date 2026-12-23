use l2_helper_protocol::{
    ControlAction, InterfaceBindingRequest, Message, MessageKind, PeerState, ProtocolError,
    SessionId,
};

fn session(value: u8) -> Result<SessionId, ProtocolError> {
    SessionId::new([value; 16])
}

#[test]
fn cancellation_sequence_independent_workload_order() -> Result<(), Box<dyn std::error::Error>> {
    let expected = session(10)?;
    let mut state = PeerState::new(expected);
    state.accept(&Message::new(MessageKind::Hello, expected, 42, &[])?)?;
    let cancel = Message::new(MessageKind::Cancel, expected, 41, &[])?;
    assert_eq!(state.accept(&cancel)?, ControlAction::Cancel);
    assert_eq!(
        state.accept(&cancel),
        Err(ProtocolError::SequenceNotIncreasing)
    );
    assert_eq!(
        state.accept(&Message::new(MessageKind::Close, expected, 43, &[])?)?,
        ControlAction::Close
    );
    Ok(())
}

#[test]
fn newer_cancel_not_allocated_close() -> Result<(), Box<dyn std::error::Error>> {
    let expected = session(11)?;
    let mut state = PeerState::new(expected);
    state.accept(&Message::new(MessageKind::Hello, expected, 1, &[])?)?;
    state.accept(&Message::new(MessageKind::Cancel, expected, 3, &[])?)?;
    let close = Message::new(MessageKind::Close, expected, 2, &[])?;
    assert_eq!(state.accept(&close)?, ControlAction::Close);
    assert_eq!(
        state.accept(&close),
        Err(ProtocolError::SequenceNotIncreasing)
    );
    Ok(())
}

#[test]
fn enforces_handshake_and_sequence() -> Result<(), Box<dyn std::error::Error>> {
    let expected = session(1)?;
    let mut state = PeerState::new(expected);
    let receive = Message::new(MessageKind::ReceiveNext, expected, 1, &[])?;
    assert_eq!(
        state.accept(&receive),
        Err(ProtocolError::HandshakeRequired)
    );

    let hello = Message::new(MessageKind::Hello, expected, 1, &[])?;
    assert_eq!(state.accept(&hello)?, ControlAction::HandshakeAccepted);
    assert_eq!(
        state.accept(&hello),
        Err(ProtocolError::SequenceNotIncreasing)
    );

    // A rejected second handshake must not consume the next workload sequence
    let repeated = Message::new(MessageKind::Hello, expected, 2, &[])?;
    assert_eq!(
        state.accept(&repeated),
        Err(ProtocolError::UnexpectedMessageKind(MessageKind::Hello))
    );
    let receive = Message::new(MessageKind::ReceiveNext, expected, 2, &[])?;
    assert_eq!(state.accept(&receive)?, ControlAction::ReceiveNext);
    Ok(())
}

#[test]
fn rejects_wrong_session_cancels_work() -> Result<(), Box<dyn std::error::Error>> {
    let expected = session(1)?;
    let mut state = PeerState::new(expected);
    let wrong = Message::new(MessageKind::Hello, session(2)?, 1, &[])?;
    assert_eq!(state.accept(&wrong), Err(ProtocolError::SessionMismatch));

    let hello = Message::new(MessageKind::Hello, expected, 1, &[])?;
    state.accept(&hello)?;
    let cancel = Message::new(MessageKind::Cancel, expected, 2, &[])?;
    assert_eq!(state.accept(&cancel)?, ControlAction::Cancel);
    let receive = Message::new(MessageKind::ReceiveNext, expected, 3, &[])?;
    assert_eq!(state.accept(&receive), Err(ProtocolError::SessionStopping));

    let repeated_cancel = Message::new(MessageKind::Cancel, expected, 4, &[])?;
    assert_eq!(state.accept(&repeated_cancel)?, ControlAction::Cancel);
    let close = Message::new(MessageKind::Close, expected, 5, &[])?;
    assert_eq!(state.accept(&close)?, ControlAction::Close);
    Ok(())
}

#[test]
fn accepts_cancellation_before_handshake() -> Result<(), Box<dyn std::error::Error>> {
    let expected = session(4)?;
    let mut state = PeerState::new(expected);
    let cancel = Message::new(MessageKind::Cancel, expected, 1, &[])?;
    assert_eq!(state.accept(&cancel)?, ControlAction::Cancel);

    let receive = Message::new(MessageKind::ReceiveNext, expected, 2, &[])?;
    assert_eq!(state.accept(&receive), Err(ProtocolError::SessionStopping));
    Ok(())
}

#[test]
fn closes_session_idempotently() -> Result<(), Box<dyn std::error::Error>> {
    let expected = session(7)?;
    let mut state = PeerState::new(expected);
    let hello = Message::new(MessageKind::Hello, expected, 1, &[])?;
    state.accept(&hello)?;
    let close = Message::new(MessageKind::Close, expected, 2, &[])?;
    assert_eq!(state.accept(&close)?, ControlAction::Close);
    let close_again = Message::new(MessageKind::Close, expected, 3, &[])?;
    assert_eq!(state.accept(&close_again)?, ControlAction::Close);
    let open = Message::new(MessageKind::OpenReceive, expected, 4, &[0; 24])?;
    assert_eq!(state.accept(&open), Err(ProtocolError::SessionClosed));
    Ok(())
}

#[test]
fn invalid_binding_allows_same_sequence_retry() -> Result<(), Box<dyn std::error::Error>> {
    let id = session(3)?;
    let mut state = PeerState::new(id);
    state.accept(&Message::new(MessageKind::Hello, id, 1, &[])?)?;

    // Only the namespace inode is zero
    let mut payload = *b"ABCDEFGHabcdefgh12345678";
    payload.get_mut(8..16).ok_or("inode")?.fill(0);
    let invalid = Message::new(MessageKind::OpenReceive, id, 2, &payload)?;
    assert_eq!(
        state.accept(&invalid),
        Err(ProtocolError::InvalidInterfaceBinding)
    );

    let retry = Message::new(MessageKind::OpenReceive, id, 2, b"ABCDEFGHabcdefgh12345678")?;
    let binding = InterfaceBindingRequest::new(
        0x4142_4344_4546_4748,
        0x6162_6364_6566_6768,
        0x3132_3334,
        0x3536_3738,
    )?;
    assert_eq!(state.accept(&retry)?, ControlAction::OpenReceive(binding));
    assert_eq!(
        state.accept(&retry),
        Err(ProtocolError::SequenceNotIncreasing)
    );
    Ok(())
}
