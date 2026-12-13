use std::{
    error::Error,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use l2_helper::{
    FrontendTransport, HelperConfig, HelperReplyKind, HelperServer, InterfaceBindingRequest,
    PeerIdentity, QueueReceiveSocket, SessionId, SessionLimits, SessionStop, TransportError,
    decode_reply, local_transport_pair,
};
use l2_helper_protocol::{ControlAction, Message, MessageKind, PeerState, decode, encode};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[derive(Clone, Debug)]
struct Record {
    control: bool,
    bytes: Vec<u8>,
}

fn record(
    kind: MessageKind,
    sequence: u64,
    session: SessionId,
    binding: InterfaceBindingRequest,
) -> TestResult<Record> {
    let mut payload = [0; InterfaceBindingRequest::ENCODED_LENGTH];
    binding.encode(&mut payload)?;
    let slice = if kind == MessageKind::OpenReceive {
        payload.as_slice()
    } else {
        &[]
    };
    let mut bytes = vec![0; l2_helper_protocol::MAX_MESSAGE_LENGTH];
    let len = encode(&Message::new(kind, session, sequence, slice)?, &mut bytes)?;
    bytes.truncate(len);
    Ok(Record {
        control: kind == MessageKind::Cancel,
        bytes,
    })
}

// The protocol model governs framing/order; the receive service adds one open precondition
fn expected_reply(
    state: &mut PeerState,
    opened: &mut bool,
    record: &Record,
) -> Option<HelperReplyKind> {
    let message = decode(&record.bytes).ok()?;
    if record.control != (message.kind() == MessageKind::Cancel) {
        return None;
    }
    let before = *state;
    let Ok(action) = state.accept(&message) else {
        assert_eq!(*state, before, "rejected protocol input mutated state");
        return None;
    };
    match action {
        ControlAction::HandshakeAccepted => Some(HelperReplyKind::Ready),
        ControlAction::OpenReceive(_) if !*opened => {
            *opened = true;
            Some(HelperReplyKind::Ready)
        }
        ControlAction::ReceiveNext if *opened => Some(HelperReplyKind::Empty),
        ControlAction::Cancel => Some(HelperReplyKind::Cancelled),
        ControlAction::Close => Some(HelperReplyKind::Closed),
        ControlAction::OpenReceive(_) | ControlAction::ReceiveNext => None,
    }
}

fn receive(frontend: &FrontendTransport, control: bool) -> TestResult<Option<Vec<u8>>> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let res = if control {
            frontend.try_recv_cancel()
        } else {
            frontend.try_recv()
        };
        match res {
            Ok(bytes) => return Ok(Some(bytes)),
            Err(TransportError::PeerClosed) => return Ok(None),
            Err(TransportError::WouldBlock) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn run_trace(trace: &[Record], session: SessionId, binding: InterfaceBindingRequest) -> TestResult {
    let (frontend, transport) = local_transport_pair()?;
    let cfg = HelperConfig::new(
        session,
        PeerIdentity::current(),
        SessionLimits::new(10, 1024, Duration::from_secs(2))?,
    );
    let server = HelperServer::new(cfg, transport, QueueReceiveSocket::new(binding, vec![])?)?;
    let (tx, rx) = mpsc::sync_channel(1);
    let worker = thread::spawn(move || tx.send(server.run()));

    let (mut model, mut opened, mut terminal, mut rejected) =
        (PeerState::new(session), false, None, false);
    for rec in trace {
        let expected = expected_reply(&mut model, &mut opened, rec);
        if rec.control {
            frontend.try_send_cancel(&rec.bytes)?;
        } else {
            frontend.try_send(&rec.bytes)?;
        }
        let bytes = receive(&frontend, rec.control)?;
        if let Some(kind) = expected {
            let reply = decode_reply(
                bytes
                    .as_deref()
                    .ok_or("helper closed an accepted model transition")?,
            )?;
            let request = decode(&rec.bytes)?;
            assert_eq!(
                (reply.kind(), reply.session(), reply.sequence()),
                (kind, session, request.sequence()),
                "trace: {trace:?}"
            );
            if matches!(kind, HelperReplyKind::Closed | HelperReplyKind::Cancelled) {
                terminal = Some(kind);
                break;
            }
        } else {
            if let Some(bytes) = bytes {
                assert_eq!(decode_reply(&bytes)?.kind(), HelperReplyKind::Error);
            }
            rejected = true;
            break;
        }
    }
    // Deleted terminal records end by disconnect instead of waiting forever
    if terminal.is_none() && !rejected {
        drop(frontend);
    }
    let result = rx.recv_timeout(Duration::from_secs(3))?;
    worker.join().map_err(|_| "helper worker panicked")??;
    match terminal {
        Some(HelperReplyKind::Closed) => assert_eq!(result?.stop(), SessionStop::Closed),
        Some(HelperReplyKind::Cancelled) => assert_eq!(result?.stop(), SessionStop::Cancelled),
        _ => assert!(
            result.is_err(),
            "rejected or disconnected trace must fail closed"
        ),
    }
    Ok(())
}

#[test]
fn socket_helper_single_trace_mutations() -> TestResult {
    let (session, binding) = (
        SessionId::new([0x71; 16])?,
        InterfaceBindingRequest::new(1, 2, 3, 1)?,
    );
    for start in [1, u64::MAX - 4] {
        for ending in [MessageKind::Close, MessageKind::Cancel] {
            let kinds = [
                MessageKind::Hello,
                MessageKind::OpenReceive,
                MessageKind::ReceiveNext,
                MessageKind::ReceiveNext,
                ending,
            ];
            let baseline: Vec<_> = kinds
                .into_iter()
                .enumerate()
                .map(|(i, k)| {
                    record(
                        k,
                        if k == MessageKind::Cancel {
                            1
                        } else {
                            start + u64::try_from(i)?
                        },
                        session,
                        binding,
                    )
                })
                .collect::<TestResult<_>>()?;
            let mut traces = vec![baseline.clone()];
            for i in 0..baseline.len() {
                let mut deleted = baseline.clone();
                deleted.remove(i);
                traces.push(deleted);
                let mut dup = baseline.clone();
                dup.insert(i, baseline.get(i).ok_or("record index")?.clone());
                traces.push(dup);
                if i + 1 < baseline.len() {
                    let mut reordered = baseline.clone();
                    reordered.swap(i, i + 1);
                    traces.push(reordered);
                }
                for offset in [0, 5, 7, 35] {
                    let mut corrupted = baseline.clone();
                    *corrupted
                        .get_mut(i)
                        .and_then(|r| r.bytes.get_mut(offset))
                        .ok_or("corruption offset")? = 0;
                    traces.push(corrupted);
                }
                let mut trailing = baseline.clone();
                trailing.get_mut(i).ok_or("record index")?.bytes.push(0);
                traces.push(trailing);
            }
            for trace in traces {
                run_trace(&trace, session, binding)?;
            }
        }
    }
    Ok(())
}
