//! The in-memory receive queue must preserve input on cancellation
use l2_helper::{
    BindingError, CancellationToken, HelperError, InterfaceBindingRequest, MAX_FRAME_BYTES,
    QueueReceiveSocket, ReceiveSocket, ReplyError,
};
use std::error::Error;

#[test]
fn cancelled_read_leaves_first_frame_queued() -> Result<(), Box<dyn Error>> {
    let binding = InterfaceBindingRequest::new(1, 2, 3, 1)?;
    let mut receiver = QueueReceiveSocket::new(binding, vec![vec![1], vec![2]])?;
    let stop = CancellationToken::default();
    let peer = stop.clone();
    stop.cancel();
    assert_eq!(receiver.receive(&peer)?, None);
    let running = CancellationToken::new();
    assert_eq!(receiver.receive(&running)?, Some(vec![1]));
    assert_eq!(receiver.receive(&running)?, Some(vec![2]));
    assert_eq!(receiver.receive(&running)?, None);
    Ok(())
}

#[test]
fn oversized_queued_frames_report_the_largest_length() -> Result<(), Box<dyn Error>> {
    let binding = InterfaceBindingRequest::new(1, 2, 3, 1)?;
    let frames = vec![
        vec![0; MAX_FRAME_BYTES + 1],
        vec![0; MAX_FRAME_BYTES + 3],
        vec![1],
    ];
    let result = QueueReceiveSocket::new(binding, frames);
    assert!(matches!(
        result,
        Err(HelperError::Reply(ReplyError::MessageTooLarge {
            length,
            maximum: MAX_FRAME_BYTES,
        })) if length == MAX_FRAME_BYTES + 3
    ));
    Ok(())
}

#[test]
fn replacement_does_not_redefine_original_binding() -> Result<(), Box<dyn Error>> {
    let original = InterfaceBindingRequest::new(1, 2, 3, 1)?;
    let replacement = InterfaceBindingRequest::new(1, 2, 4, 1)?;
    let mut receiver = QueueReceiveSocket::new(original, vec![])?;
    receiver.replace_binding(replacement);
    assert_eq!(receiver.binding(), replacement);
    assert_eq!(receiver.revalidate(), Err(BindingError::IdentityLost));
    receiver.replace_binding(original);
    receiver.revalidate()?;
    Ok(())
}
