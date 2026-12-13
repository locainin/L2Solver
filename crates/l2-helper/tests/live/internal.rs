use super::*;
use l2_capture::{CaptureMetadata, Direction, FcsStatus, InterfaceId, LinkType};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn source(inode: u64) -> TestResult<LinuxInterfaceIdentity> {
    Ok(LinuxInterfaceIdentity::new(10, 20, 30, inode, 50)?)
}

fn packet(
    length: usize,
    original: u32,
    inode: u64,
    link: u16,
) -> TestResult<Poll<Option<CapturedFrame>>> {
    let metadata = CaptureMetadata::new(
        InterfaceId {
            section: 0,
            index: 0,
        },
        original,
        None,
        None,
        Direction::Unknown,
        None,
        FcsStatus::Unknown,
    )
    .with_linux_interface(source(inode)?)
    .with_link_type(LinkType::from_raw(link));
    Ok(Poll::Ready(Some(CapturedFrame::new(
        vec![42; length],
        metadata,
    )?)))
}

#[test]
fn maps_binding_and_exact_limit() -> TestResult {
    let held = source(40)?;
    assert_eq!(
        binding_for(held, 1)?,
        InterfaceBindingRequest::new(10, 20, 50, 1)?
    );
    let frame = packet(MAX_FRAME_BYTES, MAX_FRAME_BYTES.try_into()?, 40, 1)?;
    assert_eq!(
        delivery(frame, None, held, 1)?,
        Some(vec![42; MAX_FRAME_BYTES])
    );
    Ok(())
}

#[test]
fn rejects_replaced_object_or_layout() -> TestResult {
    for frame in [packet(1, 1, 41, 1)?, packet(1, 1, 40, 113)?] {
        assert!(matches!(
            delivery(frame, None, source(40)?, 1),
            Err(HelperError::Binding(BindingError::IdentityLost))
        ));
    }
    Ok(())
}

#[test]
fn rejects_oversized_or_truncated_frames() -> TestResult {
    let length = MAX_FRAME_BYTES + 1;
    for frame in [
        packet(length, length.try_into()?, 40, 1)?,
        packet(1, 2, 40, 1)?,
    ] {
        assert!(delivery(frame, None, source(40)?, 1).is_err());
    }
    Ok(())
}

#[test]
fn only_idle_poll_returns_empty() -> TestResult {
    let held = source(40)?;
    assert_eq!(delivery(Poll::Pending, None, held, 1)?, None);
    for (reason, expected) in [
        (StopReason::Deadline, BudgetError::Deadline),
        (StopReason::PacketLimit, BudgetError::FrameWouldExceedCount),
    ] {
        assert!(
            matches!(delivery(Poll::Ready(None), Some(reason), held, 1), Err(HelperError::Budget(actual)) if actual == expected)
        );
    }
    assert!(matches!(
        delivery(Poll::Ready(None), None, held, 1),
        Err(HelperError::Backend(_))
    ));
    Ok(())
}
