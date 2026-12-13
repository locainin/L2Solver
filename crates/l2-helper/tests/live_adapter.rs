//! Exercise custody and cancellation on a real socket isolated from the host

#![cfg(target_os = "linux")]

#[path = "../../l2-live/tests/receive/isolation.rs"]
mod isolation;

use l2_helper::{BudgetError, CancellationToken, HelperError, LiveReceiveSocket, ReceiveSocket};
use l2_io::LinkIo;
use l2_live::LiveLink;
use std::{error::Error, net::UdpSocket, time::Duration};

#[test]
fn cancelled_receive_preserves_the_queued_frame() -> Result<(), Box<dyn Error>> {
    if !isolation::run_in_private_namespace()? {
        return Ok(());
    }
    let receiver = UdpSocket::bind(("127.0.0.1", 0))?;
    receiver.set_read_timeout(Some(Duration::from_secs(1)))?;
    let sender = UdpSocket::bind(("127.0.0.1", 0))?;
    let link = LiveLink::open_with_limits("lo", 1, Duration::from_secs(3))?;
    let expected = link.interface_identity()?;
    // Observe the same private fixture through the process boundary
    let mut supervised = l2_helper::CaptureClient::open("lo", 1)?;
    assert_eq!(supervised.interface_identity()?, expected);
    let mut adapter = LiveReceiveSocket::new(link)?;
    adapter.revalidate()?;
    assert_eq!(adapter.binding().ifindex(), expected.ifindex());
    assert_eq!(adapter.binding().datalink(), expected.datalink());

    let running = CancellationToken::new();
    assert!(adapter.receive(&running)?.is_none());
    let marker = b"private adapter fixture";
    sender.send_to(marker, receiver.local_addr()?)?;
    let mut buffer = [0; 64];
    assert_eq!(receiver.recv(&mut buffer)?, marker.len());

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(adapter.receive(&cancelled)?.is_none());
    let bytes = adapter.receive(&running)?.ok_or("no queued frame")?;
    assert!(bytes.ends_with(marker));
    let frame = supervised.recv()?.ok_or("missing supervised frame")?;
    assert_eq!(frame.bytes(), bytes);
    assert_eq!(frame.metadata().linux_interface(), Some(expected.source()));
    assert_eq!(frame.metadata().link_type(), supervised.link_type());
    assert_eq!(frame.metadata().original_len(), u32::try_from(bytes.len())?);
    assert_eq!(
        frame
            .metadata()
            .timestamp()
            .ok_or("missing timestamp")?
            .resolution(),
        l2_capture::TimestampResolution::MICROSECOND
    );
    assert!(supervised.recv()?.is_none());
    assert_eq!(
        supervised.stop_reason(),
        Some(l2_live::StopReason::PacketLimit)
    );
    assert!(supervised.statistics()?.received() >= 1);
    assert!(matches!(
        adapter.receive(&running),
        Err(HelperError::Budget(BudgetError::FrameWouldExceedCount))
    ));
    Ok(())
}
