//! Linux adapter for a live capture held entirely by the helper

use std::{io, task::Poll};

use l2_capture::{CapturedFrame, LinuxInterfaceIdentity};
use l2_live::{LiveLink, StopReason};

use crate::{
    BindingError, BudgetError, CancellationToken, HelperError, InterfaceBindingRequest,
    MAX_FRAME_BYTES, ReceiveSocket, ReplyError,
};

#[cfg(test)]
#[path = "../tests/live/internal.rs"]
mod tests;

/// A pre-opened, nonblocking Linux capture with its original live limits
pub struct LiveReceiveSocket {
    link: LiveLink,
    source: LinuxInterfaceIdentity,
    binding: InterfaceBindingRequest,
}

impl LiveReceiveSocket {
    /// Take custody of a link selected by the trusted launcher
    ///
    /// # Errors
    /// Returns an error if the retained kernel binding cannot be verified
    pub fn new(link: LiveLink) -> Result<Self, BindingError> {
        let identity = link
            .interface_identity()
            .map_err(|_| BindingError::IdentityLost)?;
        let source = identity.source();
        Ok(Self {
            link,
            source,
            binding: binding_for(source, identity.datalink())?,
        })
    }
}

fn binding_for(
    source: LinuxInterfaceIdentity,
    datalink: u32,
) -> Result<InterfaceBindingRequest, BindingError> {
    InterfaceBindingRequest::new(
        source.namespace_device(),
        source.namespace_inode(),
        source.ifindex(),
        datalink,
    )
    .map_err(|_| BindingError::IdentityLost)
}

impl ReceiveSocket for LiveReceiveSocket {
    fn binding(&self) -> InterfaceBindingRequest {
        self.binding
    }

    fn revalidate(&self) -> Result<(), BindingError> {
        let identity = self
            .link
            .interface_identity()
            .map_err(|_| BindingError::IdentityLost)?;
        // The wire binding omits the pinned sysfs object, so compare the full source
        if identity.source() != self.source || identity.datalink() != self.binding.datalink() {
            return Err(BindingError::IdentityLost);
        }
        Ok(())
    }

    fn receive(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<Option<Vec<u8>>, HelperError> {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let link = &mut self.link;
        let poll = link.try_recv().map_err(HelperError::Backend)?;
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        delivery(
            poll,
            link.stop_reason(),
            self.source,
            self.binding.datalink(),
        )
    }
}

fn delivery(
    poll: Poll<Option<CapturedFrame>>,
    stop: Option<StopReason>,
    source: LinuxInterfaceIdentity,
    datalink: u32,
) -> Result<Option<Vec<u8>>, HelperError> {
    let frame = match poll {
        Poll::Pending => return Ok(None),
        Poll::Ready(None) => {
            // Empty means retryable on the wire, so exhausted links must terminate
            return Err(match stop {
                Some(StopReason::Deadline) => HelperError::Budget(BudgetError::Deadline),
                Some(StopReason::PacketLimit) => {
                    HelperError::Budget(BudgetError::FrameWouldExceedCount)
                }
                None => HelperError::Backend(io::ErrorKind::UnexpectedEof.into()),
            });
        }
        Poll::Ready(Some(frame)) => frame,
    };
    let metadata = frame.metadata();
    if metadata.linux_interface() != Some(source)
        || u32::from(metadata.link_type().raw()) != datalink
    {
        return Err(HelperError::Binding(BindingError::IdentityLost));
    }
    // The byte-only reply cannot describe a missing tail or split a frame
    if frame.is_truncated() {
        return Err(HelperError::Backend(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated live frame",
        )));
    }
    if frame.captured_len() > MAX_FRAME_BYTES {
        return Err(HelperError::Reply(ReplyError::MessageTooLarge {
            length: frame.captured_len(),
            maximum: MAX_FRAME_BYTES,
        }));
    }
    Ok(Some(frame.bytes().to_vec()))
}
