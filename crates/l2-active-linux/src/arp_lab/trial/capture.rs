use std::io;

// Capture must stop before either packet or byte budget can be exceeded
pub(super) struct Budget {
    packets: usize,
    bytes: usize,
    max_packets: usize,
    max_bytes: usize,
}

impl Budget {
    pub(super) const fn new(max_packets: usize, max_bytes: usize) -> Self {
        Self {
            packets: 0,
            bytes: 0,
            max_packets,
            max_bytes,
        }
    }

    pub(super) fn charge(&mut self, bytes: usize) -> io::Result<()> {
        let packets = self.packets.checked_add(1).ok_or_else(exhausted)?;
        let total = self.bytes.checked_add(bytes).ok_or_else(exhausted)?;
        if packets > self.max_packets || total > self.max_bytes {
            return Err(exhausted());
        }
        self.packets = packets;
        self.bytes = total;
        Ok(())
    }
}

fn exhausted() -> io::Error {
    io::Error::other("ARP lab capture budget exhausted")
}

// Multiple candidates prevent a one-packet conclusion
#[derive(Default)]
pub(super) struct PacketSelection(Option<Vec<u8>>);

impl PacketSelection {
    pub(super) fn record(&mut self, packet: &[u8]) -> io::Result<()> {
        if self.0.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "duplicate trial packet",
            ));
        }
        self.0 = Some(packet.to_vec());
        Ok(())
    }

    pub(super) fn packet(&self) -> Option<&[u8]> {
        self.0.as_deref()
    }
}
