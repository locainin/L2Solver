//! Fixed counters retain no packet bytes or source identifiers

use crate::report::Assessment;
use l2_codecs::StpBpduType;
use l2_discovery::TransportHeader;

#[derive(Default)]
pub(super) struct Details {
    ttl: Option<(u16, u16)>,
    config: u64,
    rapid: u64,
    changes: u64,
    requests: u64,
    replies: u64,
    tcp: u64,
    udp: u64,
    fragments: u64,
}

impl Details {
    pub(super) fn include(&mut self, assessment: &Assessment<'_>) {
        if let Some(ttl) = assessment
            .lldp
            .as_ref()
            .and_then(l2_codecs::LldpFrame::ttl_seconds)
        {
            let (low, high) = self.ttl.get_or_insert((ttl, ttl));
            *low = (*low).min(ttl);
            *high = (*high).max(ttl);
        }
        if let Some(stp) = &assessment.stp {
            match stp.bpdu_type {
                StpBpduType::Configuration => self.config += 1,
                StpBpduType::Rapid => self.rapid += 1,
                StpBpduType::TopologyChange => self.changes += 1,
            }
        }
        if let Some(arp) = assessment
            .network
            .as_ref()
            .and_then(|network| network.ethernet())
            .and_then(l2_discovery::arp_packet)
        {
            self.requests += u64::from(arp.operation == 1);
            self.replies += u64::from(arp.operation == 2);
        }
        if let Some(ip) = assessment.ip {
            self.fragments += u64::from(ip.fragmented);
            if let Some(transport) = ip.transport {
                match transport.header {
                    TransportHeader::Tcp { .. } => self.tcp += 1,
                    TransportHeader::Udp => self.udp += 1,
                }
            }
        }
    }

    pub(super) fn summary(&self) -> Option<String> {
        if let Some((low, high)) = self.ttl {
            return Some(if low == high {
                format!("TTL {low} s")
            } else {
                format!("TTL {low}–{high} s")
            });
        }
        if self.config + self.rapid + self.changes > 0 {
            return Some(format!(
                "Config {}  Rapid {}  TCN {}",
                self.config, self.rapid, self.changes
            ));
        }
        if self.requests + self.replies > 0 {
            return Some(format!(
                "Requests {}  Replies {}",
                self.requests, self.replies
            ));
        }
        (self.tcp + self.udp + self.fragments > 0).then(|| {
            format!(
                "TCP {}  UDP {}  Fragments {}",
                self.tcp, self.udp, self.fragments
            )
        })
    }
}
