use super::{FLOW_PAGE_SIZE, acquire_full_source};
use crate::workbench::expand::{ExpansionLimits, ExpansionService};
use l2_workbench::evidence::{Case, EvidenceStatus};
use l2_workbench::reconstruction::Limits;
use std::{error::Error, fs};

use support::{
    append_record, capture_from_frames, capture_with_flows, capture_with_late_http, find_http_body,
    pcap_header, tcp_frame, tcp_frame_on_ports, tiny_png, vlan_frame,
};

#[path = "full_source/omissions.rs"]
mod omissions;
#[path = "full_source/paging_and_cohorts.rs"]
mod paging_and_cohorts;
#[path = "full_source/support.rs"]
mod support;
