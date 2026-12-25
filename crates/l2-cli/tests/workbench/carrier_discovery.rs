use super::support::{path_arg, run};
use carrier_bit_planes::printable_bit_planes;
use l2_workbench::evidence::{Case, Edge, EvidenceStatus, SourceRange};
use serde_json::{Value, json};
use std::{error::Error, fs, path::PathBuf};

use support::{save_case_with_packets, write_discovery_plan};

#[path = "../../../../tests/fixtures/carrier_bit_planes.rs"]
mod carrier_bit_planes;

#[path = "carrier_discovery/plan.rs"]
mod plan;
#[path = "carrier_discovery/results.rs"]
mod results;
#[path = "carrier_discovery/support.rs"]
mod support;
