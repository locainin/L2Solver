// The segmentation suite is grouped by planning, receipts, evaluation, and wire safety
#[path = "segmentation/arrival.rs"]
mod arrival;
#[path = "segmentation/commitments.rs"]
mod commitments;
#[path = "segmentation/evaluation.rs"]
mod evaluation;
#[path = "segmentation/model.rs"]
mod model;
#[path = "segmentation/planner.rs"]
mod planner;
#[path = "segmentation/planner_boundaries.rs"]
mod planner_boundaries;
#[path = "segmentation/receipt_causality.rs"]
mod receipt_causality;
#[path = "segmentation/receipt_evidence.rs"]
mod receipt_evidence;
#[path = "segmentation/security.rs"]
mod security;
#[path = "segmentation/support.rs"]
mod support;
#[path = "segmentation/virtual_fabric.rs"]
mod virtual_fabric;
