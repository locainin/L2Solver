//! Bounded typed VTP VLAN advertisements and database transactions

mod acquisition;
mod add;
mod delete;
mod encode;
mod monitor;
mod types;

pub use acquisition::{VtpDatabaseAcquisition, VtpDatabaseAcquisitionPlan};
pub use add::{VtpAddVlanProbe, VtpAddVlanTransactionProbe};
pub use delete::{VtpDeleteMode, VtpDeleteVlanProbe};
pub use monitor::{
    VtpDatabaseAcquisitionMonitor, VtpDatabaseAcquisitionReport, VtpDatabaseRequestProbe,
    VtpDatabaseRequestScope,
};
pub use types::{
    VTP_ADD_INTERVAL, VTP_ADD_SENDS, VTP_DATABASE_INTERVAL, VTP_DATABASE_SENDS,
    VTP_DELETE_INTERVAL, VTP_DELETE_SENDS, VtpDatabaseSnapshot, VtpEthernetVlan, VtpProbeError,
    VtpVersion,
};
