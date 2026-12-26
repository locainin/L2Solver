//! Exact tuple correlations between FTP control facts and reconstructed TCP sessions

mod correlate;
mod model;

pub use correlate::associate_data_sessions;
pub(crate) use correlate::payload_reversed;
pub use model::{
    FtpAssociationReport, FtpAssociationStatus, FtpControlEvent, FtpControlEventKind,
    FtpDataDirection, FtpDataMode, FtpEndpointAddressSource, FtpEndpointCandidate,
    FtpSessionAssociationStatus, FtpSessionCandidate, FtpTransferAction, FtpTransferAssessment,
    MAX_ASSOCIATED_SESSIONS, MAX_CONTROL_EVENTS, MAX_ENDPOINT_CANDIDATES, MAX_SESSION_CANDIDATES,
};
