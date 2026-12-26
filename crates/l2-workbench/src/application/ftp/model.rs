use crate::application::{ByteRange, ParseStatus};
use l2_discovery::NetworkAddress;
use serde::Serialize;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FtpItem {
    pub range: ByteRange,
    pub status: ParseStatus,
    pub kind: FtpKind,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum FtpKind {
    Command(FtpCommand),
    Reply(FtpReply),
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FtpCommand {
    pub verb_range: ByteRange,
    pub argument_range: Option<ByteRange>,
    pub action: FtpCommandAction,
    pub endpoint: Option<FtpEndpoint>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FtpCommandAction {
    Retrieve,
    Store,
    Passive,
    ExtendedPassive,
    ActiveEndpoint,
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FtpReply {
    pub code: u16,
    pub text_range: ByteRange,
    pub multiline: bool,
    pub endpoint: Option<FtpEndpoint>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct FtpEndpoint {
    /// EPSV reports only a port; its address comes from the control peer
    pub address: Option<NetworkAddress>,
    pub port: u16,
}
