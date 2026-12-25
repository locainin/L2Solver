use crate::application::ftp_association_support::{
    endpoint, event, event_in_episode, scope, session,
};
use l2_workbench::{
    application::{
        ParseContext,
        ftp::association::{
            FtpAssociationReport, FtpControlEvent, FtpEndpointCandidate, FtpSessionCandidate,
            FtpTransferAssessment,
        },
    },
    reconstruction::TcpSession,
};

pub(super) const COMPLETE: ParseContext = ParseContext {
    start_known: true,
    end_observed: true,
};
pub(super) const UNKNOWN_START: ParseContext = ParseContext {
    start_known: false,
    end_observed: true,
};

pub(super) const ACTIVE_CLIENT: [u8; 4] = [192, 0, 2, 10];
pub(super) const ACTIVE_SERVER: [u8; 4] = [192, 0, 2, 20];
pub(super) const PASSIVE_CLIENT: [u8; 4] = [198, 51, 100, 9];
pub(super) const PASSIVE_SERVER: [u8; 4] = [203, 0, 113, 8];

pub(super) struct FtpEnv {
    pub(super) vlan: u16,
    pub(super) client_ip: [u8; 4],
    pub(super) client_port: u16,
    pub(super) server_ip: [u8; 4],
}

impl FtpEnv {
    pub(super) const fn active(vlan: u16) -> Self {
        Self {
            vlan,
            client_ip: ACTIVE_CLIENT,
            client_port: 40_000,
            server_ip: ACTIVE_SERVER,
        }
    }

    pub(super) const fn passive(vlan: u16) -> Self {
        Self {
            vlan,
            client_ip: PASSIVE_CLIENT,
            client_port: 42_000,
            server_ip: PASSIVE_SERVER,
        }
    }

    pub(super) fn c2s(&self, bytes: &[u8], pkt: u32) -> Result<FtpControlEvent, &'static str> {
        self.c2s_ctx(bytes, pkt, COMPLETE)
    }

    pub(super) fn c2s_ctx(
        &self,
        bytes: &[u8],
        pkt: u32,
        ctx: ParseContext,
    ) -> Result<FtpControlEvent, &'static str> {
        event(
            bytes,
            pkt,
            endpoint(self.client_ip, self.client_port),
            endpoint(self.server_ip, 21),
            scope(self.vlan),
            ctx,
        )
    }

    pub(super) fn c2s_ep(
        &self,
        bytes: &[u8],
        pkt: u32,
        ep: u32,
    ) -> Result<FtpControlEvent, &'static str> {
        event_in_episode(
            bytes,
            pkt,
            ep,
            endpoint(self.client_ip, self.client_port),
            endpoint(self.server_ip, 21),
            scope(self.vlan),
            COMPLETE,
        )
    }

    pub(super) fn s2c(&self, bytes: &[u8], pkt: u32) -> Result<FtpControlEvent, &'static str> {
        event(
            bytes,
            pkt,
            endpoint(self.server_ip, 21),
            endpoint(self.client_ip, self.client_port),
            scope(self.vlan),
            COMPLETE,
        )
    }

    pub(super) fn data(
        &self,
        pkt: u32,
        src: ([u8; 4], u16),
        dst: ([u8; 4], u16),
        gen_ambig: bool,
    ) -> TcpSession {
        session(
            scope(self.vlan),
            pkt,
            endpoint(src.0, src.1),
            endpoint(dst.0, dst.1),
            gen_ambig,
        )
    }
}

pub(super) fn first_transfer(
    r: &FtpAssociationReport,
) -> Result<&FtpTransferAssessment, &'static str> {
    r.transfers.first().ok_or("missing transfer assessment")
}

pub(super) fn first_ep(r: &FtpAssociationReport) -> Result<&FtpEndpointCandidate, &'static str> {
    first_transfer(r)?
        .endpoint_candidates
        .first()
        .ok_or("missing endpoint candidate")
}

pub(super) fn first_sess(r: &FtpAssociationReport) -> Result<&FtpSessionCandidate, &'static str> {
    first_ep(r)?
        .sessions
        .first()
        .ok_or("missing session candidate")
}
