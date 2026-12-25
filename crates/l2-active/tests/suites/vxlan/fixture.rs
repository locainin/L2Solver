use std::{error::Error, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    vxlan::{VxlanEndpoint, VxlanProbe},
};
use l2_canary::{AgentId, AgentKey, Canary, CanaryIdentity, RunId, SessionKey};
use l2_core::MacAddress;
use smoltcp::wire::{IpAddress, Ipv4Packet, UdpPacket};

use crate::support;

pub(super) struct Fixture {
    pub(super) identity: CanaryIdentity,
    pub(super) key: SessionKey,
    pub(super) source_a: VxlanEndpoint,
    pub(super) source_b: VxlanEndpoint,
    pub(super) remote: VxlanEndpoint,
    pub(super) inner_src: MacAddress,
    pub(super) inner_dst: MacAddress,
    pub(super) limits: Limits,
}

impl Fixture {
    pub(super) fn new() -> Result<Self, Box<dyn Error>> {
        let source = AgentId::new([0x22; 16])?;
        let identity = CanaryIdentity::new(
            RunId::from_recorded([0x11; 16])?,
            source,
            AgentId::new([0x33; 16])?,
        )?;
        Ok(Self {
            key: SessionKey::derive(&AgentKey::new(source, &[0x44; 32])?, &identity)?,
            identity,
            source_a: VxlanEndpoint::new(
                MacAddress::new([2, 0, 0, 0, 0, 1])?,
                [192, 0, 2, 10].into(),
            )?,
            source_b: VxlanEndpoint::new(
                MacAddress::new([2, 0, 0, 0, 0, 3])?,
                [192, 0, 2, 11].into(),
            )?,
            remote: VxlanEndpoint::new(
                MacAddress::new([2, 0, 0, 0, 0, 2])?,
                [192, 0, 2, 20].into(),
            )?,
            inner_src: MacAddress::new([2, 0, 0, 0, 1, 1])?,
            inner_dst: MacAddress::new([2, 0, 0, 0, 1, 2])?,
            limits: Limits::new(Duration::from_secs(1), 32, 65_536)?,
        })
    }

    pub(super) fn single(
        &self,
        src: VxlanEndpoint,
        dst: VxlanEndpoint,
        vni: u32,
        canary: &Canary,
    ) -> Result<VxlanProbe, Box<dyn Error>> {
        Ok(VxlanProbe::new_single(
            src,
            dst,
            vni,
            self.inner_src,
            self.inner_dst,
            canary,
            &self.key,
            self.limits,
        )?)
    }

    pub(super) fn reply(
        &self,
        dst: VxlanEndpoint,
        vni: u32,
        canary: &Canary,
    ) -> Result<ReceiveEvent, Box<dyn Error>> {
        let probe = VxlanProbe::new_single(
            self.remote,
            dst,
            vni,
            self.inner_dst,
            self.inner_src,
            canary,
            &self.key,
            self.limits,
        )?;
        let bytes = probe.frame().to_vec();
        let len = u32::try_from(bytes.len())?;
        Ok(ReceiveEvent::Frame(support::captured(
            bytes,
            Some(support::identity()?),
            len,
        )?))
    }
}

pub(super) fn fresh_nonce(tag: u64) -> [u8; l2_canary::NONCE_LEN] {
    use std::{collections::hash_map::RandomState, hash::BuildHasher};
    let state = RandomState::new();
    let hi = state.hash_one(tag);
    let lo = state.hash_one(tag ^ u64::MAX);
    ((u128::from(hi) << 64) | u128::from(lo)).to_be_bytes()
}

pub(super) fn recompute_ipv4_udp(frame: &mut [u8]) -> Result<(), Box<dyn Error>> {
    let ip_slice = frame.get_mut(14..).ok_or("missing IPv4")?;
    let mut ip = Ipv4Packet::new_checked(ip_slice)?;
    let src = IpAddress::Ipv4(ip.src_addr());
    let dst = IpAddress::Ipv4(ip.dst_addr());
    let mut udp = UdpPacket::new_checked(ip.payload_mut())?;
    udp.fill_checksum(&src, &dst);
    ip.fill_checksum();
    Ok(())
}
