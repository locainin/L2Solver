//! Execute bounded digest-consistent VTP database transactions

use crate::{
    ActiveOutcome, Error, OutputFormat, SessionArgs, VtpAddVlanArgs, VtpDeleteAllVlansArgs,
    VtpDeleteVlanArgs,
    preflight::require_acknowledgements,
    runner::{InterfaceProbe, run_interface_probe},
};
use serde::Deserialize;
use std::{
    fs::File,
    io::{self, Read, Write},
    net::Ipv4Addr,
    path::Path,
    sync::atomic::AtomicBool,
};

const MAX_SNAPSHOT_BYTES: u64 = 65_536;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotFile {
    vlans: Vec<SnapshotVlan>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotVlan {
    id: u16,
    status: u8,
    vlan_type: u8,
    mtu: u16,
    said: u32,
    name: String,
    #[serde(default)]
    tlvs: Vec<SnapshotTlv>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotTlv {
    tag: u8,
    values: Vec<u16>,
}

struct VtpScope<'a> {
    interface: &'a l2_active_linux::InterfaceSelector,
    domain: &'a str,
    revision: u32,
    version: u8,
    snapshot: &'a Path,
    updater: Ipv4Addr,
    allow_vlan_advertisement: bool,
    dedicated_interface: bool,
    session: &'a SessionArgs,
}

pub fn run_add(
    options: &VtpAddVlanArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(&AddRunner(options), format, cancelled, output)
}

pub fn run_delete(
    options: &VtpDeleteVlanArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let scope = VtpScope {
        interface: &options.interface,
        domain: &options.domain,
        revision: options.revision,
        version: options.version,
        snapshot: &options.snapshot,
        updater: options.updater,
        allow_vlan_advertisement: options.allow_vlan_advertisement,
        dedicated_interface: options.dedicated_interface,
        session: &options.session,
    };
    run_interface_probe(
        &DeleteRunner(scope, Some(options.vlan_id)),
        format,
        cancelled,
        output,
    )
}

pub fn run_delete_all(
    options: &VtpDeleteAllVlansArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    let scope = VtpScope {
        interface: &options.interface,
        domain: &options.domain,
        revision: options.revision,
        version: options.version,
        snapshot: &options.snapshot,
        updater: options.updater,
        allow_vlan_advertisement: options.allow_vlan_advertisement,
        dedicated_interface: options.dedicated_interface,
        session: &options.session,
    };
    run_interface_probe(&DeleteRunner(scope, None), format, cancelled, output)
}

#[cfg(target_os = "linux")]
fn read_snapshot(path: &Path) -> Result<Vec<l2_active::switching::vtp::VtpEthernetVlan>, Error> {
    // Bound the read on the open descriptor directly to avoid metadata-to-read races
    let file = File::open(path).map_err(|error| Error::Encoding(io::Error::other(error)))?;
    let mut bytes = Vec::new();
    file.take(MAX_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| Error::Encoding(io::Error::other(error)))?;
    if bytes.is_empty() || bytes.len() > 65_536 {
        return Err(Error::Encoding(io::Error::new(
            io::ErrorKind::InvalidInput,
            "VTP snapshot JSON must contain 1 through 65536 bytes",
        )));
    }
    let decoded: SnapshotFile =
        serde_json::from_slice(&bytes).map_err(|error| Error::Encoding(io::Error::other(error)))?;
    let mut vlans = Vec::new();
    vlans
        .try_reserve_exact(decoded.vlans.len())
        .map_err(|_| Error::Allocation)?;
    for vlan in decoded.vlans {
        let tlvs = vlan
            .tlvs
            .into_iter()
            .map(|tlv| l2_active::switching::vtp::VtpVlanTlv {
                tag: tlv.tag,
                values: tlv.values,
            })
            .collect::<Vec<_>>();
        vlans.push(
            l2_active::switching::vtp::VtpEthernetVlan::from_fields(
                vlan.id,
                vlan.status,
                vlan.vlan_type,
                vlan.mtu,
                vlan.said,
                vlan.name.as_bytes(),
                &tlvs,
            )
            .map_err(|error| Error::Encoding(io::Error::other(error)))?,
        );
    }
    Ok(vlans)
}

#[cfg(target_os = "linux")]
fn load_snapshot(
    source: l2_onpath::MacAddress,
    scope: &VtpScope<'_>,
) -> Result<l2_active::switching::vtp::VtpDatabaseSnapshot, Error> {
    require_acknowledgements(
        scope.allow_vlan_advertisement,
        scope.dedicated_interface,
        "VTP database transaction",
    )?;
    let version = l2_active::switching::vtp::VtpVersion::try_from(scope.version)
        .map_err(|error| Error::Encoding(io::Error::other(error)))?;
    l2_active::switching::vtp::VtpDatabaseSnapshot::from_fields(
        source,
        version,
        scope.domain.as_bytes(),
        scope.revision,
        &read_snapshot(scope.snapshot)?,
    )
    .map_err(|error| Error::Encoding(io::Error::other(error)))
}

struct AddRunner<'a>(&'a VtpAddVlanArgs);

impl InterfaceProbe for AddRunner<'_> {
    fn operation(&self) -> &'static str {
        "vtp_add_vlan_transaction"
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = l2_active::switching::vtp::VtpAddVlanTransactionProbe;
    #[cfg(target_os = "linux")]
    type Report = l2_active::switching::vtp::VtpReport;
    #[cfg(target_os = "linux")]
    fn session(&self) -> &SessionArgs {
        &self.0.session
    }
    #[cfg(target_os = "linux")]
    fn prepare(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        limits: l2_active::Limits,
    ) -> Result<Self::Plan, Error> {
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let scope = VtpScope {
            interface: &self.0.interface,
            domain: &self.0.domain,
            revision: self.0.revision,
            version: self.0.version,
            snapshot: &self.0.snapshot,
            updater: self.0.updater,
            allow_vlan_advertisement: self.0.allow_vlan_advertisement,
            dedicated_interface: self.0.dedicated_interface,
            session: &self.0.session,
        };
        let snapshot = load_snapshot(source, &scope)?;
        let added = l2_active::switching::vtp::VtpEthernetVlan::new(
            self.0.vlan_id,
            self.0.vlan_name.as_bytes(),
        )
        .map_err(|error| Error::Encoding(io::Error::other(error)))?;
        l2_active::switching::vtp::VtpAddVlanTransactionProbe::from_snapshot(
            source,
            self.0.updater,
            &snapshot,
            added,
            limits,
        )
        .map_err(|error| Error::Encoding(io::Error::other(error)))
    }
    #[cfg(target_os = "linux")]
    fn open(
        &self,
        helper: &Path,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        deadline: std::time::Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<l2_active_linux::HelperLink> {
        l2_active_linux::HelperLink::open_vtp_add_vlan_transaction(
            helper,
            &self.0.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    }
    #[cfg(target_os = "linux")]
    fn collect(
        &self,
        plan: &Self::Plan,
        link: &mut l2_active_linux::HelperLink,
        cancelled: &AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<Self::Report, l2_active::RunError> {
        plan.run_until(link, cancelled, deadline)
    }
    #[cfg(target_os = "linux")]
    fn write(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        report: &Self::Report,
        close_error: Option<&io::Error>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        let context = crate::listen_output::collection::Context::active(
            &self.0.interface,
            info.vlan(),
            plan.limits(),
            close_error,
        );
        crate::listen_output::switching::write_vtp_transaction(
            &context,
            "vtp_add_vlan",
            plan.domain(),
            plan.revision(),
            Some(plan.added_vlan().id()),
            report,
            format,
            output,
        )
    }
}

#[cfg(target_os = "linux")]
struct DeletePlan {
    snapshot: l2_active::switching::vtp::VtpDatabaseSnapshot,
    probe: l2_active::switching::vtp::VtpDeleteVlanProbe,
}

struct DeleteRunner<'a>(VtpScope<'a>, Option<u16>);

impl InterfaceProbe for DeleteRunner<'_> {
    fn operation(&self) -> &'static str {
        if self.1.is_some() {
            "vtp_delete_vlan_transaction"
        } else {
            "vtp_delete_all_vlans_transaction"
        }
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        self.0.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = DeletePlan;
    #[cfg(target_os = "linux")]
    type Report = l2_active::switching::vtp::VtpReport;
    #[cfg(target_os = "linux")]
    fn session(&self) -> &SessionArgs {
        self.0.session
    }
    #[cfg(target_os = "linux")]
    fn prepare(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        limits: l2_active::Limits,
    ) -> Result<Self::Plan, Error> {
        let source = l2_onpath::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let snapshot = load_snapshot(source, &self.0)?;
        let mode = self.1.map_or(
            l2_active::switching::vtp::VtpDeleteMode::AllUserVlans,
            l2_active::switching::vtp::VtpDeleteMode::One,
        );
        let probe = l2_active::switching::vtp::VtpDeleteVlanProbe::from_snapshot(
            source,
            self.0.updater,
            &snapshot,
            mode,
            limits,
        )
        .map_err(|error| Error::Encoding(io::Error::other(error)))?;
        Ok(DeletePlan { snapshot, probe })
    }
    #[cfg(target_os = "linux")]
    fn open(
        &self,
        helper: &Path,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        deadline: std::time::Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<l2_active_linux::HelperLink> {
        l2_active_linux::HelperLink::open_vtp_delete_vlan_transaction(
            helper,
            self.0.interface,
            info,
            &plan.probe,
            &plan.snapshot,
            deadline,
            cancelled,
        )
    }
    #[cfg(target_os = "linux")]
    fn collect(
        &self,
        plan: &Self::Plan,
        link: &mut l2_active_linux::HelperLink,
        cancelled: &AtomicBool,
        deadline: std::time::Instant,
    ) -> Result<Self::Report, l2_active::RunError> {
        plan.probe.run_until(link, cancelled, deadline)
    }
    #[cfg(target_os = "linux")]
    fn write(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        plan: &Self::Plan,
        report: &Self::Report,
        close_error: Option<&io::Error>,
        format: OutputFormat,
        output: &mut impl Write,
    ) -> Result<ActiveOutcome, Error> {
        let context = crate::listen_output::collection::Context::active(
            self.0.interface,
            info.vlan(),
            plan.probe.limits(),
            close_error,
        );
        crate::listen_output::switching::write_vtp_transaction(
            &context,
            if self.1.is_some() {
                "vtp_delete_vlan"
            } else {
                "vtp_delete_all_vlans"
            },
            plan.probe.domain(),
            plan.probe.revision(),
            self.1,
            report,
            format,
            output,
        )
    }
}
