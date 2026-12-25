//! Execute bounded digest-consistent VTP database transactions

use std::{io::Write, path::Path, sync::atomic::AtomicBool};

#[cfg(target_os = "linux")]
use std::{
    fs::File,
    io::{self, Read},
};

#[cfg(target_os = "linux")]
use serde::Deserialize;

#[cfg(target_os = "linux")]
use crate::preflight::require_acknowledgements;
use crate::{
    ActiveOutcome, Error, OutputFormat, VtpAddVlanArgs, VtpDeleteAllVlansArgs, VtpDeleteVlanArgs,
    VtpTransactionArgs,
    runner::{InterfaceProbe, define_interface_probe, run_interface_probe},
};

#[cfg(target_os = "linux")]
const MAX_SNAPSHOT_BYTES: u64 = 65_536;

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(untagged)]
enum SnapshotInput {
    Report(AcquireReportEnvelope),
    Snapshot(SnapshotFile),
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
struct AcquireReportEnvelope {
    operation: String,
    snapshot: Option<SnapshotFile>,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotFile {
    #[serde(default)]
    source_mac: Option<String>,
    #[serde(default)]
    version: Option<u8>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    revision: Option<u32>,
    #[serde(default)]
    vlan_count: Option<usize>,
    vlans: Vec<SnapshotVlan>,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotVlan {
    id: u16,
    status: u8,
    vlan_type: u8,
    mtu: u16,
    said: u32,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    name_hex: Option<String>,
    #[serde(default)]
    tlvs: Vec<SnapshotTlv>,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotTlv {
    tag: u8,
    values: Vec<u16>,
}

pub fn run_delete(
    options: &VtpDeleteVlanArgs,
    format: OutputFormat,
    cancelled: &AtomicBool,
    output: &mut impl Write,
) -> Result<ActiveOutcome, Error> {
    run_interface_probe(
        &DeleteRunner(&options.transaction, Some(options.vlan_id)),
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
    run_interface_probe(
        &DeleteRunner(&options.transaction, None),
        format,
        cancelled,
        output,
    )
}

#[cfg(target_os = "linux")]
fn decode_name_bytes(vlan: &SnapshotVlan) -> Result<Vec<u8>, Error> {
    match (&vlan.name, &vlan.name_hex) {
        (Some(name), None) => Ok(name.as_bytes().to_vec()),
        (None, Some(hex)) => decode_hex_bytes(hex),
        (Some(_), Some(_)) => Err(Error::Encoding(io::Error::new(
            io::ErrorKind::InvalidInput,
            "VTP snapshot VLAN entry must specify only one of `name` or `name_hex`",
        ))),
        (None, None) => Err(Error::Encoding(io::Error::new(
            io::ErrorKind::InvalidInput,
            "VTP snapshot VLAN entry requires `name` or `name_hex`",
        ))),
    }
}

#[cfg(target_os = "linux")]
fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, Error> {
    let bytes = hex.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return Err(Error::Encoding(io::Error::new(
            io::ErrorKind::InvalidInput,
            "VTP snapshot `name_hex` must contain a nonzero even number of hex digits",
        )));
    }
    let mut out = Vec::new();
    out.try_reserve_exact(bytes.len() / 2)
        .map_err(|_| Error::Allocation)?;
    for &[high, low] in bytes.as_chunks::<2>().0 {
        let high = hex_nibble(high).ok_or_else(|| {
            Error::Encoding(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VTP snapshot `name_hex` contains non-hex data",
            ))
        })?;
        let low = hex_nibble(low).ok_or_else(|| {
            Error::Encoding(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VTP snapshot `name_hex` contains non-hex data",
            ))
        })?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
const fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn parse_snapshot_bytes(
    bytes: &[u8],
) -> Result<Vec<l2_active::switching::vtp::VtpEthernetVlan>, Error> {
    if bytes.is_empty() || bytes.len() > 65_536 {
        return Err(Error::Encoding(io::Error::new(
            io::ErrorKind::InvalidInput,
            "VTP snapshot JSON must contain 1 through 65536 bytes",
        )));
    }
    let decoded = match serde_json::from_slice::<SnapshotInput>(bytes).map_err(Error::encoding)? {
        SnapshotInput::Snapshot(file) => file,
        SnapshotInput::Report(envelope) => {
            if envelope.operation != "vtp_database_acquire" {
                return Err(Error::Encoding(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "VTP snapshot envelope must come from vtp_database_acquire",
                )));
            }
            envelope.snapshot.ok_or_else(|| {
                Error::Encoding(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "vtp_database_acquire report contains no acquired snapshot",
                ))
            })?
        }
    };
    // Guard against truncated acquire metadata when vlan_count is supplied
    if let Some(expected_count) = decoded.vlan_count
        && expected_count != decoded.vlans.len()
    {
        return Err(Error::Encoding(io::Error::new(
            io::ErrorKind::InvalidInput,
            "VTP snapshot vlan_count does not match vlans array length",
        )));
    }
    let _ = (
        &decoded.source_mac,
        decoded.version,
        &decoded.domain,
        decoded.revision,
    );
    let mut vlans = Vec::new();
    vlans
        .try_reserve_exact(decoded.vlans.len())
        .map_err(|_| Error::Allocation)?;
    for vlan in decoded.vlans {
        let name = decode_name_bytes(&vlan)?;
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
                &name,
                &tlvs,
            )
            .map_err(Error::encoding)?,
        );
    }
    Ok(vlans)
}

#[cfg(target_os = "linux")]
fn read_snapshot(path: &Path) -> Result<Vec<l2_active::switching::vtp::VtpEthernetVlan>, Error> {
    // Bound the read on the open descriptor directly to avoid metadata-to-read races,
    // and preserve filesystem I/O error kinds (NotFound, PermissionDenied) in Error::Scope.
    let file = File::open(path).map_err(Error::Scope)?;
    let mut bytes = Vec::new();
    file.take(MAX_SNAPSHOT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(Error::Scope)?;
    parse_snapshot_bytes(&bytes)
}

#[cfg(target_os = "linux")]
fn load_snapshot(
    source: l2_core::MacAddress,
    transaction: &VtpTransactionArgs,
) -> Result<l2_active::switching::vtp::VtpDatabaseSnapshot, Error> {
    require_acknowledgements(
        transaction.allow_vlan_advertisement,
        transaction.dedicated_interface,
        "VTP database transaction",
    )?;
    let version = l2_active::switching::vtp::VtpVersion::try_from(transaction.version)
        .map_err(Error::encoding)?;
    l2_active::switching::vtp::VtpDatabaseSnapshot::from_fields(
        source,
        version,
        transaction.domain.as_bytes(),
        transaction.revision,
        &read_snapshot(&transaction.snapshot)?,
    )
    .map_err(Error::encoding)
}

define_interface_probe! {
    run: run_add,
    runner: AddRunner,
    args: VtpAddVlanArgs,
    operation: "vtp_add_vlan",
    scope: |options| &options.transaction.scope,
    plan: l2_active::switching::vtp::VtpAddVlanTransactionProbe,
    report: l2_active::switching::vtp::VtpReport,
    prepare: |options, info, limits| {
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let snapshot = load_snapshot(source, &options.transaction)?;
        let added = l2_active::switching::vtp::VtpEthernetVlan::new(
            options.vlan_id,
            options.vlan_name.as_bytes(),
        )
        .map_err(Error::encoding)?;
        l2_active::switching::vtp::VtpAddVlanTransactionProbe::from_snapshot(
            source,
            options.transaction.updater,
            &snapshot,
            added,
            limits,
        )
        .map_err(Error::encoding)
    },
    open: |options, helper, info, plan, deadline, cancelled| {
        l2_active_linux::HelperLink::open_vtp_add_vlan_transaction(
            helper,
            &options.transaction.scope.interface,
            info,
            plan,
            deadline,
            cancelled,
        )
    },
    write: |options, info, plan, report, close_error, format, output| {
        let context = crate::listen_output::collection::Context::active(
            &options.transaction.scope.interface,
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
    },
}

#[cfg(target_os = "linux")]
struct DeletePlan {
    snapshot: l2_active::switching::vtp::VtpDatabaseSnapshot,
    probe: l2_active::switching::vtp::VtpDeleteVlanProbe,
}

struct DeleteRunner<'a>(&'a VtpTransactionArgs, Option<u16>);

impl InterfaceProbe for DeleteRunner<'_> {
    fn operation(&self) -> &'static str {
        if self.1.is_some() {
            "vtp_delete_vlan"
        } else {
            "vtp_delete_all_vlans"
        }
    }
    fn interface(&self) -> &l2_active_linux::InterfaceSelector {
        &self.0.scope.interface
    }
    #[cfg(target_os = "linux")]
    type Plan = DeletePlan;
    #[cfg(target_os = "linux")]
    type Report = l2_active::switching::vtp::VtpReport;
    #[cfg(target_os = "linux")]
    fn session(&self) -> &crate::SessionArgs {
        &self.0.scope.session
    }
    #[cfg(target_os = "linux")]
    fn prepare(
        &self,
        info: &l2_active_linux::InterfaceInfo,
        limits: l2_active::Limits,
    ) -> Result<Self::Plan, Error> {
        let source = l2_core::MacAddress::new(info.mac()).map_err(Error::Address)?;
        let snapshot = load_snapshot(source, self.0)?;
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
        .map_err(Error::encoding)?;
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
            &self.0.scope.interface,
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
            &self.0.scope.interface,
            info.vlan(),
            plan.probe.limits(),
            close_error,
        );
        crate::listen_output::switching::write_vtp_transaction(
            &context,
            self.operation(),
            plan.probe.domain(),
            plan.probe.revision(),
            self.1,
            report,
            format,
            output,
        )
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(subcommand)]
        command: crate::ActiveCommand,
    }

    #[test]
    fn snapshot_parser_accepts_name_and_vtp_acquire_name_hex_formats()
    -> Result<(), Box<dyn std::error::Error>> {
        use l2_active::switching::vtp::VtpEthernetVlan;

        let with_name = br#"{"vlans":[{"id":1,"status":0,"vlan_type":1,"mtu":1500,"said":100001,"name":"default"}]}"#;
        let parsed = parse_snapshot_bytes(with_name)?;
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed.first().map(VtpEthernetVlan::name),
            Some(b"default".as_slice())
        );

        let acquire_snapshot = br#"{"source_mac":"02:00:00:00:00:01","version":2,"domain":"lab","revision":5,"vlan_count":1,"vlans":[{"id":1,"status":0,"vlan_type":1,"mtu":1500,"said":100001,"name_hex":"64656661756c74","tlvs":[]}]}"#;
        let parsed_hex = parse_snapshot_bytes(acquire_snapshot)?;
        assert_eq!(parsed_hex.len(), 1);
        assert_eq!(
            parsed_hex.first().map(VtpEthernetVlan::name),
            Some(b"default".as_slice())
        );

        let acquire_report = br#"{"operation":"vtp_database_acquire","status":"database_acquired","snapshot":{"source_mac":"02:00:00:00:00:01","version":2,"domain":"lab","revision":5,"vlan_count":1,"vlans":[{"id":1,"status":0,"vlan_type":1,"mtu":1500,"said":100001,"name_hex":"64656661756c74","tlvs":[]}]}}"#;
        let parsed_report = parse_snapshot_bytes(acquire_report)?;
        assert_eq!(parsed_report.len(), 1);
        assert_eq!(
            parsed_report.first().map(VtpEthernetVlan::name),
            Some(b"default".as_slice())
        );

        // Reject ambiguous entry carrying both name and name_hex
        let both = br#"{"vlans":[{"id":1,"status":0,"vlan_type":1,"mtu":1500,"said":100001,"name":"default","name_hex":"64656661756c74"}]}"#;
        assert!(parse_snapshot_bytes(both).is_err());

        // Reject unknown fields in strict snapshot schema
        let unknown = br#"{"vlans":[{"id":1,"status":0,"vlan_type":1,"mtu":1500,"said":100001,"name":"default"}],"unexpected":true}"#;
        assert!(parse_snapshot_bytes(unknown).is_err());
        Ok(())
    }

    #[test]
    fn missing_snapshot_preserves_not_found_io_error_classification() {
        let missing = Path::new("/nonexistent-l2solver-vtp-snapshot-file.json");
        let err = read_snapshot(missing);
        assert!(
            matches!(err, Err(Error::Scope(ref io_err)) if io_err.kind() == io::ErrorKind::NotFound),
            "unexpected error: {err:?}"
        );
        if let Err(error) = err {
            assert_eq!(error.code(), "not_found");
        }
    }

    #[test]
    fn preflight_cancellation_uses_consistent_vtp_operation_names()
    -> Result<(), Box<dyn std::error::Error>> {
        let common = "--interface eth0 --domain lab --revision 1 --snapshot /tmp/snap.json --updater 192.0.2.1 --allow-vlan-advertisement --dedicated-interface";
        let cases = [
            (
                format!("active vtp add-vlan {common} --vlan-id 20 --vlan-name ops"),
                "vtp_add_vlan",
            ),
            (
                format!("active vtp delete-vlan {common} --vlan-id 20"),
                "vtp_delete_vlan",
            ),
            (
                format!("active vtp delete-all-vlans {common}"),
                "vtp_delete_all_vlans",
            ),
        ];
        for (command_line, expected_op) in cases {
            let parsed = TestCli::try_parse_from(command_line.split_whitespace())?;
            let mut out = Vec::new();
            let outcome = crate::execute(
                &crate::ActiveArgs {
                    format: OutputFormat::Json,
                    command: parsed.command,
                },
                &AtomicBool::new(true),
                &mut out,
            )?;
            assert_eq!(outcome, ActiveOutcome::Cancelled);
            let json: serde_json::Value = serde_json::from_slice(&out)?;
            assert_eq!(
                json.get("operation").and_then(serde_json::Value::as_str),
                Some(expected_op)
            );
        }
        Ok(())
    }
}
