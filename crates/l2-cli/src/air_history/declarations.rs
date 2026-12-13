//! Compare advertisement shares without correlating senders across windows

use super::Bin;
use std::{
    cmp::Ordering,
    io::{self, Write},
};
use wifi_codecs::{
    AkmSuite, GroupManagementCipherSuite as Group, InformationElement, PmfMode, parse_security,
};

impl Bin {
    pub(super) fn declare(&mut self, label: &'static str) {
        *self.declarations.entry(label).or_default() += 1;
    }

    pub(super) fn record_rsn(&mut self, rsn: &InformationElement<'_>) {
        self.count("rsn");
        let Ok(profile) = parse_security(rsn) else {
            self.count("invalid_elements");
            return;
        };
        self.declare(match profile.pmf() {
            PmfMode::Required => "pmf_required",
            PmfMode::Capable => "pmf_capable",
            PmfMode::Disabled => "pmf_disabled",
        });
        // The codec supplies the effective default even when PMF is disabled
        if profile.pmf() != PmfMode::Disabled
            && let Some(cipher) = profile.group_management_cipher()
        {
            self.declare(group_label(cipher));
        }
        // AKM declarations alone cannot establish certification or negotiated security
        let akms = profile.akms();
        let psk = akms
            .iter()
            .any(|a| matches!(a, AkmSuite::Psk | AkmSuite::FtPsk));
        let sae = akms
            .iter()
            .any(|a| matches!(a, AkmSuite::Sae | AkmSuite::FtSae));
        self.declare(match (psk, sae) {
            (true, true) => "wpa2_wpa3_transition",
            (true, false) => "wpa2_psk",
            (false, true) => "wpa3_sae",
            (false, false) => "other_rsn_akm",
        });
    }

    pub(super) fn compare(&self, before: &Self, out: &mut impl Write) -> io::Result<()> {
        // Incomplete declarations cannot establish absence
        if [self, before]
            .iter()
            .any(|b| b.advertisements == 0 || b.counts.contains_key("invalid_elements"))
        {
            return Ok(());
        }
        let lost = before
            .declarations
            .keys()
            .filter(|key| !self.declarations.contains_key(*key));
        for key in self.declarations.keys().chain(lost) {
            // Cross multiplication preserves exact shares even in very large windows
            let current = self.weighted(key, before.advertisements);
            let previous = before.weighted(key, self.advertisements);
            let direction = match current.cmp(&previous) {
                Ordering::Equal => continue,
                Ordering::Less => "down",
                Ordering::Greater => "up",
            };
            write!(out, " drift_{key}={direction}")?;
        }
        Ok(())
    }

    fn weighted(&self, key: &str, total: u64) -> u128 {
        u128::from(self.declarations.get(key).copied().unwrap_or_default()) * u128::from(total)
    }
}

const fn group_label(cipher: Group) -> &'static str {
    match cipher {
        Group::BipCmac128 => "bip_cmac128",
        Group::BipCmac256 => "bip_cmac256",
        Group::BipGmac128 => "bip_gmac128",
        Group::BipGmac256 => "bip_gmac256",
        Group::NoGroupAddressedTraffic => "no_group_traffic",
        Group::Unknown(_) => "unknown_group_management",
    }
}
