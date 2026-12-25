use wifi_codecs::{
    AkmSuite, CipherSuite, GroupManagementCipherSuite, PmfMode, SecurityProfile, SecurityProtocol,
};

use crate::{PmfStatus, SecurityEvidence, SecurityMode, model::fingerprint::SecurityFingerprint};

pub struct SecuritySummary {
    pub evidence: SecurityEvidence,
    pub psk_sae_advertised: bool,
    pub(crate) fingerprint: SecurityFingerprint,
}

pub fn summarize(
    privacy: bool,
    wps: bool,
    profiles: &[SecurityProfile],
    absence_is_complete: bool,
) -> SecuritySummary {
    // Unknown selectors cannot support a definitive security classification
    let selectors_classified = profiles.iter().all(|profile| {
        !matches!(profile.group_cipher(), CipherSuite::Unknown(_))
            && !profile
                .pairwise_ciphers()
                .iter()
                .any(|suite| matches!(suite, CipherSuite::Unknown(_)))
            && !profile
                .akms()
                .iter()
                .any(|suite| matches!(suite, AkmSuite::Unknown(_)))
            && !matches!(
                profile.group_management_cipher(),
                Some(GroupManagementCipherSuite::Unknown(_))
            )
    });
    let tkip = profiles.iter().any(|profile| {
        profile.group_cipher() == CipherSuite::Tkip
            || profile.pairwise_ciphers().contains(&CipherSuite::Tkip)
    });
    let wep = profiles.iter().any(|profile| {
        matches!(
            profile.group_cipher(),
            CipherSuite::Wep40 | CipherSuite::Wep104
        ) || profile
            .pairwise_ciphers()
            .iter()
            .any(|suite| matches!(suite, CipherSuite::Wep40 | CipherSuite::Wep104))
    });
    let has_wpa = profiles
        .iter()
        .any(|profile| profile.protocol() == SecurityProtocol::WpaLegacy);
    let has_rsn = profiles
        .iter()
        .any(|profile| profile.protocol() == SecurityProtocol::Rsn);
    let (known_rsn_mode, personal_transition_advertised) = rsn_mode(profiles);
    let rsn_mode = if has_rsn && selectors_classified {
        known_rsn_mode
    } else if has_rsn && personal_transition_advertised {
        // Retain positive PSK+SAE evidence without claiming the full profile is valid
        SecurityMode::Wpa2Wpa3PersonalTransition
    } else {
        SecurityMode::UnknownProtected
    };
    let suites_classified =
        selectors_classified && (!has_rsn || !matches!(rsn_mode, SecurityMode::UnknownProtected));
    let mode = match (has_wpa, has_rsn) {
        (true, true) => SecurityMode::WpaMixedLegacy,
        (true, false) => SecurityMode::WpaLegacy,
        (false, true) => rsn_mode,
        (false, false) if !absence_is_complete => SecurityMode::Unknown,
        (false, false) if privacy => SecurityMode::Wep,
        (false, false) => SecurityMode::Open,
    };
    // The least protective profile limits the aggregate PMF claim
    let pmf = match profiles.iter().map(SecurityProfile::pmf).min() {
        Some(PmfMode::Disabled) => PmfStatus::Disabled,
        Some(PmfMode::Capable) => PmfStatus::Capable,
        Some(PmfMode::Required) => PmfStatus::Required,
        None if absence_is_complete => PmfStatus::Disabled,
        None => PmfStatus::Unknown,
    };
    let security_complete = absence_is_complete && suites_classified;
    let evidence = SecurityEvidence::new(mode, tkip, wps, pmf)
        .with_wep(wep)
        .with_complete(security_complete);
    SecuritySummary {
        evidence,
        psk_sae_advertised: personal_transition_advertised,
        fingerprint: SecurityFingerprint::from_profiles(profiles, mode),
    }
}

fn rsn_mode(profiles: &[SecurityProfile]) -> (SecurityMode, bool) {
    let rsn_profiles = || {
        profiles
            .iter()
            .filter(|profile| profile.protocol() == SecurityProtocol::Rsn)
    };
    let has_psk = rsn_profiles()
        .flat_map(SecurityProfile::akms)
        .any(|akm| matches!(akm, AkmSuite::Psk | AkmSuite::FtPsk | AkmSuite::PskSha256));
    let has_sae = rsn_profiles()
        .flat_map(SecurityProfile::akms)
        .any(|akm| matches!(akm, AkmSuite::Sae | AkmSuite::FtSae | AkmSuite::SaeExtKey));
    let has_owe = rsn_profiles().any(|profile| profile.akms().contains(&AkmSuite::Owe));
    let has_suite_b = rsn_profiles()
        .flat_map(SecurityProfile::akms)
        .any(|akm| matches!(akm, AkmSuite::SuiteB | AkmSuite::SuiteB192));
    let has_legacy_enterprise = rsn_profiles().flat_map(SecurityProfile::akms).any(|akm| {
        matches!(
            akm,
            AkmSuite::Ieee8021x | AkmSuite::FtIeee8021x | AkmSuite::Ieee8021xSha256
        )
    });
    let has_enterprise = has_suite_b || has_legacy_enterprise;
    // NoGroupAddressedTraffic is valid as a group data cipher but never as a pairwise cipher
    let incompatible_cipher = rsn_profiles().any(|profile| {
        let group = profile.group_cipher();
        let bad_group = matches!(
            group,
            CipherSuite::UseGroup
                | CipherSuite::Wep40
                | CipherSuite::Wep104
                | CipherSuite::BipCmac128
        ) || (has_sae && group == CipherSuite::Tkip);
        let bad_pairwise = profile.pairwise_ciphers().iter().any(|&cipher| {
            matches!(
                cipher,
                CipherSuite::UseGroup
                    | CipherSuite::Wep40
                    | CipherSuite::Wep104
                    | CipherSuite::BipCmac128
                    | CipherSuite::NoGroupAddressedTraffic
            ) || (has_sae && cipher == CipherSuite::Tkip)
        });
        bad_group || bad_pairwise
    });
    let personal_transition_advertised = has_psk && has_sae;
    // The single-mode model cannot claim one of several incompatible AKM families
    if incompatible_cipher
        || (has_enterprise && (has_psk || has_sae || has_owe))
        || (has_owe && (has_psk || has_sae))
        || (has_suite_b && has_legacy_enterprise)
    {
        return (
            SecurityMode::UnknownProtected,
            personal_transition_advertised,
        );
    }
    let mode = if personal_transition_advertised {
        SecurityMode::Wpa2Wpa3PersonalTransition
    } else if has_sae {
        SecurityMode::Wpa3Personal
    } else if has_owe {
        SecurityMode::Owe
    } else if has_suite_b {
        SecurityMode::Wpa3Enterprise
    } else if has_enterprise {
        SecurityMode::Wpa2Enterprise
    } else if has_psk {
        SecurityMode::Wpa2Personal
    } else {
        SecurityMode::UnknownProtected
    };
    (mode, personal_transition_advertised)
}
