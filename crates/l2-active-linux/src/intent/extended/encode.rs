use std::io;

use l2_active::{
    dhcpv6::Dhcpv6ServerMessage, discovery::LldpMedApplication, stp::StpLoadKind,
    switching::vtp::VtpVersion, udld::UdldOpcode,
};

use crate::wire::Writer;

use super::{
    ExtendedIntentKind, VrrpFamily,
    wire_helpers::{
        dcbx_selector_wire, dcbx_tsa_wire, duration_millis, duration_millis_u32,
        duration_millis_u64, eapol_key_direction_wire, hsrp_opcode_wire, hsrp_state_wire,
        write_canary_identity, write_lacp_participant, write_optional_bytes, write_optional_ipv4,
        write_pagp_participant, write_qinq_stack, write_udld_identity,
    },
};

impl ExtendedIntentKind {
    pub(crate) fn write_open(&self, writer: &mut Writer) -> io::Result<()> {
        match self {
            Self::RaGuard { .. } | Self::Dhcpv6Shield { .. } => self.write_ipv6_state(writer),
            Self::NeighborOverride { .. } | Self::TaggedArp { .. } => {
                self.write_override_and_arp(writer)
            }
            Self::ProviderQinQProbe { .. }
            | Self::ProviderQinQMonitor { .. }
            | Self::Vxlan { .. }
            | Self::IslCanary { .. } => self.write_encapsulation(writer),
            Self::StpLoad { .. }
            | Self::StpAlternate { .. }
            | Self::Mstp { .. }
            | Self::Pvst { .. } => self.write_stp(writer),
            Self::CdpRefresh { .. } | Self::LldpMed { .. } => self.write_cdp_and_lldp(writer),
            Self::Dcbx { .. } => self.write_dcbx(writer),
            Self::HsrpAdvertisement { .. } | Self::GlbpMonitor { .. } | Self::GlbpProbe { .. } => {
                self.write_hsrp_and_glbp(writer)
            }
            Self::VrrpV3 { .. } => self.write_vrrp(writer),
            Self::Lacp { .. } | Self::Pagp { .. } | Self::Udld { .. } => {
                self.write_link_control(writer)
            }
            Self::MkaPosture { .. }
            | Self::EapolKeyMonitor { .. }
            | Self::EapolKeyRelay { .. }
            | Self::PppoeDiscovery { .. }
            | Self::VtpDatabaseRequest { .. } => self.write_access_and_switching(writer),
        }
    }

    fn write_ipv6_state(&self, writer: &mut Writer) -> io::Result<()> {
        match self {
            Self::RaGuard {
                source_ip,
                prefix,
                prefix_len,
                router_lifetime,
                valid_lifetime,
                preferred_lifetime,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.ipv6(*source_ip);
                writer.ipv6(*prefix);
                writer.u8(*prefix_len);
                writer.u64(duration_millis_u64(*router_lifetime)?);
                writer.u64(duration_millis_u64(*valid_lifetime)?);
                writer.u64(duration_millis_u64(*preferred_lifetime)?);
            }
            Self::Dhcpv6Shield {
                message,
                transaction,
                client_duid,
                iaid,
                server_ip,
                server_duid,
                client_mac,
                client_ip,
                offered_address,
                preferred_lifetime,
                valid_lifetime,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.u8(match message {
                    Dhcpv6ServerMessage::Advertise => 2,
                    Dhcpv6ServerMessage::Reply => 7,
                });
                writer.bytes(transaction);
                writer.u8_bytes(client_duid)?;
                writer.u32(*iaid);
                writer.ipv6(*server_ip);
                writer.u8_bytes(server_duid)?;
                writer.bytes(&client_mac.bytes());
                writer.ipv6(*client_ip);
                writer.ipv6(*offered_address);
                writer.u64(duration_millis_u64(*preferred_lifetime)?);
                writer.u64(duration_millis_u64(*valid_lifetime)?);
            }
            _ => return Err(crate::wire::invalid_record()),
        }
        Ok(())
    }

    fn write_override_and_arp(&self, writer: &mut Writer) -> io::Result<()> {
        match self {
            Self::NeighborOverride {
                observer_mac,
                observer_ip,
                prefix_len,
                target_ip,
                legitimate_owner_mac,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.bytes(&observer_mac.bytes());
                writer.ipv6(*observer_ip);
                writer.u8(*prefix_len);
                writer.ipv6(*target_ip);
                writer.bytes(&legitimate_owner_mac.bytes());
            }
            Self::TaggedArp {
                legitimate_owner_mac,
                target_mac,
                claimed_ip,
                target_ip,
                vlan,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.bytes(&legitimate_owner_mac.bytes());
                writer.bytes(&target_mac.bytes());
                writer.ipv4(*claimed_ip);
                writer.ipv4(*target_ip);
                writer.u16(*vlan);
            }
            _ => return Err(crate::wire::invalid_record()),
        }
        Ok(())
    }

    fn write_encapsulation(&self, writer: &mut Writer) -> io::Result<()> {
        match self {
            Self::ProviderQinQProbe {
                destination,
                stack,
                canary_identity,
                payload,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.bytes(destination);
                write_qinq_stack(writer, *stack);
                write_canary_identity(writer, *canary_identity);
                writer.bytes(payload);
            }
            Self::ProviderQinQMonitor {
                stack,
                canary_identity,
                sequence,
                nonce,
            } => {
                write_qinq_stack(writer, *stack);
                write_canary_identity(writer, *canary_identity);
                writer.u64(*sequence);
                writer.bytes(nonce);
            }
            Self::Vxlan {
                destination,
                vni,
                inner_source,
                inner_destination,
                steps,
                interval,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.bytes(&destination.mac().bytes());
                writer.ipv4(destination.ip());
                writer.u32(*vni);
                writer.bytes(&inner_source.bytes());
                writer.bytes(&inner_destination.bytes());
                writer.u64(duration_millis_u64(*interval)?);
                writer.u8(u8::try_from(steps.len()).map_err(io::Error::other)?);
                for step in steps {
                    writer.bytes(&step.source().mac().bytes());
                    writer.ipv4(step.source().ip());
                    writer.bytes(step.payload());
                }
            }
            Self::IslCanary {
                destination_mac,
                vlan_id,
                priority,
                port_index,
                canary_identity,
                payload,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.bytes(&destination_mac.bytes());
                writer.u16(*vlan_id);
                writer.u8(*priority);
                writer.u16(port_index.get());
                write_canary_identity(writer, *canary_identity);
                writer.bytes(payload);
            }
            _ => return Err(crate::wire::invalid_record()),
        }
        Ok(())
    }

    fn write_stp(&self, writer: &mut Writer) -> io::Result<()> {
        match self {
            Self::StpLoad {
                kind,
                identity_count,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.u8(match kind {
                    StpLoadKind::Configuration => 0,
                    StpLoadKind::TopologyChange => 1,
                });
                writer.u8(*identity_count);
            }
            Self::StpAlternate {
                root_mac,
                root_path_cost,
                port_number,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.bytes(&root_mac.bytes());
                writer.u32(*root_path_cost);
                writer.u16(*port_number);
            }
            Self::Mstp {
                external_root,
                regional_root,
                region_name,
                revision,
                digest,
                external_root_cost,
                internal_root_cost,
                port_number,
                remaining_hops,
                sends,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.bytes(&external_root.bytes());
                writer.bytes(&regional_root.bytes());
                writer.u8_bytes(region_name)?;
                writer.u16(*revision);
                writer.bytes(digest);
                writer.u32(*external_root_cost);
                writer.u32(*internal_root_cost);
                writer.u16(*port_number);
                writer.u8(*remaining_hops);
                writer.u8(*sends);
            }
            Self::Pvst {
                root_mac,
                vlans,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.bytes(&root_mac.bytes());
                writer.u8(u8::try_from(vlans.len()).map_err(io::Error::other)?);
                for vlan in vlans {
                    writer.u16(*vlan);
                }
            }
            _ => return Err(crate::wire::invalid_record()),
        }
        Ok(())
    }

    fn write_cdp_and_lldp(&self, writer: &mut Writer) -> io::Result<()> {
        match self {
            Self::CdpRefresh {
                version,
                hold_seconds,
                device,
                port,
                capabilities,
                address,
                software,
                platform,
                send_count,
                acknowledgement,
                ..
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.u8(*version);
                writer.u8(*hold_seconds);
                writer.u8_bytes(device)?;
                writer.u8_bytes(port)?;
                writer.u32(*capabilities);
                write_optional_ipv4(writer, *address);
                write_optional_bytes(writer, software.as_deref())?;
                write_optional_bytes(writer, platform.as_deref())?;
                writer.u8(*send_count);
            }
            Self::LldpMed {
                port_id,
                ttl_seconds,
                application,
                tagged,
                vlan,
                priority,
                dscp,
                send_count,
                acknowledgement,
                ..
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.u8_bytes(port_id)?;
                writer.u16(*ttl_seconds);
                writer.u8(match application {
                    LldpMedApplication::Voice => 1,
                    LldpMedApplication::VoiceSignaling => 2,
                });
                writer.bool(*tagged);
                writer.u16(*vlan);
                writer.u8(*priority);
                writer.u8(*dscp);
                writer.u8(*send_count);
            }
            _ => return Err(crate::wire::invalid_record()),
        }
        Ok(())
    }

    fn write_dcbx(&self, writer: &mut Writer) -> io::Result<()> {
        match self {
            Self::Dcbx {
                port_id,
                ttl_seconds,
                ets,
                pfc,
                applications,
                send_count,
                acknowledgement,
                ..
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.u8_bytes(port_id)?;
                writer.u16(*ttl_seconds);
                writer.bool(ets.willing());
                writer.bool(ets.credit_based_shaper());
                writer.u8(ets.max_traffic_classes());
                writer.bytes(ets.priority_to_class());
                writer.bytes(ets.class_bandwidth());
                for algorithm in ets.algorithms() {
                    writer.u8(dcbx_tsa_wire(*algorithm));
                }
                writer.bool(pfc.willing());
                writer.bool(pfc.macsec_bypass_capable());
                writer.u8(pfc.max_traffic_classes());
                writer.u8(pfc.enabled_priorities());
                writer.u8(u8::try_from(applications.len()).map_err(io::Error::other)?);
                for application in applications {
                    writer.u8(application.priority());
                    writer.u8(dcbx_selector_wire(application.selector()));
                    writer.u16(application.protocol());
                }
                writer.u8(*send_count);
            }
            _ => return Err(crate::wire::invalid_record()),
        }
        Ok(())
    }

    fn write_hsrp_and_glbp(&self, writer: &mut Writer) -> io::Result<()> {
        match self {
            Self::HsrpAdvertisement {
                use_virtual_mac,
                source_ip,
                virtual_ip,
                group,
                hello_seconds,
                hold_seconds,
                priority,
                opcode,
                state,
                authentication,
                repetitions,
                interval,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.bool(*use_virtual_mac);
                writer.ipv4(*source_ip);
                writer.ipv4(*virtual_ip);
                writer.u8(*group);
                writer.u8(*hello_seconds);
                writer.u8(*hold_seconds);
                writer.u8(*priority);
                writer.u8(hsrp_opcode_wire(*opcode));
                writer.u8(hsrp_state_wire(*state));
                writer.bytes(authentication);
                writer.u8(*repetitions);
                writer.u32(duration_millis_u32(*interval)?);
            }
            Self::GlbpMonitor { group } => {
                writer.bool(group.is_some());
                if let Some(group) = group {
                    writer.u16(*group);
                }
            }
            Self::GlbpProbe {
                source_ip,
                group,
                virtual_ip,
                state,
                priority,
                hello_millis,
                hold_millis,
                redirect_seconds,
                forwarder_timeout_seconds,
                repetitions,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.ipv4(*source_ip);
                writer.u16(*group);
                writer.ipv4(*virtual_ip);
                writer.u8(state.wire());
                writer.u8(*priority);
                writer.u32(*hello_millis);
                writer.u32(*hold_millis);
                writer.u16(*redirect_seconds);
                writer.u16(*forwarder_timeout_seconds);
                writer.u8(*repetitions);
            }
            _ => return Err(crate::wire::invalid_record()),
        }
        Ok(())
    }

    fn write_vrrp(&self, writer: &mut Writer) -> io::Result<()> {
        match self {
            Self::VrrpV3 {
                family,
                vrid,
                priority,
                interval_centiseconds,
                repetitions,
                send_interval,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                match family {
                    VrrpFamily::Ipv4 { source, addresses } => {
                        writer.u8(4);
                        writer.ipv4(*source);
                        writer.u8(u8::try_from(addresses.len()).map_err(io::Error::other)?);
                        for address in addresses {
                            writer.ipv4(*address);
                        }
                    }
                    VrrpFamily::Ipv6 { source, addresses } => {
                        writer.u8(6);
                        writer.ipv6(*source);
                        writer.u8(u8::try_from(addresses.len()).map_err(io::Error::other)?);
                        for address in addresses {
                            writer.ipv6(*address);
                        }
                    }
                }
                writer.u8(*vrid);
                writer.u8(*priority);
                writer.u16(*interval_centiseconds);
                writer.u8(*repetitions);
                writer.u32(duration_millis_u32(*send_interval)?);
            }
            _ => return Err(crate::wire::invalid_record()),
        }
        Ok(())
    }

    fn write_link_control(&self, writer: &mut Writer) -> io::Result<()> {
        match self {
            Self::Lacp {
                actor,
                partner,
                collector_max_delay,
                repetitions,
                interval,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                write_lacp_participant(writer, *actor);
                write_lacp_participant(writer, *partner);
                writer.u16(*collector_max_delay);
                writer.u8(*repetitions);
                writer.u16(duration_millis(*interval)?);
            }
            Self::Pagp {
                flags,
                local,
                partner,
                partner_count,
                repetitions,
                interval,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.u8(flags.raw());
                write_pagp_participant(writer, *local);
                writer.bool(partner.is_some());
                if let Some(partner) = partner {
                    write_pagp_participant(writer, *partner);
                }
                writer.u16(*partner_count);
                writer.u8(*repetitions);
                writer.u16(duration_millis(*interval)?);
            }
            Self::Udld {
                opcode,
                flags,
                local,
                device_name,
                echo_peer,
                message_interval,
                timeout_interval,
                initial_sequence,
                repetitions,
                interval,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.u8(match opcode {
                    UdldOpcode::Probe => 1,
                    UdldOpcode::Echo => 2,
                });
                writer.u8(flags.raw());
                write_udld_identity(writer, local)?;
                writer.u8_bytes(device_name)?;
                writer.bool(echo_peer.is_some());
                if let Some(peer) = echo_peer {
                    write_udld_identity(writer, peer)?;
                }
                writer.u8(*message_interval);
                writer.bool(timeout_interval.is_some());
                if let Some(timeout) = timeout_interval {
                    writer.u8(*timeout);
                }
                writer.u32(*initial_sequence);
                writer.u8(*repetitions);
                writer.u16(duration_millis(*interval)?);
            }
            _ => return Err(crate::wire::invalid_record()),
        }
        Ok(())
    }

    fn write_access_and_switching(&self, writer: &mut Writer) -> io::Result<()> {
        match self {
            Self::MkaPosture { acknowledgement } => {
                writer.u8(acknowledgement.wire_value());
            }
            Self::EapolKeyMonitor {
                authenticator,
                supplicant,
                direction,
            } => {
                writer.bytes(&authenticator.bytes());
                writer.bytes(&supplicant.bytes());
                writer.u8(eapol_key_direction_wire(*direction));
            }
            Self::EapolKeyRelay {
                authenticator,
                supplicant,
                direction,
                eapol,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.bytes(&authenticator.bytes());
                writer.bytes(&supplicant.bytes());
                writer.u8(eapol_key_direction_wire(*direction));
                writer.u16(u16::try_from(eapol.len()).map_err(io::Error::other)?);
                writer.bytes(eapol);
            }
            Self::PppoeDiscovery {
                service_name,
                host_unique,
            } => {
                writer.u8_bytes(service_name)?;
                writer.bytes(host_unique);
            }
            Self::VtpDatabaseRequest {
                peer,
                version,
                domain,
                revision,
                start_value,
                acknowledgement,
            } => {
                writer.u8(acknowledgement.wire_value());
                writer.bytes(&peer.bytes());
                writer.u8(match version {
                    VtpVersion::One => 1,
                    VtpVersion::Two => 2,
                });
                writer.u8_bytes(domain)?;
                writer.u32(*revision);
                writer.u16(*start_value);
            }
            _ => return Err(crate::wire::invalid_record()),
        }
        Ok(())
    }
}
