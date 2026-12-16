use std::error::Error;

use super::scope_tests as shared;

fn load_program() -> std::io::Result<Vec<rscap::filter::BpfInstruction>> {
    shared::program(|program| {
        super::dhcp_udp_load(
            program,
            [2, 0, 0, 0, 0, 1],
            &[[2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 3]],
        );
    })
}

fn server_program() -> std::io::Result<Vec<rscap::filter::BpfInstruction>> {
    shared::program(|program| {
        super::dhcp_udp(
            program,
            68,
            67,
            Some((0x1234_5678, [2, 0, 0, 0, 0, 1])),
            [2, 0, 0, 0, 0, 2],
        );
    })
}

#[test]
fn dhcp_active_filters_are_bounded_forward_only_programs() -> Result<(), Box<dyn Error>> {
    for instructions in [load_program()?, server_program()?] {
        assert_ne!(instructions.len(), 0);
        assert!(instructions.len() <= super::MAX_INSTRUCTIONS);
    }
    Ok(())
}

#[test]
fn load_filter_accepts_server_replies_and_rejects_wrong_direction_or_scope()
-> Result<(), Box<dyn Error>> {
    if crate::child_mode::selected("dhcp-load")? {
        return shared::check_child(load_program()?);
    }
    shared::run_fixture(
        "dhcp-load",
        "filter::dhcp_tests::load_filter_accepts_server_replies_and_rejects_wrong_direction_or_scope",
    )
}

#[test]
fn server_filter_pins_direction_transaction_and_client_identity() -> Result<(), Box<dyn Error>> {
    if crate::child_mode::selected("dhcp-server")? {
        return shared::check_child(server_program()?);
    }
    shared::run_fixture(
        "dhcp-server",
        "filter::dhcp_tests::server_filter_pins_direction_transaction_and_client_identity",
    )
}
