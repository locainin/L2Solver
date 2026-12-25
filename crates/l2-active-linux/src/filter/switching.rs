//! Fixed receive filters for the selected DTP and VTP multicast profiles

use super::{Program, cisco_snap};

#[cfg(test)]
#[path = "../../tests/filter/switching.rs"]
mod tests;

/// Admit identifiable DTP frames, including malformed protocol content
pub(super) fn dtp(program: &mut Program) {
    cisco_snap(program, 0x2004);
}

/// Admit identifiable VTP frames, including malformed protocol content
pub(super) fn vtp(program: &mut Program) {
    cisco_snap(program, 0x2003);
}
