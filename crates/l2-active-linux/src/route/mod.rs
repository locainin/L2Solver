//! Bounded Linux IPv6 route lookup for one selected NDP target

mod lookup;
mod message;
mod policy;

use lookup::RouteQuery;
pub use lookup::verify_on_link;

#[cfg(test)]
#[path = "../../tests/route/control.rs"]
mod control_tests;
#[cfg(test)]
#[path = "../../tests/route/message.rs"]
mod message_tests;
#[cfg(test)]
#[path = "../../tests/route/policy.rs"]
mod policy_tests;
#[cfg(test)]
#[path = "../../tests/route/veth.rs"]
mod veth_tests;
