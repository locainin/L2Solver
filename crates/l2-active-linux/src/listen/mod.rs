//! Fixed multicast memberships for scoped capture operations

mod membership;
mod plan;

pub use plan::{join, join_ipv6_all_nodes, join_pae, join_pae_and_unicast, join_unicast};
