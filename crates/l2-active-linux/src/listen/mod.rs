//! Fixed multicast memberships for scoped capture operations

mod membership;
mod plan;

pub use plan::{
    join, join_cisco, join_glbp, join_ipv6_all_nodes, join_lacp, join_pae, join_pae_and_unicast,
    join_pvst, join_unicast, join_vrrp_v6,
};
