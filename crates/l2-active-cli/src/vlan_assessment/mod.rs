//! Bounded two-interface ARP canary assessment

#[cfg(target_os = "linux")]
mod budget;
#[cfg(target_os = "linux")]
mod decision;
#[cfg(target_os = "linux")]
mod engine;
#[cfg(target_os = "linux")]
mod output;
#[cfg(target_os = "linux")]
mod prepare;
mod run;
#[cfg(target_os = "linux")]
mod scope;

pub use self::run::run;

#[cfg(all(test, target_os = "linux"))]
#[path = "../../../l2-active/tests/arp/fixture.rs"]
mod arp_fixture;
#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/vlan_assessment/budget.rs"]
mod budget_tests;
#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/vlan_assessment/decision.rs"]
mod decision_tests;
#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/vlan_assessment/engine.rs"]
mod engine_tests;
#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/vlan_assessment/report_fixture.rs"]
mod report_fixture;
#[cfg(all(test, target_os = "linux"))]
#[path = "../../tests/vlan_assessment/scope.rs"]
mod scope_tests;
