//! Isolated domain core for Discord Admin Suite.
//!
//! Architectural boundary invariants (enforced by `tests/architecture_boundary.rs`):
//! - Zero `tauri::` imports or dependencies.
//! - Zero ambient global credential statics (`OnceLock` / `LazyLock` token singletons).

use serde::Serialize;

pub mod audit;
pub mod client;
pub mod filter;
pub mod harvester;
pub mod lease;
pub mod onboarding;
pub mod permissions;
pub mod purger;
pub mod snowflake;
pub mod vault_registry;

/// Non-sensitive metadata describing the running application core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppInfo {
    pub name: &'static str,
    pub version: &'static str,
}

/// Returns static application identity metadata without accessing global mutable state.
pub fn app_info() -> AppInfo {
    AppInfo {
        name: "Discord Admin Suite",
        version: env!("CARGO_PKG_VERSION"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_info_matches_package_version() {
        let info = app_info();
        assert_eq!(info.name, "Discord Admin Suite");
        assert_eq!(info.version, "0.1.0");
    }
}
