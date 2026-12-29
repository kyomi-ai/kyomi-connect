//! kyomi-datasource — Database provider implementations for Kyomi Connect.
//!
//! This crate contains the [`DatasourceProvider`] trait, result types, type
//! mappings, and concrete provider implementations for all 10 supported
//! datasource types (PostgreSQL, MySQL, Redshift, ClickHouse, Snowflake,
//! Databricks, SQL Server, Azure Synapse, BigQuery, FlareDB).
//!
//! Each provider can be independently enabled via Cargo feature flags.
//!
//! ## Architecture
//!
//! - **`provider`** — The async [`DatasourceProvider`] trait and result types
//!   ([`QueryResult`], [`DryRunResult`], [`ColumnInfo`], [`SimpleType`]).
//! - **`type_mapping`** — Functions to map provider-specific types (OIDs, type
//!   codes, type names) to the unified [`SimpleType`] enum.
//! - **`factory`** — The [`create_provider`] function that constructs concrete
//!   providers from datasource configuration and credentials.

use std::time::Duration;

pub mod arrow_builder;
pub mod factory;
pub mod net_policy;
pub mod oauth_refresh;
#[cfg(any(feature = "postgres", feature = "mysql"))]
mod policy_relay;
pub mod provider;
pub mod providers;
#[cfg(all(unix, any(feature = "postgres", feature = "mysql", feature = "ssh")))]
mod relay;
mod snowflake_account;
#[cfg(any(feature = "postgres", feature = "mysql"))]
mod sqlx;
#[cfg(feature = "ssh")]
pub mod ssh_tunnel;
pub mod stream;
#[cfg(all(test, any(feature = "bigquery", feature = "redshift")))]
mod test_env;
pub mod type_mapping;

// ---------------------------------------------------------------------------
// Re-exports — convenient access to key types
// ---------------------------------------------------------------------------

pub use factory::{
    UserContext, check_datasource_hosts, create_provider, create_provider_with_network,
    resolve_shared_credentials,
};
pub use net_policy::NetworkPolicy;
pub use oauth_refresh::{
    ensure_valid_oauth_credentials, ensure_valid_oauth_credentials_with_network,
};
pub use provider::{
    ColumnInfo, DatasourceProvider, DiscoveryResult, DryRunResult, QueryResult, QueryStatus,
    SimpleType,
};
pub use snowflake_account::snowflake_account_url;
pub use stream::{make_arrow_stream_channel, query_result_to_arrow_stream};

// ---------------------------------------------------------------------------
// Timeout constants
// ---------------------------------------------------------------------------

/// Timeout for establishing a connection during test-connection operations.
pub const DATASOURCE_TIMEOUT_CONNECT: Duration = Duration::from_secs(30);

/// Timeout for query execution.
pub const DATASOURCE_TIMEOUT_QUERY: Duration = Duration::from_secs(120);

/// Timeout for dry-run / SQL validation operations.
pub const DATASOURCE_TIMEOUT_DRY_RUN: Duration = Duration::from_secs(30);

/// Timeout for OAuth token refresh HTTP requests.
pub const OAUTH_REFRESH_TIMEOUT: Duration = Duration::from_secs(30);

/// Build a shared HTTP client with a proper User-Agent header.
///
/// Some APIs (notably Snowflake) reject requests without a User-Agent.
/// All HTTP clients in this crate should use this function.
pub fn http_client() -> kyomi_connect_protocol::Result<reqwest::Client> {
    http_client_builder().build().map_err(|e| {
        kyomi_connect_protocol::Error::Internal(format!("Failed to build HTTP client: {e}"))
    })
}

/// The shared HTTP client for a host a user typed (Snowflake account, Databricks
/// workspace). Unrestricted, it is [`http_client`]. Restricted, it reaches the
/// host the URL names only at the address `network` checked.
pub(crate) async fn network_http_client(
    network: &NetworkPolicy,
    url: &str,
) -> kyomi_connect_protocol::Result<reqwest::Client> {
    network
        .pin_http_url(http_client_builder(), url)
        .await?
        .build()
        .map_err(|e| {
            kyomi_connect_protocol::Error::Internal(format!(
                "Failed to build HTTP client: {}",
                e.without_url()
            ))
        })
}

/// Start an HTTP client with the shared User-Agent before provider-specific configuration.
pub(crate) fn http_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().user_agent("Kyomi/1.0")
}
