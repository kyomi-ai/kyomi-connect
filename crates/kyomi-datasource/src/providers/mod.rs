//! Concrete datasource provider implementations.
//!
//! Each module implements [`crate::DatasourceProvider`] for a specific database
//! engine. Providers are constructed by the [`crate::factory::create_provider`]
//! function.
//!
//! All providers are feature-gated — only enabled providers are compiled.

// Shared modules — conditionally compiled based on which providers are enabled
#[cfg(any(
    feature = "postgres",
    feature = "mysql",
    feature = "redshift",
    feature = "clickhouse",
    feature = "snowflake",
    feature = "databricks",
    feature = "bigquery",
    feature = "sqlserver",
    feature = "synapse",
))]
pub(crate) mod sqlx_common;

#[cfg(any(
    feature = "postgres",
    feature = "mysql",
    feature = "redshift",
    feature = "clickhouse",
    feature = "snowflake",
    feature = "databricks",
    feature = "bigquery",
    feature = "sqlserver",
    feature = "synapse",
    feature = "datafusion-providers",
))]
pub(crate) mod sql_clauses;

#[cfg(any(feature = "sqlserver", feature = "synapse"))]
pub(crate) mod tsql_common;

/// Binary data as `0x` hex.
#[cfg(any(
    feature = "mysql",
    feature = "sqlserver",
    feature = "synapse",
    feature = "flaredb"
))]
pub(crate) fn hex_literal(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode_upper(bytes))
}

#[cfg(feature = "redshift")]
pub(crate) mod aws_sigv4;

// Provider modules
#[cfg(feature = "postgres")]
pub(crate) mod pg_values;

#[cfg(all(
    test,
    any(
        feature = "bigquery",
        feature = "clickhouse",
        feature = "databricks",
        feature = "snowflake"
    )
))]
pub(crate) mod empty_result_support;

#[cfg(feature = "postgres")]
pub mod postgres;

#[cfg(feature = "mysql")]
pub mod mysql;

#[cfg(feature = "redshift")]
pub mod redshift;

#[cfg(feature = "clickhouse")]
pub mod clickhouse;

#[cfg(feature = "snowflake")]
pub mod snowflake;

#[cfg(feature = "databricks")]
pub mod databricks;

#[cfg(feature = "sqlserver")]
pub mod sqlserver;

#[cfg(feature = "synapse")]
pub mod synapse;

#[cfg(feature = "bigquery")]
pub mod bigquery;

#[cfg(feature = "bigquery")]
pub mod google_adc;

#[cfg(feature = "bigquery")]
pub(crate) mod google_token;

#[cfg(feature = "flaredb")]
pub mod flaredb;

#[cfg(feature = "datafusion-providers")]
pub mod clickhouse_datafusion;

#[cfg(all(
    test,
    any(
        feature = "mysql",
        feature = "sqlserver",
        feature = "synapse",
        feature = "flaredb"
    )
))]
mod tests {
    #[test]
    fn hex_literal_writes_every_byte() {
        assert_eq!(super::hex_literal(&[]), "0x");
        assert_eq!(super::hex_literal(&[0x00, 0xBE, 0xEF]), "0x00BEEF");
    }
}
