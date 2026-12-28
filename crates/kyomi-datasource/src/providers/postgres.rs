//! PostgreSQL datasource provider using `sqlx`.
//!
//! Implements query execution for PostgreSQL databases with optional SSH tunnel
//! support. Connects via `sqlx::PgPool`; values are read by `pg_values`.
//!
//! ## Connection Config
//!
//! | Field | Type | Default | Description |
//! |-------|------|---------|-------------|
//! | `host` | string | `"localhost"` | PostgreSQL server hostname |
//! | `port` | int | `5432` | PostgreSQL port |
//! | `database` | string | `"postgres"` | Database name |
//! | `ssl_mode` | string | `"require"` | `disable`, `require`, `verify-ca`, `verify-full` |
//! | `ssh_enabled` | bool | `false` | Whether to use SSH tunnel |
//! | `ssh_host` | string | — | Bastion host for SSH tunnel |
//! | `ssh_port` | int | `22` | SSH port |
//! | `ssh_username` | string | — | SSH username |
//! | `ssh_private_key` | string | — | PEM-encoded SSH private key |
//! | `ssh_passphrase` | string | — | Passphrase for an encrypted `ssh_private_key` |
//! | `ssh_host_fingerprint` | string | — | Pinned bastion host key fingerprint (`SHA256:...`); new tunnels must set it, older unpinned ones still connect with a warning |
//!
//! ## Credentials
//!
//! | Field | Type | Description |
//! |-------|------|-------------|
//! | `username` | string | PostgreSQL username |
//! | `password` | string | PostgreSQL password |

use crate::sqlx;
use std::time::Instant;

use serde_json::Value;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use sqlx::{Column, PgPool, Row};

use super::pg_values;
use crate::provider::{ColumnInfo, DatasourceProvider, DryRunResult, QueryResult, QueryStatus};
#[cfg(feature = "ssh")]
use crate::ssh_tunnel::{SshTunnel, SshTunnelConfig};

use crate::net_policy::NetworkPolicy;
use crate::policy_relay::{PolicyRelay, bind_policy_relay};
use kyomi_connect_protocol::Error;

/// Default PostgreSQL port.
const DEFAULT_PORT: u16 = 5432;
/// Default SSL mode.
const DEFAULT_SSL_MODE: &str = "require";
/// Default database name.
const DEFAULT_DATABASE: &str = "postgres";

/// PostgreSQL datasource provider.
///
/// Manages a connection pool (`PgPool`) and an optional SSH tunnel.
/// Implements the full [`DatasourceProvider`] trait including query
/// execution with pagination, dry-run validation via `EXPLAIN`, and
/// graceful resource cleanup.
pub struct PostgresProvider {
    /// Connection pool.
    pool: PgPool,
    /// SSH tunnel, if configured. Held to keep the tunnel alive.
    #[cfg(feature = "ssh")]
    _ssh_tunnel: Option<SshTunnel>,
    /// Relay that checks and pins every connection when a network policy applies.
    _policy_relay: Option<PolicyRelay>,
}

impl PostgresProvider {
    /// Create a new PostgreSQL provider from connection config and credentials.
    ///
    /// Parses connection parameters, optionally sets up an SSH tunnel, configures
    /// SSL, and creates a connection pool.
    ///
    /// # Arguments
    ///
    /// * `connection_config` - Datasource-level configuration JSON.
    /// * `credentials` - Decrypted user-level credentials JSON.
    ///
    /// # Errors
    ///
    /// Returns an error if credentials are missing, SSH tunnel setup fails,
    /// or the connection pool cannot be created.
    pub async fn new(
        connection_config: &Value,
        credentials: &Value,
    ) -> kyomi_connect_protocol::Result<Self> {
        Self::new_with_network(
            connection_config,
            credentials,
            &NetworkPolicy::unrestricted(),
        )
        .await
    }

    /// Like [`new`](Self::new), but a direct connection is made only to an
    /// address `network` accepts, resolved and checked on every (re)connect.
    /// With an SSH tunnel the database is dialled from the bastion, which
    /// `network` checks instead.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new), plus the policy's refusal.
    pub async fn new_with_network(
        connection_config: &Value,
        credentials: &Value,
        network: &NetworkPolicy,
    ) -> kyomi_connect_protocol::Result<Self> {
        let host = connection_config
            .get("host")
            .and_then(|v| v.as_str())
            .unwrap_or("localhost")
            .to_string();

        let port = connection_config
            .get("port")
            .and_then(|v| v.as_u64())
            .map(|p| p as u16)
            .unwrap_or(DEFAULT_PORT);

        let database = connection_config
            .get("database")
            .and_then(|v| v.as_str())
            .unwrap_or(DEFAULT_DATABASE);

        let ssl_mode_str = connection_config
            .get("ssl_mode")
            .and_then(|v| v.as_str())
            .unwrap_or(DEFAULT_SSL_MODE);

        let username = credentials
            .get("username")
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::Provider("PostgreSQL requires a username".into()))?;

        let password = credentials
            .get("password")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        // SSH tunnel setup
        #[cfg(feature = "ssh")]
        let ssh_tunnel = match SshTunnelConfig::from_connection_config(connection_config) {
            Some(Ok(ssh_config)) => {
                let tunnel = SshTunnel::connect_with(&ssh_config, &host, port, network).await?;
                #[cfg(unix)]
                let tunnel = {
                    let mut tunnel = tunnel;
                    tunnel.bind_unix_socket(port).await?;
                    tunnel
                };
                Some(tunnel)
            }
            Some(Err(e)) => return Err(e),
            None => None,
        };

        // A direct connection is checked and pinned by the network policy; with a
        // tunnel the database is dialled from the bastion (checked by `connect_with`).
        #[cfg(feature = "ssh")]
        let tunneled = ssh_tunnel.is_some();
        #[cfg(not(feature = "ssh"))]
        let tunneled = false;
        let policy_relay = if tunneled {
            None
        } else {
            bind_policy_relay(network, &host, port).await?
        };

        let ssl_mode = parse_pg_ssl_mode(ssl_mode_str);

        tracing::info!(
            host = host,
            port = port,
            database = database,
            ssl_mode = ssl_mode_str,
            "Connecting to PostgreSQL"
        );

        let mut connect_options = PgConnectOptions::new()
            .host(&host)
            .port(port)
            .database(database)
            .username(username)
            .password(password)
            .ssl_mode(ssl_mode);

        #[cfg(feature = "ssh")]
        if let Some(tunnel) = &ssh_tunnel {
            connect_options = configure_pg_tunnel(connect_options, tunnel, "PostgreSQL")?;
        }

        // If a CA certificate path is specified, tell sqlx to use it for
        // server certificate verification (verify-ca / verify-full modes).
        if let Some(ssl_ca) = connection_config.get("ssl_ca").and_then(|v| v.as_str()) {
            connect_options = connect_options.ssl_root_cert(ssl_ca);
        }

        #[cfg(unix)]
        if let Some(relay) = &policy_relay {
            // Keep the host name for TLS; dial the relay that pins the address.
            connect_options = connect_options.socket(relay.dir());
        }

        let pool = tokio::time::timeout(
            crate::DATASOURCE_TIMEOUT_CONNECT,
            PgPool::connect_with(connect_options),
        )
        .await
        .map_err(|_| {
            Error::Internal(format!(
                "PostgreSQL connection timed out after {}s",
                crate::DATASOURCE_TIMEOUT_CONNECT.as_secs()
            ))
        })?
        .map_err(|e| Error::Internal(format!("PostgreSQL connection failed: {e}")))?;

        Ok(Self {
            pool,
            #[cfg(feature = "ssh")]
            _ssh_tunnel: ssh_tunnel,
            _policy_relay: policy_relay,
        })
    }
}

#[async_trait::async_trait]
impl DatasourceProvider for PostgresProvider {
    async fn test_connection(&self) -> kyomi_connect_protocol::Result<bool> {
        let result = tokio::time::timeout(
            crate::DATASOURCE_TIMEOUT_CONNECT,
            sqlx::query("SELECT 1").execute(&self.pool),
        )
        .await
        .map_err(|_| Error::Internal("PostgreSQL test connection timed out".into()))?
        .map_err(|e| Error::Internal(format!("PostgreSQL test connection failed: {e}")))?;

        // If execute succeeded, connection is working
        let _ = result;
        Ok(true)
    }

    async fn execute_query(
        &self,
        sql: &str,
        limit: Option<u32>,
        offset: Option<u32>,
        include_total: bool,
        _job_id: Option<&str>,
    ) -> kyomi_connect_protocol::Result<QueryResult> {
        let start = Instant::now();

        let prepared = super::sqlx_common::prepare_query(
            sql,
            limit,
            offset,
            super::sql_clauses::Dialect::Other,
        );

        // Get total count if requested (only for SELECT/WITH queries)
        let total_rows = if prepared.is_select && include_total {
            get_total_count(&self.pool, &prepared.sql_stripped).await
        } else {
            None
        };

        let paginated_sql = &prepared.sql;
        let effective_limit = limit.unwrap_or(1000);

        tracing::debug!(sql = %paginated_sql.chars().take(200).collect::<String>(), "Executing PostgreSQL query");

        // Execute the query with timeout
        let query_result = tokio::time::timeout(
            crate::DATASOURCE_TIMEOUT_QUERY,
            super::sqlx_common::fetch_all_with_columns(
                &self.pool,
                paginated_sql,
                super::sqlx_common::Describe::Prepared,
                pg_columns,
            ),
        )
        .await;

        let (rows_result, columns) = match query_result {
            Ok(Ok(fetched)) => fetched,
            Ok(Err(e)) => {
                tracing::error!(error = %e, "PostgreSQL query error");
                return Ok(QueryResult {
                    status: QueryStatus::Error,
                    columns: None,
                    total_rows: None,
                    has_more: false,
                    bytes_processed: None,
                    execution_time_ms: Some(start.elapsed().as_millis() as i64),
                    error: Some(super::sqlx_common::query_error_message(&e)),
                    record_batch: None,
                    job_id: None,
                });
            }
            Err(_) => {
                return Ok(QueryResult {
                    status: QueryStatus::Error,
                    columns: None,
                    total_rows: None,
                    has_more: false,
                    bytes_processed: None,
                    execution_time_ms: Some(start.elapsed().as_millis() as i64),
                    error: Some(format!(
                        "Query timed out after {}s",
                        crate::DATASOURCE_TIMEOUT_QUERY.as_secs()
                    )),
                    record_batch: None,
                    job_id: None,
                });
            }
        };

        // Build Arrow RecordBatch (the sole data path — JSON rows are not populated).
        let mut arrow_builder = if !columns.is_empty() {
            Some(crate::arrow_builder::ArrowResultBuilder::new(&columns))
        } else {
            None
        };

        for row in &rows_result {
            if let Some(ref mut builder) = arrow_builder {
                pg_row_to_arrow(row, &columns, builder);
            }
        }

        let record_batch =
            match crate::arrow_builder::finish_query_batch(arrow_builder, "PostgreSQL") {
                Ok(batch) => batch,
                Err(e) => return Ok(QueryResult::error(e)),
            };

        let row_count = record_batch.as_ref().map_or(0, |b| b.num_rows());
        let has_more = row_count == effective_limit as usize;
        let execution_time_ms = start.elapsed().as_millis() as i64;

        Ok(QueryResult {
            status: QueryStatus::Success,
            columns: Some(columns),
            total_rows,
            has_more,
            bytes_processed: None,
            execution_time_ms: Some(execution_time_ms),
            error: None,
            record_batch,
            job_id: None,
        })
    }

    async fn dry_run(&self, sql: &str) -> kyomi_connect_protocol::Result<DryRunResult> {
        let explain_sql = format!("EXPLAIN {sql}");

        let result = tokio::time::timeout(
            crate::DATASOURCE_TIMEOUT_DRY_RUN,
            sqlx::query(sqlx::AssertSqlSafe(explain_sql.as_str())).fetch_all(&self.pool),
        )
        .await;

        match result {
            Ok(Ok(_)) => Ok(DryRunResult::success("Query valid")),
            Ok(Err(e)) => {
                let (line, column) = parse_pg_error_position(&e, sql);
                Ok(DryRunResult::failure(e.to_string(), line, column))
            }
            Err(_) => Ok(DryRunResult::failure(
                format!(
                    "Dry run timed out after {}s",
                    crate::DATASOURCE_TIMEOUT_DRY_RUN.as_secs()
                ),
                None,
                None,
            )),
        }
    }

    async fn execute_query_stream_arrow(
        &self,
        sql: &str,
        limit: Option<u32>,
        offset: Option<u32>,
        include_total: bool,
        chunk_size: Option<u32>,
    ) -> kyomi_connect_protocol::Result<kyomi_connect_protocol::ArrowStream> {
        let start = Instant::now();
        let chunk_size = chunk_size.unwrap_or(100) as usize;

        let prepared = super::sqlx_common::prepare_query(
            sql,
            limit,
            offset,
            super::sql_clauses::Dialect::Other,
        );

        // Get total count if requested (only for SELECT/WITH queries)
        let total_rows = if prepared.is_select && include_total {
            get_total_count(&self.pool, &prepared.sql_stripped).await
        } else {
            None
        };

        tracing::debug!(
            sql = %prepared.sql.chars().take(200).collect::<String>(),
            "Arrow-streaming PostgreSQL query"
        );

        let paginated_sql = prepared.sql;
        let pool = self.pool.clone();

        let (tx, stream) = super::sqlx_common::make_arrow_stream_channel();

        tokio::spawn(async move {
            super::sqlx_common::drive_sqlx_stream_arrow(
                tx,
                pool,
                super::sqlx_common::StreamQuery {
                    sql: paginated_sql,
                    total_rows,
                    chunk_size,
                    start,
                    describe: super::sqlx_common::Describe::Prepared,
                },
                pg_columns,
                |row: &sqlx::postgres::PgRow,
                 columns: &[ColumnInfo],
                 builder: &mut crate::arrow_builder::ArrowResultBuilder| {
                    pg_row_to_arrow(row, columns, builder);
                },
            )
            .await;
        });

        Ok(stream)
    }

    async fn list_databases(&self) -> crate::provider::DiscoveryResult {
        match self
            .execute_query(
                "SELECT datname FROM pg_database \
                 WHERE datistemplate = false \
                 ORDER BY datname",
                None,
                None,
                false,
                None,
            )
            .await
            .and_then(crate::provider::QueryResult::into_success)
        {
            Ok(result) => {
                let items =
                    crate::provider::extract_string_col_from_batch(result.record_batch.as_ref(), 0);
                crate::provider::DiscoveryResult { items, error: None }
            }
            Err(e) => crate::provider::DiscoveryResult {
                items: vec![],
                error: Some(format!("Failed to list PostgreSQL databases: {e}")),
            },
        }
    }

    async fn list_schemas(&self) -> crate::provider::DiscoveryResult {
        match self
            .execute_query(
                "SELECT schema_name FROM information_schema.schemata \
                 WHERE schema_name NOT IN ('pg_catalog', 'information_schema', 'pg_toast') \
                 ORDER BY schema_name",
                None,
                None,
                false,
                None,
            )
            .await
            .and_then(crate::provider::QueryResult::into_success)
        {
            Ok(result) => {
                let items =
                    crate::provider::extract_string_col_from_batch(result.record_batch.as_ref(), 0);
                crate::provider::DiscoveryResult { items, error: None }
            }
            Err(e) => crate::provider::DiscoveryResult {
                items: vec![],
                error: Some(format!("Failed to list PostgreSQL schemas: {e}")),
            },
        }
    }

    async fn close(&self) {
        self.pool.close().await;
        tracing::debug!("PostgreSQL connection pool closed");
    }
}

/// Route upstream SQLx through SSH using the platform's supported transport.
#[cfg(feature = "ssh")]
pub(crate) fn configure_pg_tunnel(
    mut connect_options: PgConnectOptions,
    tunnel: &SshTunnel,
    database_label: &str,
) -> kyomi_connect_protocol::Result<PgConnectOptions> {
    #[cfg(unix)]
    {
        // Retain the database hostname for TLS while dialing the SSH relay.
        let socket = tunnel.unix_socket_dir().ok_or_else(|| {
            Error::Internal(format!("{database_label} SSH tunnel socket is unavailable"))
        })?;
        connect_options = connect_options.socket(socket);
    }

    #[cfg(windows)]
    {
        // Upstream SQLx cannot separate the TCP endpoint from its TLS host.
        // SSH encrypts the bastion leg; database TLS is disabled on Windows.
        let endpoint = tunnel.transport_addr();
        connect_options = connect_options
            .host(&endpoint.ip().to_string())
            .port(endpoint.port())
            .ssl_mode(PgSslMode::Disable);
        tracing::warn!(
            database = database_label,
            "Database TLS is disabled for SSH connections on Windows"
        );
    }

    Ok(connect_options)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Parse a PostgreSQL SSL mode string to the sqlx enum.
fn parse_pg_ssl_mode(mode: &str) -> PgSslMode {
    match mode {
        "disable" => PgSslMode::Disable,
        "prefer" => PgSslMode::Prefer,
        "require" => PgSslMode::Require,
        "verify-ca" => PgSslMode::VerifyCa,
        "verify-full" => PgSslMode::VerifyFull,
        _ => {
            tracing::warn!(
                mode = mode,
                "Unknown PostgreSQL ssl_mode, defaulting to Require"
            );
            PgSslMode::Require
        }
    }
}

/// Get total row count for a SELECT query.
///
/// Wraps the query in `SELECT COUNT(*) FROM (...) sub`. If the count query
/// fails (e.g., because of query complexity), returns `None` silently.
async fn get_total_count(pool: &PgPool, sql: &str) -> Option<i64> {
    let count_sql = format!("SELECT COUNT(*) FROM ({sql}) AS _count_subquery");

    match tokio::time::timeout(
        crate::DATASOURCE_TIMEOUT_QUERY,
        sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql.as_str())).fetch_one(pool),
    )
    .await
    {
        Ok(Ok(count)) => Some(count),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "Failed to get total count, continuing without it");
            None
        }
        Err(_) => {
            tracing::warn!("Total count query timed out, continuing without it");
            None
        }
    }
}

/// Append a PostgreSQL row's values directly to an [`ArrowResultBuilder`].
///
/// Also used by the Redshift provider (which shares the PostgreSQL wire protocol).
pub(crate) fn pg_row_to_arrow(
    row: &sqlx::postgres::PgRow,
    columns: &[ColumnInfo],
    builder: &mut crate::arrow_builder::ArrowResultBuilder,
) {
    for (idx, col) in columns.iter().enumerate() {
        match row.try_get_raw(idx) {
            Ok(value) => pg_values::append(builder, idx, col.col_type, value),
            Err(e) => builder.reject(idx, &e.to_string()),
        }
    }
    builder.finish_row();
}

/// Column metadata of a PostgreSQL row or statement.
pub(crate) fn pg_columns(columns: &[sqlx::postgres::PgColumn]) -> Vec<ColumnInfo> {
    columns
        .iter()
        .map(|col| ColumnInfo {
            name: col.name().to_string(),
            col_type: pg_values::column_type(col.type_info()),
        })
        .collect()
}

/// Parse PostgreSQL error for line/column position.
///
/// PostgreSQL errors include `statement_position` as a character offset.
/// We convert that to a (line, column) pair by counting newlines in the SQL.
fn parse_pg_error_position(error: &sqlx::Error, sql: &str) -> (Option<u32>, Option<u32>) {
    if let sqlx::Error::Database(db_err) = error {
        // sqlx DatabaseError doesn't directly expose statement_position,
        // but the error message often contains "at character N" or similar.
        let msg = db_err.message();

        // Try to find position info in the error message
        // PostgreSQL format: "... at character 42"
        if let Some(pos) = extract_character_position(msg) {
            return char_position_to_line_col(sql, pos);
        }

        // Also check the full error string representation
        let full_msg = error.to_string();
        if let Some(pos) = extract_character_position(&full_msg) {
            return char_position_to_line_col(sql, pos);
        }
    }

    (None, None)
}

/// Extract a character position from a PostgreSQL error message.
///
/// Looks for patterns like "at character 42" in the message.
fn extract_character_position(msg: &str) -> Option<usize> {
    // Pattern: "at character N" (PostgreSQL standard format)
    let pattern = "at character ";
    if let Some(idx) = msg.find(pattern) {
        let start = idx + pattern.len();
        let num_str: String = msg[start..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(pos) = num_str.parse::<usize>() {
            // PostgreSQL positions are 1-indexed
            return Some(pos);
        }
    }
    None
}

/// Convert a character position (1-indexed) to a (line, column) pair.
///
/// Also used by the Redshift provider for error position parsing.
pub(crate) fn char_position_to_line_col(sql: &str, char_pos: usize) -> (Option<u32>, Option<u32>) {
    if char_pos == 0 || char_pos > sql.len() {
        return (None, None);
    }

    let prefix = &sql[..char_pos.saturating_sub(1)];
    let line = prefix.chars().filter(|&c| c == '\n').count() as u32 + 1;

    // Column is position within the current line
    let last_newline = prefix.rfind('\n').map(|p| p + 1).unwrap_or(0);
    let column = (char_pos - last_newline) as u32;

    (Some(line), Some(column))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ssl_mode() {
        assert!(matches!(parse_pg_ssl_mode("disable"), PgSslMode::Disable));
        assert!(matches!(parse_pg_ssl_mode("prefer"), PgSslMode::Prefer));
        assert!(matches!(parse_pg_ssl_mode("require"), PgSslMode::Require));
        assert!(matches!(
            parse_pg_ssl_mode("verify-ca"),
            PgSslMode::VerifyCa
        ));
        assert!(matches!(
            parse_pg_ssl_mode("verify-full"),
            PgSslMode::VerifyFull
        ));
        // Unknown defaults to Require
        assert!(matches!(parse_pg_ssl_mode("unknown"), PgSslMode::Require));
    }

    #[test]
    fn char_position_to_line_col_single_line() {
        let sql = "SELECT * FROM users WHERE id = 1";
        let (line, col) = char_position_to_line_col(sql, 8);
        assert_eq!(line, Some(1));
        assert_eq!(col, Some(8));
    }

    #[test]
    fn char_position_to_line_col_multi_line() {
        let sql = "SELECT *\nFROM users\nWHERE id = 1";
        // Position 15 should be on line 2 (F=10, R=11, O=12, M=13, ' '=14, u=15)
        let (line, col) = char_position_to_line_col(sql, 15);
        assert_eq!(line, Some(2));
        assert_eq!(col, Some(6));
    }

    #[test]
    fn char_position_to_line_col_out_of_range() {
        let sql = "SELECT 1";
        let (line, col) = char_position_to_line_col(sql, 0);
        assert_eq!(line, None);
        assert_eq!(col, None);

        let (line, col) = char_position_to_line_col(sql, 100);
        assert_eq!(line, None);
        assert_eq!(col, None);
    }

    #[test]
    fn extract_character_position_found() {
        let msg = "ERROR: syntax error at character 42";
        assert_eq!(extract_character_position(msg), Some(42));
    }

    #[test]
    fn extract_character_position_not_found() {
        let msg = "ERROR: syntax error near 'FORM'";
        assert_eq!(extract_character_position(msg), None);
    }
}

#[cfg(test)]
mod partial_results_tests;
