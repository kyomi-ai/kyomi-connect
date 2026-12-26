//! ClickHouse datasource provider using the HTTP REST API.
//!
//! Implements query execution for ClickHouse databases using plain HTTP via
//! `reqwest`. ClickHouse exposes an HTTP interface on port 8123 (default)
//! that accepts SQL queries as POST body and returns results in various
//! formats. Queries use `JSONCompact` format for buffered execution.
//!
//! Supports optional SSH tunnel for databases behind firewalls.
//!
//! ## Connection Config
//!
//! | Field | Type | Default | Description |
//! |-------|------|---------|-------------|
//! | `host` | string | `"localhost"` | ClickHouse server hostname |
//! | `port` | int | `8123` | HTTP port |
//! | `database` | string | `"default"` | Default database |
//! | `secure` | bool | `false` | Use HTTPS instead of HTTP |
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
//! | Field | Type | Default | Description |
//! |-------|------|---------|-------------|
//! | `username` | string | `"default"` | ClickHouse username |
//! | `password` | string | `""` | ClickHouse password |

use std::sync::{Arc, LazyLock};
use std::time::Instant;

use chrono::NaiveDateTime;

use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use regex::Regex;
use serde_json::Value;
use tokio::sync::OnceCell;

use crate::provider::{
    ColumnInfo, DatasourceProvider, DryRunResult, QueryResult, QueryStatus, SimpleType,
};
#[cfg(feature = "ssh")]
use crate::ssh_tunnel::{SshTunnel, SshTunnelConfig};
use crate::type_mapping::map_clickhouse_type;

use crate::net_policy::NetworkPolicy;
use kyomi_connect_protocol::Error;

/// Default ClickHouse HTTP port.
const DEFAULT_PORT: u16 = 8123;
/// Default ClickHouse database.
const DEFAULT_DATABASE: &str = "default";
/// Default ClickHouse username.
const DEFAULT_USERNAME: &str = "default";

/// ClickHouse datasource provider.
///
/// Uses the ClickHouse HTTP interface with `reqwest` for stateless query
/// execution. Each query is a separate HTTP request — there is no persistent
/// connection to manage.
pub struct ClickHouseProvider {
    /// HTTP client for making requests.
    client: reqwest::Client,
    /// Base URL for ClickHouse HTTP API (e.g., `http://localhost:8123`).
    base_url: String,
    /// Database name.
    database: String,
    /// Whether the server timezone is UTC. Used to annotate DateTime strings
    /// with "Z" so JavaScript correctly interprets them as UTC.
    server_tz_is_utc: bool,
    /// Whether this user may set `output_format_json_quote_denormals`, asked
    /// once, at the first query.
    may_quote_denormals: Arc<OnceCell<bool>>,
    /// SSH tunnel, if configured. Held to keep the tunnel alive.
    #[cfg(feature = "ssh")]
    _ssh_tunnel: Option<SshTunnel>,
}

impl ClickHouseProvider {
    /// Create a new ClickHouse provider from connection config and credentials.
    ///
    /// Parses connection parameters, optionally sets up an SSH tunnel,
    /// and constructs the HTTP base URL.
    ///
    /// # Errors
    ///
    /// Returns an error if SSH tunnel setup, authentication header validation,
    /// or HTTP client construction fails.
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

    /// Like [`new`](Self::new), but a direct connection reaches the host only at
    /// the address `network` accepts (resolved and checked once, then pinned).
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
            .unwrap_or(DEFAULT_DATABASE)
            .to_string();

        let secure = connection_config
            .get("secure")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let username = credentials
            .get("username")
            .and_then(|v| v.as_str())
            .unwrap_or(DEFAULT_USERNAME)
            .to_string();

        let password = credentials
            .get("password")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        // SSH tunnel setup
        #[cfg(feature = "ssh")]
        let ssh_tunnel = match SshTunnelConfig::from_connection_config(connection_config) {
            Some(Ok(ssh_config)) => {
                let mut tunnel = SshTunnel::connect_with(&ssh_config, &host, port, network).await?;
                tunnel.bind_http_proxy().await?;

                Some(tunnel)
            }
            Some(Err(e)) => return Err(e),
            None => None,
        };

        let scheme = if secure { "https" } else { "http" };
        let base_url = format!("{scheme}://{host}:{port}");

        tracing::info!(
            host = host,
            port = port,
            database = database,
            secure = secure,
            "Connecting to ClickHouse"
        );

        let mut headers = reqwest::header::HeaderMap::new();
        for (name, value) in [
            ("x-clickhouse-user", username),
            ("x-clickhouse-key", password),
        ] {
            let mut value = reqwest::header::HeaderValue::from_str(&value)
                .map_err(|_| Error::Internal("Invalid ClickHouse authentication header".into()))?;
            value.set_sensitive(true);
            headers.insert(reqwest::header::HeaderName::from_static(name), value);
        }
        // Custom authentication headers are not stripped by reqwest on redirects.
        let builder = crate::http_client_builder()
            .default_headers(headers)
            .redirect(reqwest::redirect::Policy::none());
        #[cfg(feature = "ssh")]
        let builder = if let Some(tunnel) = &ssh_tunnel {
            builder.no_proxy().proxy(tunnel.http_proxy()?)
        } else {
            network.pin_http(builder, &host, port).await?
        };
        #[cfg(not(feature = "ssh"))]
        let builder = network.pin_http(builder, &host, port).await?;
        let client = builder.build().map_err(|e| {
            Error::Internal(format!(
                "Failed to build ClickHouse HTTP client: {}",
                e.without_url()
            ))
        })?;

        // Query the server timezone to determine if DateTime strings are UTC.
        // ClickHouse HTTP API returns DateTime as bare strings with no timezone
        // indicator. We need to know the server timezone to annotate them correctly.
        let server_tz_is_utc = {
            let tz_url = format!("{}/?database={}", base_url, urlencoded(&database));
            match tokio::time::timeout(
                crate::DATASOURCE_TIMEOUT_CONNECT,
                client.post(&tz_url).body("SELECT timezone()").send(),
            )
            .await
            {
                Ok(Ok(resp)) if resp.status().is_success() => {
                    let body = resp.text().await.unwrap_or_default();
                    body.trim() == "UTC"
                }
                _ => {
                    // If we can't determine the timezone, assume UTC (the most
                    // common ClickHouse configuration).
                    true
                }
            }
        };

        tracing::info!(server_tz_is_utc, "ClickHouse server timezone detected");

        Ok(Self {
            client,
            base_url,
            database,
            server_tz_is_utc,
            may_quote_denormals: Arc::new(OnceCell::new()),
            #[cfg(feature = "ssh")]
            _ssh_tunnel: ssh_tunnel,
        })
    }

    /// The result format to ask for, as URL parameters.
    ///
    /// ClickHouse's JSON writes `NaN` and `Infinity` as `null` unless a setting
    /// says to quote them. A user in read-only mode may not change settings, so
    /// such a user gets the format that writes every value as a string.
    async fn result_format(&self) -> Result<ResultFormat, Error> {
        let may_quote = self
            .may_quote_denormals
            .get_or_try_init(|| async {
                let response = self
                    .execute_http(
                        "SELECT readonly FROM system.settings \
                         WHERE name = 'output_format_json_quote_denormals'",
                        None,
                    )
                    .await?;
                let success = response.status().is_success();
                let body = response.text().await.unwrap_or_default();
                // The server refused the request itself, e.g. the password.
                if !success {
                    return Err(Error::Internal(body));
                }
                match body.trim() {
                    "0" => Ok(true),
                    "1" => Ok(false),
                    other => Err(Error::Internal(format!(
                        "Could not read whether ClickHouse lets this user change settings: {other}"
                    ))),
                }
            })
            .await?;
        Ok(if *may_quote {
            ResultFormat::Json
        } else {
            ResultFormat::Strings
        })
    }

    /// Execute a raw SQL query via the ClickHouse HTTP API.
    ///
    /// Returns the raw response body as a string. Used internally for
    /// both data queries and metadata queries.
    async fn execute_http(
        &self,
        sql: &str,
        format: Option<&str>,
    ) -> Result<reqwest::Response, Error> {
        let mut url = format!("{}/?database={}", self.base_url, urlencoded(&self.database));

        // Add format if specified
        if let Some(fmt) = format {
            url.push_str(&format!("&default_format={fmt}"));
        }

        let response = tokio::time::timeout(
            crate::DATASOURCE_TIMEOUT_QUERY,
            self.client.post(&url).body(sql.to_string()).send(),
        )
        .await
        .map_err(|_| {
            Error::Internal(format!(
                "ClickHouse query timed out after {}s",
                crate::DATASOURCE_TIMEOUT_QUERY.as_secs()
            ))
        })?
        .map_err(|e| {
            Error::Internal(format!(
                "ClickHouse HTTP request failed: {}",
                e.without_url()
            ))
        })?;

        Ok(response)
    }
}

/// The exception a `JSONCompact` response reports beside its rows. A server
/// with `http_write_exception_in_output_format=1` ends a query that failed
/// partway with valid JSON holding the rows sent so far and this field.
fn response_exception(response: &Value) -> Option<&str> {
    response.get("exception").and_then(|e| e.as_str())
}

#[async_trait::async_trait]
impl DatasourceProvider for ClickHouseProvider {
    async fn test_connection(&self) -> kyomi_connect_protocol::Result<bool> {
        let response = tokio::time::timeout(
            crate::DATASOURCE_TIMEOUT_CONNECT,
            self.client
                .post(format!(
                    "{}/?database={}",
                    self.base_url,
                    urlencoded(&self.database)
                ))
                .body("SELECT 1")
                .send(),
        )
        .await
        .map_err(|_| Error::Internal("ClickHouse test connection timed out".into()))?
        .map_err(|e| {
            Error::Internal(format!(
                "ClickHouse test connection failed: {}",
                e.without_url()
            ))
        })?;

        if response.status().is_success() {
            Ok(true)
        } else {
            let body = response.text().await.unwrap_or_default();
            Err(Error::Internal(format!(
                "ClickHouse test connection failed: {body}"
            )))
        }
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

        let prepared = super::sqlx_common::prepare_query(sql, limit, offset);

        let paginated_sql = &prepared.sql;
        let effective_limit = limit.unwrap_or(1000);

        tracing::debug!(
            sql = %paginated_sql.chars().take(200).collect::<String>(),
            "Executing ClickHouse query"
        );

        let format = match self.result_format().await {
            Ok(format) => format,
            Err(e) => return Ok(QueryResult::error(e.to_string())),
        };
        let response = match self
            .execute_http(paginated_sql, Some(format.url_parameters()))
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return Ok(QueryResult {
                    status: QueryStatus::Error,
                    columns: None,
                    total_rows: None,
                    has_more: false,
                    bytes_processed: None,
                    execution_time_ms: Some(start.elapsed().as_millis() as i64),
                    error: Some(e.to_string()),
                    record_batch: None,
                    job_id: None,
                });
            }
        };

        // Extract bytes_processed from X-ClickHouse-Summary header
        let bytes_processed = response
            .headers()
            .get("x-clickhouse-summary")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .and_then(|v| {
                v.get("read_bytes")
                    .and_then(|b| b.as_str())
                    .and_then(|s| s.parse::<i64>().ok())
                    .or_else(|| v.get("read_bytes").and_then(|b| b.as_i64()))
            });

        let status_code = response.status();
        let body = response.text().await.unwrap_or_default();

        if !status_code.is_success() {
            tracing::error!(status = %status_code, error = %body, "ClickHouse query error");
            return Ok(QueryResult {
                status: QueryStatus::Error,
                columns: None,
                total_rows: None,
                has_more: false,
                bytes_processed: None,
                execution_time_ms: Some(start.elapsed().as_millis() as i64),
                error: Some(body),
                record_batch: None,
                job_id: None,
            });
        }

        // Parse JSONCompact response
        let parsed: Value = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(e) => {
                return Ok(QueryResult {
                    status: QueryStatus::Error,
                    columns: None,
                    total_rows: None,
                    has_more: false,
                    bytes_processed: None,
                    execution_time_ms: Some(start.elapsed().as_millis() as i64),
                    error: Some(format!("Failed to parse ClickHouse response: {e}")),
                    record_batch: None,
                    job_id: None,
                });
            }
        };

        if let Some(exception) = response_exception(&parsed) {
            return Ok(QueryResult::error(format!(
                "ClickHouse query error: {exception}"
            )));
        }

        let (columns, types) = parse_meta(&parsed);

        // Extract row data from "data" array and coerce string-encoded
        // numerics to proper JSON types.
        //
        // ClickHouse JSONCompact serializes UInt64/Int64 values as JSON strings
        // (to avoid JavaScript precision loss for large integers). We use the
        // column type metadata to convert them back to JSON numbers so that
        // downstream consumers (D3 charts, etc.) get proper numeric values.
        let rows: Vec<Vec<Value>> = parse_rows(&parsed, &types, format)
            .into_iter()
            .map(|row| {
                row.iter()
                    .enumerate()
                    .map(|(i, v)| coerce_value_type(v, columns.get(i), self.server_tz_is_utc))
                    .collect()
            })
            .collect();

        // Build Arrow RecordBatch from the coerced JSON rows (sole data path).
        let mut arrow_builder = if !columns.is_empty() {
            Some(crate::arrow_builder::ArrowResultBuilder::new(&columns))
        } else {
            None
        };

        if let Some(ref mut builder) = arrow_builder {
            for row in &rows {
                clickhouse_row_to_arrow(row, &columns, &types, builder, self.server_tz_is_utc);
            }
        }

        let record_batch =
            match crate::arrow_builder::finish_query_batch(arrow_builder, "ClickHouse") {
                Ok(batch) => batch,
                Err(e) => return Ok(QueryResult::error(e)),
            };

        let row_count = record_batch.as_ref().map_or(0, |b| b.num_rows());
        let has_more = row_count == effective_limit as usize;
        let execution_time_ms = start.elapsed().as_millis() as i64;

        // ClickHouse includes `rows_before_limit_at_least` in the response
        // metadata — the pre-LIMIT total row count at zero extra cost.
        // No separate COUNT(*) query needed.
        let total_rows = if include_total {
            parsed
                .get("rows_before_limit_at_least")
                .and_then(|v| v.as_i64())
        } else {
            None
        };

        Ok(QueryResult {
            status: QueryStatus::Success,
            columns: Some(columns),
            total_rows,
            has_more,
            bytes_processed,
            execution_time_ms: Some(execution_time_ms),
            error: None,
            record_batch,
            job_id: None,
        })
    }

    async fn execute_query_stream_arrow(
        &self,
        sql: &str,
        _limit: Option<u32>,
        _offset: Option<u32>,
        _include_total: bool,
        chunk_size: Option<u32>,
    ) -> kyomi_connect_protocol::Result<kyomi_connect_protocol::ArrowStream> {
        use std::time::Instant;

        use crate::arrow_builder::ArrowResultBuilder;
        use kyomi_connect_protocol::ArrowStreamEvent;

        let start = Instant::now();
        let page_size = chunk_size.unwrap_or(10000);

        tracing::debug!(
            sql = %sql.chars().take(200).collect::<String>(),
            "ClickHouse: starting Arrow stream"
        );

        // Strip semicolons from the SQL — we'll append LIMIT/OFFSET for pagination.
        let sql_stripped = sql.trim().trim_end_matches(';').trim().to_string();
        let sql_upper = sql_stripped.to_uppercase();
        let is_select = sql_upper.starts_with("SELECT") || sql_upper.starts_with("WITH");
        let already_has_limit = sql_upper.contains("LIMIT");

        // Clone fields needed by the spawned task — &self cannot cross spawn.
        let client = self.client.clone();
        let base_url = self.base_url.clone();
        let database = self.database.clone();
        let server_tz_is_utc = self.server_tz_is_utc;
        let format = self.result_format().await;

        let (tx, stream) = super::sqlx_common::make_arrow_stream_channel();

        tokio::spawn(async move {
            let format = match format {
                Ok(format) => format,
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    return;
                }
            };
            let mut offset: u64 = 0;
            let mut columns: Vec<crate::provider::ColumnInfo> = Vec::new();
            let mut schema_sent = false;
            let mut chunk_index: u32 = 0;
            let mut total_rows_returned: u64 = 0;

            loop {
                // Build paginated SQL.
                let paginated_sql = if is_select && !already_has_limit {
                    format!("{sql_stripped} LIMIT {page_size} OFFSET {offset}")
                } else {
                    // Non-SELECT or already has LIMIT — only do one page.
                    sql_stripped.clone()
                };

                let url = format!(
                    "{}/?database={}&default_format={}",
                    base_url,
                    urlencoded(&database),
                    format.url_parameters(),
                );

                let resp = match tokio::time::timeout(
                    crate::DATASOURCE_TIMEOUT_QUERY,
                    client.post(&url).body(paginated_sql.clone()).send(),
                )
                .await
                {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => {
                        let _ = tx
                            .send(Err(kyomi_connect_protocol::Error::Internal(format!(
                                "ClickHouse HTTP request failed: {}",
                                e.without_url()
                            ))))
                            .await;
                        return;
                    }
                    Err(_) => {
                        let _ = tx
                            .send(Err(kyomi_connect_protocol::Error::Internal(format!(
                                "ClickHouse query timed out after {}s",
                                crate::DATASOURCE_TIMEOUT_QUERY.as_secs()
                            ))))
                            .await;
                        return;
                    }
                };

                let status_code = resp.status();
                let body_text = resp.text().await.unwrap_or_default();

                if !status_code.is_success() {
                    let _ = tx
                        .send(Err(kyomi_connect_protocol::Error::Internal(format!(
                            "ClickHouse query error: {body_text}"
                        ))))
                        .await;
                    return;
                }

                let parsed: serde_json::Value = match serde_json::from_str(&body_text) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = tx
                            .send(Err(kyomi_connect_protocol::Error::Internal(format!(
                                "Failed to parse ClickHouse response: {e}"
                            ))))
                            .await;
                        return;
                    }
                };

                if let Some(exception) = response_exception(&parsed) {
                    let _ = tx
                        .send(Err(kyomi_connect_protocol::Error::Internal(format!(
                            "ClickHouse query error: {exception}"
                        ))))
                        .await;
                    return;
                }

                let (page_columns, types) = parse_meta(&parsed);
                let raw_rows = parse_rows(&parsed, &types, format);

                if !schema_sent {
                    columns = page_columns;
                    let builder = ArrowResultBuilder::new(&columns);
                    let schema_ipc = match super::sqlx_common::schema_to_ipc_bytes(builder.schema())
                    {
                        Ok(bytes) => bytes,
                        Err(e) => {
                            let _ = tx
                                .send(Err(kyomi_connect_protocol::Error::Internal(format!(
                                    "Arrow schema serialization error: {e}"
                                ))))
                                .await;
                            return;
                        }
                    };

                    if tx
                        .send(Ok(ArrowStreamEvent::Schema {
                            schema_ipc,
                            columns: columns.clone(),
                            total_rows: None,
                        }))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    schema_sent = true;
                } else if page_columns.len() != columns.len() {
                    let _ = tx
                        .send(Err(kyomi_connect_protocol::Error::Internal(
                            "ClickHouse schema changed between result pages".into(),
                        )))
                        .await;
                    return;
                }

                let rows_in_page = raw_rows.len();

                if rows_in_page > 0 {
                    let mut builder = ArrowResultBuilder::new(&columns);
                    for row in &raw_rows {
                        clickhouse_row_to_arrow(
                            row,
                            &columns,
                            &types,
                            &mut builder,
                            server_tz_is_utc,
                        );
                    }
                    match builder.finish_to_ipc() {
                        Ok(ipc_bytes) => {
                            if tx
                                .send(Ok(ArrowStreamEvent::Batch {
                                    ipc_bytes,
                                    chunk_index,
                                }))
                                .await
                                .is_err()
                            {
                                return;
                            }
                            chunk_index += 1;
                        }
                        Err(e) => {
                            let _ = tx
                                .send(Err(kyomi_connect_protocol::Error::Internal(format!(
                                    "Arrow IPC serialization error: {e}"
                                ))))
                                .await;
                            return;
                        }
                    }
                    total_rows_returned += rows_in_page as u64;
                    offset += rows_in_page as u64;
                }

                // Fewer rows than page size → last page, or non-SELECT → one page only.
                if rows_in_page < page_size as usize || !is_select || already_has_limit {
                    break;
                }
            }

            // If schema was never sent (zero rows), send empty schema.
            if !schema_sent {
                let empty_builder = ArrowResultBuilder::new(&[]);
                let schema_ipc =
                    match super::sqlx_common::schema_to_ipc_bytes(empty_builder.schema()) {
                        Ok(bytes) => bytes,
                        Err(e) => {
                            let _ = tx
                                .send(Err(kyomi_connect_protocol::Error::Internal(format!(
                                    "Arrow schema serialization error: {e}"
                                ))))
                                .await;
                            return;
                        }
                    };
                let _ = tx
                    .send(Ok(ArrowStreamEvent::Schema {
                        schema_ipc,
                        columns: Vec::new(),
                        total_rows: None,
                    }))
                    .await;
            }

            let execution_time_ms = start.elapsed().as_millis() as i64;
            let _ = tx
                .send(Ok(ArrowStreamEvent::Complete {
                    execution_time_ms: Some(execution_time_ms),
                    bytes_processed: None,
                    total_chunks: chunk_index,
                    total_rows_returned,
                }))
                .await;
        });

        Ok(stream)
    }

    async fn dry_run(&self, sql: &str) -> kyomi_connect_protocol::Result<DryRunResult> {
        let explain_sql = format!("EXPLAIN {sql}");

        let result = self.execute_http(&explain_sql, None).await;

        match result {
            Ok(response) => {
                if response.status().is_success() {
                    Ok(DryRunResult::success("Query valid"))
                } else {
                    let body = response.text().await.unwrap_or_default();
                    let (line, column) = parse_clickhouse_error_location(&body, sql);
                    Ok(DryRunResult::failure(body, line, column))
                }
            }
            Err(e) => Ok(DryRunResult::failure(e.to_string(), None, None)),
        }
    }

    async fn list_databases(&self) -> crate::provider::DiscoveryResult {
        match self
            .execute_query(
                "SELECT name FROM system.databases \
                 WHERE name NOT IN ('system', 'INFORMATION_SCHEMA', 'information_schema') \
                 ORDER BY name",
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
                error: Some(format!("Failed to list ClickHouse databases: {e}")),
            },
        }
    }

    async fn close(&self) {
        // Stateless HTTP — nothing to close.
        tracing::debug!("ClickHouse provider closed (stateless HTTP)");
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Percent-encode a string for use as a URL query parameter value.
///
/// Uses `NON_ALPHANUMERIC` from the `percent-encoding` crate, which encodes
/// every character that is not an ASCII alphanumeric. This covers all
/// characters unsafe in query parameters including spaces, `&`, `=`, `+`,
/// `#`, `%`, `?`, `/`, `@`, quotes, backslashes, and control characters.
fn urlencoded(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

/// The response format asked of ClickHouse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResultFormat {
    /// `JSONCompact`, with `NaN` and `Infinity` quoted.
    Json,
    /// `JSONCompactStrings`, which needs no setting: every value is a string,
    /// and lists, maps and tuples are written as ClickHouse literals.
    Strings,
}

impl ResultFormat {
    fn url_parameters(self) -> &'static str {
        match self {
            Self::Json => "JSONCompact&output_format_json_quote_denormals=1",
            Self::Strings => "JSONCompactStrings",
        }
    }
}

/// What `JSONCompactStrings` writes for SQL `NULL`.
const STRINGS_FORMAT_NULL: &str = "\u{1d3a}\u{1d41}\u{1d38}\u{1d38}";

/// Columns of a response's `"meta"` array, and their ClickHouse type names.
fn parse_meta(parsed: &Value) -> (Vec<ColumnInfo>, Vec<String>) {
    parsed
        .get("meta")
        .and_then(|m| m.as_array())
        .map(|meta| {
            meta.iter()
                .map(|col| {
                    let name = col.get("name").and_then(|n| n.as_str()).unwrap_or("?");
                    let type_name = col.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    let column = ColumnInfo {
                        name: name.to_string(),
                        col_type: map_clickhouse_type(type_name),
                    };
                    (column, type_name.to_string())
                })
                .unzip()
        })
        .unwrap_or_default()
}

/// Rows of a response's `"data"` array, with `NULL` as JSON null, null bytes
/// removed and zoned `DateTime64` values moved to UTC.
fn parse_rows(parsed: &Value, types: &[String], format: ResultFormat) -> Vec<Vec<Value>> {
    let zones: Vec<Option<chrono_tz::Tz>> = types.iter().map(|t| datetime64_zone(t)).collect();
    let nullable: Vec<bool> = types.iter().map(|t| holds_null(t)).collect();
    parsed
        .get("data")
        .and_then(|d| d.as_array())
        .map(|data| {
            data.iter()
                .map(|row| {
                    let cells = row.as_array().map(Vec::as_slice).unwrap_or_default();
                    cells
                        .iter()
                        .enumerate()
                        .map(|(i, cell)| {
                            // Where a column cannot hold NULL, that text is the
                            // value itself.
                            if format == ResultFormat::Strings
                                && nullable.get(i) == Some(&true)
                                && cell.as_str() == Some(STRINGS_FORMAT_NULL)
                            {
                                return Value::Null;
                            }
                            let cell = sanitize_null_bytes(cell.clone());
                            match zones.get(i).copied().flatten() {
                                Some(zone) => zoned_to_utc(cell, zone),
                                None => cell,
                            }
                        })
                        .collect()
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The type whose values a column holds: `T` of
/// `SimpleAggregateFunction(f, T)`, and any other type itself.
fn stored_type(type_name: &str) -> &str {
    let Some(arguments) = type_name
        .strip_prefix("SimpleAggregateFunction(")
        .and_then(|rest| rest.strip_suffix(')'))
    else {
        return type_name;
    };
    // The function may take parameters of its own, so the type starts after the
    // first comma outside brackets.
    let mut depth = 0_i32;
    for (i, c) in arguments.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => return arguments[i + 1..].trim_start(),
            _ => {}
        }
    }
    type_name
}

/// Whether a column of this type can hold `NULL`. `Geometry` is a `Variant`.
fn holds_null(type_name: &str) -> bool {
    let stored = stored_type(type_name);
    let stored = stored.strip_prefix("LowCardinality(").unwrap_or(stored);
    matches!(stored, "Dynamic" | "Geometry")
        || ["Nullable(", "Variant(", "Dynamic("]
            .iter()
            .any(|kind| stored.starts_with(kind))
}

/// The time zone a `DateTime64` column type names, e.g.
/// `DateTime64(3, 'Europe/Paris')`.
fn datetime64_zone(type_name: &str) -> Option<chrono_tz::Tz> {
    let inner = type_name.strip_prefix("Nullable(").unwrap_or(type_name);
    let arguments = inner.strip_prefix("DateTime64(")?;
    let (_, quoted) = arguments.split_once('\'')?;
    quoted.split_once('\'')?.0.parse().ok()
}

/// Rewrite a wall-clock time in `zone` as the same instant's UTC wall clock.
/// Anything that is not such a time is returned unchanged.
fn zoned_to_utc(value: Value, zone: chrono_tz::Tz) -> Value {
    let utc = value.as_str().and_then(|s| {
        let local = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f").ok()?;
        // A wall-clock time the zone repeats is read as its first occurrence.
        local.and_local_timezone(zone).earliest()
    });
    match utc {
        Some(time) => Value::String(time.naive_utc().format("%Y-%m-%d %H:%M:%S%.f").to_string()),
        None => value,
    }
}

/// Coerce a JSON value to the correct type based on column metadata.
///
/// ClickHouse JSONCompact returns UInt64/Int64 as JSON strings to avoid
/// precision loss. This function converts string-encoded numbers and booleans
/// back to their proper JSON types using the column type information.
///
/// When `server_tz_is_utc` is true, DateTime strings are annotated with "Z"
/// so JavaScript correctly interprets them as UTC rather than local time.
fn coerce_value_type(value: &Value, col: Option<&ColumnInfo>, server_tz_is_utc: bool) -> Value {
    let Some(col) = col else {
        return value.clone();
    };

    match (&col.col_type, value) {
        // String-encoded number → JSON number
        (SimpleType::Number, Value::String(s)) => {
            if let Ok(n) = s.parse::<i64>() {
                Value::Number(n.into())
            } else if let Ok(f) = s.parse::<f64>() {
                serde_json::Number::from_f64(f)
                    .map(Value::Number)
                    .unwrap_or_else(|| value.clone())
            } else {
                value.clone()
            }
        }
        // String-encoded boolean → JSON boolean
        (SimpleType::Boolean, Value::String(s)) => match s.as_str() {
            "1" | "true" | "True" => Value::Bool(true),
            "0" | "false" | "False" => Value::Bool(false),
            _ => value.clone(),
        },
        // DateTime string → ISO 8601 format
        // ClickHouse HTTP API returns DateTime as bare strings like "2026-02-15 11:02:36"
        // in the server's timezone with no timezone indicator. JavaScript's new Date()
        // parses these as local time, causing incorrect timezone offsets.
        // Replace the space with T for ISO 8601 compliance, and append Z if the server
        // timezone is UTC (determined at connection time via SELECT timezone()).
        (SimpleType::Timestamp, Value::String(s)) => {
            // Match "YYYY-MM-DD HH:MM:SS" pattern (19+ chars with space at position 10)
            if s.len() >= 19 && s.as_bytes().get(10) == Some(&b' ') {
                let mut iso = String::with_capacity(s.len() + 1);
                iso.push_str(&s[..10]);
                iso.push('T');
                iso.push_str(&s[11..]);
                if server_tz_is_utc {
                    iso.push('Z');
                }
                Value::String(iso)
            } else {
                value.clone()
            }
        }
        // Already the right type, or no coercion needed
        _ => value.clone(),
    }
}

/// Convert a ClickHouse JSON row directly to Arrow column builders.
///
/// ClickHouse data arrives as JSON arrays from the HTTP API (JSONCompact format).
/// Each element in `row` corresponds to a column. Uses [`SimpleType`] from
/// `columns` to guide type-aware conversion via the shared
/// [`crate::arrow_builder::json_value_to_arrow`], with ClickHouse-specific
/// handling for server timezone annotation on timestamps.
pub(crate) fn clickhouse_row_to_arrow(
    row: &[Value],
    columns: &[ColumnInfo],
    types: &[String],
    builder: &mut crate::arrow_builder::ArrowResultBuilder,
    server_tz_is_utc: bool,
) {
    for (idx, col) in columns.iter().enumerate() {
        let value = row.get(idx).unwrap_or(&Value::Null);

        // An aggregation state is opaque bytes, not a value. (A
        // `SimpleAggregateFunction` column holds an ordinary value.)
        if !value.is_null()
            && types.get(idx).is_some_and(|t| {
                t.replace("SimpleAggregateFunction(", "")
                    .contains("AggregateFunction(")
            })
        {
            builder.reject(idx, "AggregateFunction");
            continue;
        }

        // ClickHouse-specific: for Timestamp columns, if the server timezone
        // is UTC, treat bare datetime strings as TimestampTz (append Z).
        if server_tz_is_utc
            && col.col_type == SimpleType::Timestamp
            && let Some(s) = value.as_str()
            && s.len() >= 19
            && s.as_bytes().get(10) == Some(&b' ')
        {
            let mut iso = String::with_capacity(s.len() + 1);
            iso.push_str(&s[..10]);
            iso.push('T');
            iso.push_str(&s[11..]);
            iso.push('Z');
            let coerced = Value::String(iso);
            crate::arrow_builder::json_value_to_arrow(
                &coerced,
                SimpleType::TimestampTz,
                builder,
                idx,
            );
            continue;
        }

        crate::arrow_builder::json_value_to_arrow(value, col.col_type, builder, idx);
    }
    builder.finish_row();
}

/// Sanitize null bytes from a JSON value.
///
/// ClickHouse can return null bytes (`\x00`) in string fields (e.g., country
/// codes like `"\x00\x00"`). These break downstream systems (SVG rendering,
/// JSON encoding, etc.). We strip them from string values.
fn sanitize_null_bytes(value: Value) -> Value {
    match value {
        Value::String(s) if s.contains('\x00') => Value::String(s.replace('\x00', "")),
        other => other,
    }
}

/// Regex for ClickHouse "(line X, col Y)" error pattern, compiled once.
static CH_LINE_COL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\(line\s+(\d+),\s*col\s+(\d+)\)").expect("ClickHouse line/col regex")
});

/// Regex for ClickHouse "(line X)" error pattern, compiled once.
static CH_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\(line\s+(\d+)\)").expect("ClickHouse line regex"));

/// Regex for ClickHouse "at position X" error pattern, compiled once.
static CH_POSITION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)at position\s+(\d+)").expect("ClickHouse position regex"));

/// Parse ClickHouse error for line/column position.
///
/// ClickHouse error format examples:
/// - `"Syntax error: failed at position 38 (line 4, col 1): FROM my_table"`
/// - `"failed at position 12 ('databases'): Expected one of..."`
/// - `"Syntax error: ... (line 19, col 25)"`
fn parse_clickhouse_error_location(error_msg: &str, sql: &str) -> (Option<u32>, Option<u32>) {
    // Try "(line X, col Y)" pattern first
    if let Some(caps) = CH_LINE_COL_RE.captures(error_msg) {
        let line = caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok());
        let col = caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok());
        if line.is_some() {
            return (line, col);
        }
    }

    // Try "(line X)" pattern
    if let Some(caps) = CH_LINE_RE.captures(error_msg) {
        let line = caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok());
        if line.is_some() {
            return (line, None);
        }
    }

    // Fallback: "at position X" — convert character position to line/col
    if let Some(caps) = CH_POSITION_RE.captures(error_msg)
        && let Some(pos) = caps.get(1).and_then(|m| m.as_str().parse::<usize>().ok())
    {
        // ClickHouse positions are 1-indexed
        if pos > 0 && pos <= sql.len() {
            let prefix = &sql[..pos.saturating_sub(1)];
            let line = prefix.chars().filter(|&c| c == '\n').count() as u32 + 1;
            let last_newline = prefix.rfind('\n').map(|p| p + 1).unwrap_or(0);
            let column = (pos - last_newline) as u32;
            return (Some(line), Some(column));
        }
    }

    (None, None)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod partial_results_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// A read-only user's response, as ClickHouse 26.12 wrote it.
    #[test]
    fn strings_format_null_is_told_apart_by_the_column_type() {
        let parsed = serde_json::json!({
            "meta": [
                {"name": "a", "type": "Nullable(String)"},
                {"name": "b", "type": "String"},
                {"name": "c", "type": "LowCardinality(Nullable(String))"},
                {"name": "d", "type": "Nullable(Float64)"},
            ],
            "data": [["\u{1d3a}\u{1d41}\u{1d38}\u{1d38}", "\u{1d3a}\u{1d41}\u{1d38}\u{1d38}", "\u{1d3a}\u{1d41}\u{1d38}\u{1d38}", "nan"]],
        });
        let (_, types) = parse_meta(&parsed);

        let rows = parse_rows(&parsed, &types, ResultFormat::Strings);
        assert_eq!(
            rows[0],
            [
                Value::Null,
                Value::String(STRINGS_FORMAT_NULL.into()),
                Value::Null,
                Value::String("nan".into())
            ]
        );
        // The quoted-number format writes null as JSON null, so the text is
        // only ever itself.
        let rows = parse_rows(&parsed, &types, ResultFormat::Json);
        assert_eq!(rows[0][0], Value::String(STRINGS_FORMAT_NULL.into()));
    }

    #[test]
    fn strings_format_null_is_read_for_every_type_that_holds_null() {
        let types = [
            "Variant(String, UInt8)",
            "Dynamic",
            "Dynamic(max_types=2)",
            "Geometry",
            "Nullable(Nothing)",
            "SimpleAggregateFunction(anyLast,Nullable(String))",
            "SimpleAggregateFunction(anyLast,LowCardinality(Nullable(String)))",
        ]
        .map(str::to_string);
        let row: Vec<&str> = types.iter().map(|_| STRINGS_FORMAT_NULL).collect();
        let parsed = serde_json::json!({ "data": [row] });

        let rows = parse_rows(&parsed, &types, ResultFormat::Strings);

        assert_eq!(rows[0], vec![Value::Null; types.len()]);
    }

    #[test]
    fn zoned_datetime64_is_moved_to_utc() {
        let parsed = serde_json::json!({
            "meta": [
                {"name": "a", "type": "DateTime64(3, 'Europe/Paris')"},
                {"name": "b", "type": "Nullable(DateTime64(6, 'Asia/Kolkata'))"},
                {"name": "c", "type": "DateTime64(3)"},
            ],
            "data": [["2026-01-02 03:04:05.500", "2026-07-02 03:04:05.000001", "2026-01-02 03:04:05.500"]],
        });
        let (_, types) = parse_meta(&parsed);

        let rows = parse_rows(&parsed, &types, ResultFormat::Json);

        assert_eq!(
            rows[0],
            [
                Value::String("2026-01-02 02:04:05.500".into()),
                Value::String("2026-07-01 21:34:05.000001".into()),
                Value::String("2026-01-02 03:04:05.500".into())
            ]
        );
    }

    #[test]
    fn an_aggregation_state_fails_but_a_simple_aggregate_is_shown() {
        let columns = vec![make_col("s", SimpleType::Unknown)];
        let value = [Value::String("\u{1}\u{2}".into())];
        let finish = |type_name: &str| {
            let mut builder = ArrowResultBuilder::new(&columns);
            clickhouse_row_to_arrow(&value, &columns, &[type_name.into()], &mut builder, true);
            builder.finish()
        };

        let error = finish("AggregateFunction(uniq, UInt64)")
            .unwrap_err()
            .to_string();
        assert!(error.contains("column \"s\""), "{error}");
        assert!(finish("SimpleAggregateFunction(any, String)").is_ok());
    }

    // --- Null byte sanitization ---

    #[test]
    fn sanitize_null_bytes_removes_from_strings() {
        let input = Value::String("hello\x00world".into());
        let result = sanitize_null_bytes(input);
        assert_eq!(result, Value::String("helloworld".into()));
    }

    #[test]
    fn sanitize_null_bytes_handles_only_null_bytes() {
        let input = Value::String("\x00\x00".into());
        let result = sanitize_null_bytes(input);
        assert_eq!(result, Value::String(String::new()));
    }

    #[test]
    fn sanitize_null_bytes_passes_through_clean_strings() {
        let input = Value::String("clean".into());
        let result = sanitize_null_bytes(input);
        assert_eq!(result, Value::String("clean".into()));
    }

    #[test]
    fn sanitize_null_bytes_passes_through_non_strings() {
        assert_eq!(sanitize_null_bytes(Value::Null), Value::Null);
        assert_eq!(
            sanitize_null_bytes(serde_json::json!(42)),
            serde_json::json!(42)
        );
        assert_eq!(sanitize_null_bytes(Value::Bool(true)), Value::Bool(true));
    }

    // --- Type coercion ---

    fn num_col(name: &str) -> ColumnInfo {
        ColumnInfo {
            name: name.to_string(),
            col_type: SimpleType::Number,
        }
    }

    fn str_col(name: &str) -> ColumnInfo {
        ColumnInfo {
            name: name.to_string(),
            col_type: SimpleType::String,
        }
    }

    fn bool_col(name: &str) -> ColumnInfo {
        ColumnInfo {
            name: name.to_string(),
            col_type: SimpleType::Boolean,
        }
    }

    #[test]
    fn coerce_string_integer_to_number() {
        let col = num_col("count");
        let result = coerce_value_type(&Value::String("12".into()), Some(&col), true);
        assert_eq!(result, serde_json::json!(12));
    }

    #[test]
    fn coerce_string_float_to_number() {
        let col = num_col("rate");
        let result = coerce_value_type(&Value::String("3.14".into()), Some(&col), true);
        assert_eq!(result, serde_json::json!(3.14));
    }

    #[test]
    fn coerce_string_negative_to_number() {
        let col = num_col("delta");
        let result = coerce_value_type(&Value::String("-42".into()), Some(&col), true);
        assert_eq!(result, serde_json::json!(-42));
    }

    #[test]
    fn coerce_string_large_uint64_to_number() {
        let col = num_col("big");
        // Value within i64 range
        let result = coerce_value_type(
            &Value::String("9223372036854775807".into()),
            Some(&col),
            true,
        );
        assert_eq!(result, serde_json::json!(9_223_372_036_854_775_807_i64));
    }

    #[test]
    fn coerce_already_numeric_unchanged() {
        let col = num_col("count");
        let result = coerce_value_type(&serde_json::json!(42), Some(&col), true);
        assert_eq!(result, serde_json::json!(42));
    }

    #[test]
    fn coerce_string_bool_true() {
        let col = bool_col("flag");
        assert_eq!(
            coerce_value_type(&Value::String("1".into()), Some(&col), true),
            Value::Bool(true)
        );
        assert_eq!(
            coerce_value_type(&Value::String("true".into()), Some(&col), true),
            Value::Bool(true)
        );
    }

    #[test]
    fn coerce_string_bool_false() {
        let col = bool_col("flag");
        assert_eq!(
            coerce_value_type(&Value::String("0".into()), Some(&col), true),
            Value::Bool(false)
        );
        assert_eq!(
            coerce_value_type(&Value::String("false".into()), Some(&col), true),
            Value::Bool(false)
        );
    }

    #[test]
    fn coerce_string_col_unchanged() {
        let col = str_col("name");
        let result = coerce_value_type(&Value::String("hello".into()), Some(&col), true);
        assert_eq!(result, Value::String("hello".into()));
    }

    #[test]
    fn coerce_null_unchanged() {
        let col = num_col("count");
        let result = coerce_value_type(&Value::Null, Some(&col), true);
        assert_eq!(result, Value::Null);
    }

    #[test]
    fn coerce_no_column_info_unchanged() {
        let result = coerce_value_type(&Value::String("12".into()), None, true);
        assert_eq!(result, Value::String("12".into()));
    }

    #[test]
    fn coerce_unparseable_number_unchanged() {
        let col = num_col("count");
        let result = coerce_value_type(&Value::String("not_a_number".into()), Some(&col), true);
        assert_eq!(result, Value::String("not_a_number".into()));
    }

    fn ts_col(name: &str) -> ColumnInfo {
        ColumnInfo {
            name: name.to_string(),
            col_type: SimpleType::Timestamp,
        }
    }

    #[test]
    fn coerce_datetime_to_iso8601_utc() {
        let col = ts_col("timestamp");
        let result = coerce_value_type(
            &Value::String("2026-02-15 11:02:36".into()),
            Some(&col),
            true,
        );
        assert_eq!(result, Value::String("2026-02-15T11:02:36Z".into()));
    }

    #[test]
    fn coerce_datetime64_to_iso8601_utc() {
        let col = ts_col("created_at");
        // DateTime64(3) returns subsecond precision
        let result = coerce_value_type(
            &Value::String("2026-02-15 11:02:36.123".into()),
            Some(&col),
            true,
        );
        assert_eq!(result, Value::String("2026-02-15T11:02:36.123Z".into()));
    }

    #[test]
    fn coerce_datetime_non_utc_no_z_suffix() {
        let col = ts_col("timestamp");
        // Non-UTC server: space→T conversion but no Z appended
        let result = coerce_value_type(
            &Value::String("2026-02-15 11:02:36".into()),
            Some(&col),
            false,
        );
        assert_eq!(result, Value::String("2026-02-15T11:02:36".into()));
    }

    #[test]
    fn coerce_datetime_short_string_unchanged() {
        let col = ts_col("timestamp");
        // Too short to be a valid datetime string
        let result = coerce_value_type(&Value::String("2026-02-15".into()), Some(&col), true);
        assert_eq!(result, Value::String("2026-02-15".into()));
    }

    #[test]
    fn coerce_datetime_null_unchanged() {
        let col = ts_col("timestamp");
        let result = coerce_value_type(&Value::Null, Some(&col), true);
        assert_eq!(result, Value::Null);
    }

    // --- Error location parsing ---

    #[test]
    fn parse_error_line_col_pattern() {
        let msg = "Syntax error: failed at position 38 (line 4, col 1): FROM my_table";
        let (line, col) = parse_clickhouse_error_location(msg, "");
        assert_eq!(line, Some(4));
        assert_eq!(col, Some(1));
    }

    #[test]
    fn parse_error_line_only_pattern() {
        let msg = "Some error (line 7)";
        let (line, col) = parse_clickhouse_error_location(msg, "");
        assert_eq!(line, Some(7));
        assert_eq!(col, None);
    }

    #[test]
    fn parse_error_position_fallback() {
        let sql = "SELECT *\nFROM users\nWHERE bad";
        let msg = "Syntax error at position 15";
        let (line, col) = parse_clickhouse_error_location(msg, sql);
        assert_eq!(line, Some(2));
        assert!(col.is_some());
    }

    #[test]
    fn parse_error_no_match() {
        let msg = "Unknown error occurred";
        let (line, col) = parse_clickhouse_error_location(msg, "SELECT 1");
        assert_eq!(line, None);
        assert_eq!(col, None);
    }

    #[test]
    fn parse_error_complex_message() {
        let msg = "Syntax error (Multi-statements are not allowed): failed at position 774 (end of query) (line 19, col 25)";
        let (line, col) = parse_clickhouse_error_location(msg, "");
        assert_eq!(line, Some(19));
        assert_eq!(col, Some(25));
    }

    // --- clickhouse_row_to_arrow ---

    use crate::arrow_builder::ArrowResultBuilder;
    use arrow::array::{Array, Date32Array, Float64Array, TimestampMicrosecondArray};

    fn make_col(name: &str, col_type: SimpleType) -> ColumnInfo {
        ColumnInfo {
            name: name.to_string(),
            col_type,
        }
    }

    /// Convenience: build a one-row Arrow batch from a single-column ClickHouse row.
    fn ch_row_to_batch(
        value: Value,
        col_type: SimpleType,
        server_tz_is_utc: bool,
    ) -> arrow::record_batch::RecordBatch {
        let columns = vec![make_col("col", col_type)];
        let mut builder = ArrowResultBuilder::new(&columns);
        clickhouse_row_to_arrow(&[value], &columns, &[], &mut builder, server_tz_is_utc);
        builder.finish().unwrap()
    }

    #[test]
    fn ch_datetime_utc_server_not_null() {
        // "2026-01-15 14:30:00" with server_tz_is_utc=true → must not be null
        let batch = ch_row_to_batch(
            Value::String("2026-01-15 14:30:00".into()),
            SimpleType::Timestamp,
            true,
        );
        assert!(
            !batch.column(0).is_null(0),
            "DateTime with UTC server must produce a non-null TimestampTz value"
        );
        let arr = batch
            .column(0)
            .as_any()
            .downcast_ref::<TimestampMicrosecondArray>()
            .unwrap();
        // 2026-01-15 14:30:00 UTC in microseconds
        let expected = chrono::NaiveDate::from_ymd_opt(2026, 1, 15)
            .unwrap()
            .and_hms_opt(14, 30, 0)
            .unwrap()
            .and_utc()
            .timestamp_micros();
        assert_eq!(arr.value(0), expected);
    }

    #[test]
    fn ch_datetime_non_utc_server_not_null() {
        // "2026-01-15 14:30:00" with server_tz_is_utc=false → Timestamp (no Z), not null
        let batch = ch_row_to_batch(
            Value::String("2026-01-15 14:30:00".into()),
            SimpleType::Timestamp,
            false,
        );
        assert!(
            !batch.column(0).is_null(0),
            "DateTime with non-UTC server must also produce a non-null Timestamp value"
        );
        let arr = batch
            .column(0)
            .as_any()
            .downcast_ref::<TimestampMicrosecondArray>()
            .unwrap();
        let expected = chrono::NaiveDate::from_ymd_opt(2026, 1, 15)
            .unwrap()
            .and_hms_opt(14, 30, 0)
            .unwrap()
            .and_utc()
            .timestamp_micros();
        assert_eq!(arr.value(0), expected);
    }

    #[test]
    fn ch_date_value_not_null() {
        let batch = ch_row_to_batch(Value::String("2026-01-15".into()), SimpleType::Date, true);
        assert!(!batch.column(0).is_null(0), "Date value must not be null");
        let arr = batch
            .column(0)
            .as_any()
            .downcast_ref::<Date32Array>()
            .unwrap();
        let epoch = chrono::NaiveDate::from_ymd_opt(1970, 1, 1).unwrap();
        let expected = chrono::NaiveDate::from_ymd_opt(2026, 1, 15)
            .unwrap()
            .signed_duration_since(epoch)
            .num_days() as i32;
        assert_eq!(arr.value(0), expected);
    }

    #[test]
    fn ch_number_as_string_not_null() {
        let batch = ch_row_to_batch(Value::String("42".into()), SimpleType::Number, true);
        assert!(
            !batch.column(0).is_null(0),
            "Number-as-string must not be null"
        );
        let arr = batch
            .column(0)
            .as_any()
            .downcast_ref::<Float64Array>()
            .unwrap();
        assert!((arr.value(0) - 42.0).abs() < f64::EPSILON);
    }

    #[test]
    fn ch_null_value_is_null() {
        let batch = ch_row_to_batch(Value::Null, SimpleType::Number, true);
        assert!(batch.column(0).is_null(0));
    }

    #[test]
    fn ch_datetime_with_subseconds_utc_not_null() {
        // DateTime64(3) returns subsecond precision: "2026-01-15 14:30:00.123"
        let batch = ch_row_to_batch(
            Value::String("2026-01-15 14:30:00.123".into()),
            SimpleType::Timestamp,
            true,
        );
        assert!(
            !batch.column(0).is_null(0),
            "DateTime64 with subseconds must not be null"
        );
    }

    // --- URL encoding ---

    #[test]
    fn urlencoded_simple() {
        assert_eq!(urlencoded("hello"), "hello");
    }

    #[test]
    fn urlencoded_special_chars() {
        assert_eq!(urlencoded("user name"), "user%20name");
        assert_eq!(urlencoded("a&b=c"), "a%26b%3Dc");
        assert_eq!(urlencoded("p@ss%"), "p%40ss%25");
    }

    #[test]
    fn urlencoded_empty() {
        assert_eq!(urlencoded(""), "");
    }

    #[test]
    fn urlencoded_quotes_and_backslashes() {
        assert_eq!(urlencoded("it's"), "it%27s");
        assert_eq!(urlencoded(r#"say "hi""#), "say%20%22hi%22");
        assert_eq!(urlencoded(r"path\to"), "path%5Cto");
    }

    #[test]
    fn urlencoded_control_chars() {
        assert_eq!(urlencoded("line\nbreak"), "line%0Abreak");
        assert_eq!(urlencoded("tab\there"), "tab%09here");
    }
}

#[cfg(test)]
#[path = "clickhouse/http_auth_tests.rs"]
mod http_auth_tests;
