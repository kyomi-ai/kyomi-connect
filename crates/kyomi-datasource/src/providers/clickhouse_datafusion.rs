//! ClickHouse datasource provider using the native `clickhouse` crate with
//! Arrow IPC streaming.
//!
//! This is an alternative to the HTTP-based [`super::clickhouse::ClickHouseProvider`]
//! and serves as Phase 1 PoC for the DataFusion adapter pattern (KYO-69).
//!
//! Uses the `clickhouse` crate's `ArrowStream` output format for efficient
//! columnar data transfer, and DataFusion's SQL parser for dry-run validation.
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

use std::io::Cursor;
use std::time::Instant;

use arrow::array::{Array, RecordBatch};
use arrow::datatypes::{DataType, Field, SchemaRef};
use arrow_ipc::reader::StreamReader;
use clickhouse::Client;
use serde_json::Value;

use kyomi_connect_protocol::{ColumnInfo, SimpleType};

use crate::provider::{
    DatasourceProvider, DiscoveryResult, DryRunResult, QueryResult, QueryStatus,
};
use crate::{DATASOURCE_TIMEOUT_CONNECT, DATASOURCE_TIMEOUT_QUERY};

use super::sql_clauses::{Dialect, split_closing_clauses};
use crate::net_policy::NetworkPolicy;
#[cfg(feature = "ssh")]
use crate::ssh_tunnel::{SshTunnel, SshTunnelConfig};
use kyomi_connect_protocol::Error;

/// Default ClickHouse HTTP port.
const DEFAULT_PORT: u16 = 8123;
/// Default ClickHouse database.
const DEFAULT_DATABASE: &str = "default";
/// Default ClickHouse username.
const DEFAULT_USERNAME: &str = "default";

/// ClickHouse datasource provider using the native `clickhouse` crate.
///
/// Executes queries via the `clickhouse` crate's native Arrow stream support
/// rather than the HTTP JSON API used by [`super::clickhouse::ClickHouseProvider`].
pub struct DataFusionClickHouseProvider {
    /// ClickHouse client from the `clickhouse` crate.
    client: Client,
    /// SSH tunnel, if configured. Held to keep the tunnel alive.
    #[cfg(feature = "ssh")]
    _ssh_tunnel: Option<SshTunnel>,
}

impl DataFusionClickHouseProvider {
    /// Create a new DataFusion ClickHouse provider from connection config and credentials.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection URL cannot be constructed or the
    /// connectivity check fails.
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
    /// an address `network` accepts, resolved and checked on every connect. With
    /// an SSH tunnel the database is dialled from the bastion, which `network`
    /// checks instead.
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
            .unwrap_or(DEFAULT_USERNAME);

        let password = credentials
            .get("password")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        // SSH tunnel setup
        #[cfg(feature = "ssh")]
        let ssh_tunnel = match SshTunnelConfig::from_connection_config(connection_config) {
            Some(Ok(ssh_config)) => {
                let tunnel = SshTunnel::connect_with(&ssh_config, &host, port, network).await?;

                Some(tunnel)
            }
            Some(Err(e)) => return Err(e),
            None => None,
        };

        let scheme = if secure { "https" } else { "http" };
        let url = format!("{scheme}://{host}:{port}");

        #[cfg(feature = "ssh")]
        let client = if let Some(tunnel) = &ssh_tunnel {
            let connector = hyper_rustls::HttpsConnectorBuilder::new()
                .with_webpki_roots()
                .https_or_http()
                .enable_http1()
                .wrap_connector(TunnelConnector(tunnel.transport_addr()));
            native_client(connector)
        } else {
            direct_client(network, &host, port).await?
        };
        #[cfg(not(feature = "ssh"))]
        let client = direct_client(network, &host, port).await?;
        let client = client
            .with_url(&url)
            .with_user(username)
            .with_password(password)
            .with_database(&database);

        // Verify connectivity during construction with timeout.
        tokio::time::timeout(
            DATASOURCE_TIMEOUT_CONNECT,
            client.query("SELECT 1").execute(),
        )
        .await
        .map_err(|_| {
            Error::Provider(format!(
                "ClickHouse connection timed out after {}s",
                DATASOURCE_TIMEOUT_CONNECT.as_secs()
            ))
        })?
        .map_err(|e| Error::Provider(format!("ClickHouse connection failed: {e}")))?;

        Ok(Self {
            client,
            #[cfg(feature = "ssh")]
            _ssh_tunnel: ssh_tunnel,
        })
    }

    /// Execute a raw SQL query and return the result as Arrow RecordBatches.
    ///
    /// Uses ClickHouse's native `ArrowStream` output format for efficient
    /// columnar data transfer. Respects [`DATASOURCE_TIMEOUT_QUERY`].
    async fn query_arrow(&self, sql: &str) -> kyomi_connect_protocol::Result<Vec<RecordBatch>> {
        let mut cursor = self
            .client
            .query(sql)
            .fetch_bytes("ArrowStream")
            .map_err(|e| Error::Provider(format!("ClickHouse query failed: {e}")))?;

        let collected = tokio::time::timeout(DATASOURCE_TIMEOUT_QUERY, cursor.collect())
            .await
            .map_err(|_| {
                Error::Provider(format!(
                    "ClickHouse query timed out after {}s",
                    DATASOURCE_TIMEOUT_QUERY.as_secs()
                ))
            })?
            .map_err(|e| Error::Provider(format!("Failed to collect Arrow stream: {e}")))?;

        if collected.is_empty() {
            return Ok(Vec::new());
        }

        let reader = StreamReader::try_new(Cursor::new(collected.as_ref()), None)
            .map_err(|e| Error::Provider(format!("Failed to parse Arrow IPC: {e}")))?;

        let schema = reader.schema();
        let mut batches = Vec::new();
        for batch in reader {
            let batch =
                batch.map_err(|e| Error::Provider(format!("Failed to read Arrow batch: {e}")))?;
            batches.push(batch);
        }

        // A result with no rows may come with no batch; its schema still
        // says what the columns are.
        if batches.is_empty() {
            batches.push(RecordBatch::new_empty(schema));
        }

        Ok(batches)
    }

    /// Convert an Arrow schema to column metadata.
    fn schema_to_columns(schema: &SchemaRef) -> Vec<ColumnInfo> {
        schema
            .fields()
            .iter()
            .map(|field| ColumnInfo {
                name: field.name().clone(),
                col_type: Self::arrow_type_to_simple_type(field),
            })
            .collect()
    }

    /// Map an Arrow field's data type to the canonical [`SimpleType`].
    fn arrow_type_to_simple_type(field: &Field) -> SimpleType {
        match field.data_type() {
            DataType::Boolean => SimpleType::Boolean,
            DataType::Int8
            | DataType::Int16
            | DataType::Int32
            | DataType::Int64
            | DataType::UInt8
            | DataType::UInt16
            | DataType::UInt32
            | DataType::UInt64
            | DataType::Float16
            | DataType::Float32
            | DataType::Float64
            | DataType::Decimal128(_, _)
            | DataType::Decimal256(_, _) => SimpleType::Number,
            DataType::Utf8
            | DataType::LargeUtf8
            | DataType::Utf8View
            | DataType::Dictionary(_, _) => SimpleType::String,
            DataType::Date32
            | DataType::Date64
            | DataType::Time32(_)
            | DataType::Time64(_)
            | DataType::Timestamp(_, _) => SimpleType::Date,
            // Binary and all other types map to String for wire compatibility.
            _ => SimpleType::String,
        }
    }

    /// Combine multiple RecordBatches into a single batch.
    fn combine_batches(
        batches: Vec<RecordBatch>,
    ) -> kyomi_connect_protocol::Result<Option<RecordBatch>> {
        if batches.is_empty() {
            return Ok(None);
        }
        if batches.len() == 1 {
            return Ok(Some(batches.into_iter().next().unwrap()));
        }

        let schema = batches[0].schema();
        let combined = arrow::compute::concat_batches(&schema, &batches)
            .map_err(|e| Error::Provider(format!("Failed to combine RecordBatches: {e}")))?;
        Ok(Some(combined))
    }

    /// Extract string values from a single column of an Arrow RecordBatch.
    fn extract_string_column(batch: &RecordBatch, col_idx: usize) -> Vec<String> {
        if col_idx >= batch.num_columns() {
            return Vec::new();
        }
        batch
            .column(col_idx)
            .as_any()
            .downcast_ref::<arrow::array::StringArray>()
            .map(|arr| {
                (0..arr.len())
                    .filter_map(|i| {
                        if arr.is_null(i) {
                            None
                        } else {
                            Some(arr.value(i).to_string())
                        }
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[async_trait::async_trait]
impl DatasourceProvider for DataFusionClickHouseProvider {
    async fn test_connection(&self) -> kyomi_connect_protocol::Result<bool> {
        self.query_arrow("SELECT 1").await?;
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

        let sql_with_pagination = paginated(sql, limit, offset);

        let batches = self.query_arrow(&sql_with_pagination).await?;
        let batch = Self::combine_batches(batches)?;

        let columns = batch.as_ref().map(|b| Self::schema_to_columns(&b.schema()));

        let row_count = batch.as_ref().map(|b| b.num_rows() as u64).unwrap_or(0);

        let total_rows = if include_total {
            let count_sql = format!("SELECT count(*) FROM ({sql})");
            match self.query_arrow(&count_sql).await {
                Ok(count_batches) => Self::combine_batches(count_batches)
                    .ok()
                    .flatten()
                    .and_then(|b| {
                        b.column(0)
                            .as_any()
                            .downcast_ref::<arrow::array::Int64Array>()
                            .map(|arr| arr.value(0))
                    }),
                Err(_) => None,
            }
        } else {
            None
        };

        // Determine if there are more rows beyond this page.
        let has_more = match limit {
            Some(l) => row_count == l as u64,
            None => false,
        };

        let execution_time_ms = start.elapsed().as_millis() as i64;

        Ok(QueryResult {
            status: QueryStatus::Success,
            columns,
            total_rows,
            has_more,
            bytes_processed: None,
            execution_time_ms: Some(execution_time_ms),
            error: None,
            record_batch: batch,
            job_id: None,
        })
    }

    async fn dry_run(&self, sql: &str) -> kyomi_connect_protocol::Result<DryRunResult> {
        // Use DataFusion's SQL parser (sqlparser-rs) with ClickHouse dialect
        // for syntax validation without executing the query.
        use datafusion::sql::parser::DFParser;
        use datafusion::sql::sqlparser::dialect::ClickHouseDialect;

        let dialect = ClickHouseDialect {};
        match DFParser::parse_sql_with_dialect(sql, &dialect) {
            Ok(_) => Ok(DryRunResult::success("Query syntax is valid")),
            Err(e) => Ok(DryRunResult::failure(e.to_string(), None, None)),
        }
    }

    async fn list_databases(&self) -> DiscoveryResult {
        match self
            .query_arrow(
                "SELECT name FROM system.databases WHERE name NOT IN ('system', 'information_schema', 'INFORMATION_SCHEMA')",
            )
            .await
            .and_then(Self::combine_batches)
        {
            Ok(combined) => {
                let items = combined
                    .map(|b| Self::extract_string_column(&b, 0))
                    .unwrap_or_default();

                DiscoveryResult { items, error: None }
            }
            Err(e) => DiscoveryResult {
                items: vec![],
                error: Some(e.to_string()),
            },
        }
    }

    async fn close(&self) {
        // The clickhouse::Client is dropped when the provider is dropped.
        // No explicit cleanup needed.
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// The client for a direct (no tunnel) connection. Unrestricted keeps the
/// default client. A restricted policy refuses a host up front (the clear
/// message), then dials only through [`PolicyConnector`], which resolves, checks
/// and connects on every connection.
async fn direct_client(
    network: &NetworkPolicy,
    host: &str,
    port: u16,
) -> kyomi_connect_protocol::Result<Client> {
    if !network.is_restricted() {
        return Ok(Client::default());
    }
    network.check_host(host, port).await?;
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .wrap_connector(crate::net_policy::PolicyConnector(network.clone()));
    Ok(native_client(connector))
}

/// Only chooses the dial endpoint; the outer HTTPS connector sees the original URI.
#[cfg(feature = "ssh")]
#[derive(Clone)]
struct TunnelConnector(std::net::SocketAddr);

#[cfg(feature = "ssh")]
impl tower_service::Service<http::Uri> for TunnelConnector {
    type Response = hyper_util::rt::TokioIo<tokio::net::TcpStream>;
    type Error = std::io::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: http::Uri) -> Self::Future {
        let addr = self.0;
        Box::pin(async move {
            tokio::net::TcpStream::connect(addr)
                .await
                .map(hyper_util::rt::TokioIo::new)
        })
    }
}

fn native_client<C>(connector: hyper_rustls::HttpsConnector<C>) -> Client
where
    hyper_rustls::HttpsConnector<C>:
        hyper_util::client::legacy::connect::Connect + Clone + Send + Sync + 'static,
{
    Client::with_http_client(
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build(connector),
    )
}

/// `sql` with the caller's `LIMIT` and `OFFSET`, written before any clause
/// that must stay last.
fn paginated(sql: &str, limit: Option<u32>, offset: Option<u32>) -> String {
    let window = [
        limit.map(|l| format!("LIMIT {l}")),
        offset.map(|o| format!("OFFSET {o}")),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" ");
    if window.is_empty() {
        return sql.to_string();
    }
    match split_closing_clauses(sql, Dialect::ClickHouse) {
        (_, "") => format!("{sql} {window}"),
        (head, tail) => format!("{head}\n{window}\n{tail}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arrow::datatypes::{DataType, Field, Schema};
    use std::sync::Arc;

    #[test]
    fn pagination_goes_before_closing_clauses() {
        assert_eq!(
            paginated("SELECT 1 SETTINGS max_threads = 1", Some(10), Some(5)),
            "SELECT 1\nLIMIT 10 OFFSET 5\nSETTINGS max_threads = 1"
        );
        assert_eq!(
            paginated("SELECT 1 FORMAT TSV", None, Some(5)),
            "SELECT 1\nOFFSET 5\nFORMAT TSV"
        );
        assert_eq!(paginated("SELECT 1", Some(10), None), "SELECT 1 LIMIT 10");
        assert_eq!(
            paginated("SELECT 1 FORMAT TSV", None, None),
            "SELECT 1 FORMAT TSV"
        );
    }

    #[test]
    fn schema_to_columns_maps_types() {
        let schema = Arc::new(Schema::new(vec![
            Field::new("id", DataType::Int64, false),
            Field::new("name", DataType::Utf8, true),
            Field::new("active", DataType::Boolean, false),
            Field::new("score", DataType::Float64, true),
            Field::new(
                "created",
                DataType::Timestamp(arrow::datatypes::TimeUnit::Millisecond, None),
                false,
            ),
        ]));

        let columns = DataFusionClickHouseProvider::schema_to_columns(&schema);
        assert_eq!(columns.len(), 5);
        assert_eq!(columns[0].name, "id");
        assert_eq!(columns[0].col_type, SimpleType::Number);
        assert_eq!(columns[1].name, "name");
        assert_eq!(columns[1].col_type, SimpleType::String);
        assert_eq!(columns[2].name, "active");
        assert_eq!(columns[2].col_type, SimpleType::Boolean);
        assert_eq!(columns[3].name, "score");
        assert_eq!(columns[3].col_type, SimpleType::Number);
        assert_eq!(columns[4].name, "created");
        assert_eq!(columns[4].col_type, SimpleType::Date);
    }

    #[test]
    fn combine_batches_empty() {
        let result = DataFusionClickHouseProvider::combine_batches(vec![]).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn combine_batches_single() {
        let schema = Arc::new(Schema::new(vec![Field::new("x", DataType::Int32, false)]));
        let batch = RecordBatch::new_empty(schema);
        let result = DataFusionClickHouseProvider::combine_batches(vec![batch]).unwrap();
        assert!(result.is_some());
    }

    #[test]
    fn combine_batches_multiple() {
        let schema = Arc::new(Schema::new(vec![Field::new("x", DataType::Int32, false)]));
        let b1 = RecordBatch::new_empty(schema.clone());
        let b2 = RecordBatch::new_empty(schema);
        let result = DataFusionClickHouseProvider::combine_batches(vec![b1, b2]).unwrap();
        assert!(result.is_some());
    }

    #[test]
    fn dry_run_valid_sql() {
        use datafusion::sql::parser::DFParser;
        use datafusion::sql::sqlparser::dialect::ClickHouseDialect;

        let dialect = ClickHouseDialect {};
        assert!(DFParser::parse_sql_with_dialect("SELECT 1", &dialect).is_ok());
        assert!(
            DFParser::parse_sql_with_dialect("SELECT * FROM users WHERE id = 1", &dialect).is_ok()
        );
    }

    #[test]
    fn dry_run_invalid_sql() {
        use datafusion::sql::parser::DFParser;
        use datafusion::sql::sqlparser::dialect::ClickHouseDialect;

        let dialect = ClickHouseDialect {};
        assert!(DFParser::parse_sql_with_dialect("SELCT * FORM users", &dialect).is_err());
    }

    #[test]
    fn arrow_type_mapping_coverage() {
        let test_cases = vec![
            (DataType::Boolean, SimpleType::Boolean),
            (DataType::Int8, SimpleType::Number),
            (DataType::Int16, SimpleType::Number),
            (DataType::Int32, SimpleType::Number),
            (DataType::Int64, SimpleType::Number),
            (DataType::UInt8, SimpleType::Number),
            (DataType::UInt16, SimpleType::Number),
            (DataType::UInt32, SimpleType::Number),
            (DataType::UInt64, SimpleType::Number),
            (DataType::Float32, SimpleType::Number),
            (DataType::Float64, SimpleType::Number),
            (DataType::Utf8, SimpleType::String),
            (DataType::LargeUtf8, SimpleType::String),
            (DataType::Date32, SimpleType::Date),
            (DataType::Date64, SimpleType::Date),
            (
                DataType::Timestamp(arrow::datatypes::TimeUnit::Second, None),
                SimpleType::Date,
            ),
        ];

        for (dt, expected) in test_cases {
            let field = Field::new("test", dt, true);
            let actual = DataFusionClickHouseProvider::arrow_type_to_simple_type(&field);
            assert_eq!(actual, expected, "Type mapping failed for field: {field:?}");
        }
    }

    #[test]
    fn extract_string_column_out_of_bounds() {
        let schema = Arc::new(Schema::new(vec![Field::new("x", DataType::Int32, false)]));
        let batch = RecordBatch::new_empty(schema);
        let result = DataFusionClickHouseProvider::extract_string_column(&batch, 99);
        assert!(result.is_empty());
    }

    #[test]
    fn has_more_logic() {
        // When limit is set and row_count matches, has_more should be true.
        let limit: Option<u32> = Some(10);
        let row_count: u64 = 10;
        assert!(limit.map_or(false, |l| row_count == l as u64));

        // When limit is set but row_count is less, has_more should be false.
        let row_count: u64 = 5;
        assert!(!limit.map_or(false, |l| row_count == l as u64));

        // When limit is None, has_more should be false.
        let limit: Option<u32> = None;
        assert!(!limit.map_or(false, |l| row_count == l as u64));
    }
}

#[cfg(all(test, feature = "ssh"))]
mod portable_transport_tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{
            ClientConfig, RootCertStore, ServerConfig,
            pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject},
        },
    };

    fn aws_lc_provider() -> tokio_rustls::rustls::crypto::CryptoProvider {
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
    }

    #[tokio::test]
    async fn native_tunnel_tls_retains_uri_identity_and_trust() {
        // Production's `with_webpki_roots()` builds its client from the process
        // default provider, so the client here is built from it too.
        let _ = aws_lc_provider().install_default();
        for (host, trusted, expected) in [
            ("db.example.test", true, true),
            ("other.example.test", true, false),
            ("db.example.test", false, false),
            ("192.0.2.10", true, false),
        ] {
            let cert = CertificateDer::from(
                include_bytes!("../../tests/fixtures/tls/db.cert.der").to_vec(),
            );
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                include_bytes!("../../tests/fixtures/tls/db.key.der").to_vec(),
            ));
            let tls = TlsAcceptor::from(Arc::new(
                ServerConfig::builder_with_provider(Arc::new(aws_lc_provider()))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert.clone()], key)
                    .unwrap(),
            ));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                match tls.accept(tcp).await {
                    Ok(mut stream) => {
                        assert_eq!(
                            stream
                                .get_ref()
                                .1
                                .negotiated_key_exchange_group()
                                .unwrap()
                                .name(),
                            tokio_rustls::rustls::NamedGroup::X25519MLKEM768
                        );
                        let mut request = [0; 4096];
                        assert!(stream.read(&mut request).await.unwrap() > 0);
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                        true
                    }
                    Err(_) => false,
                }
            });
            let mut roots = RootCertStore::empty();
            if trusted {
                roots
                    .add(
                        CertificateDer::from_pem_slice(include_bytes!(
                            "../../tests/fixtures/tls/db.cert.pem"
                        ))
                        .unwrap(),
                    )
                    .unwrap();
            }
            let config = ClientConfig::builder_with_provider(
                tokio_rustls::rustls::crypto::CryptoProvider::get_default()
                    .expect("installed above")
                    .clone(),
            )
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            let connector = hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(config)
                .https_or_http()
                .enable_http1()
                .wrap_connector(TunnelConnector(addr));
            let client = native_client(connector).with_url(format!("https://{host}:8443"));
            let (result, accepted) =
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    tokio::join!(client.query("SELECT 1").execute(), server)
                })
                .await
                .unwrap();
            assert_eq!(
                accepted.unwrap(),
                expected,
                "host={host}, trusted={trusted}, result={result:?}"
            );
            assert_eq!(result.is_ok(), expected, "{result:?}");
        }
    }
}
