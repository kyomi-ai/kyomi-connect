//! Provider factory — creates concrete [`DatasourceProvider`] instances.
//!
//! The factory matches on [`DatasourceType`] and constructs the appropriate
//! provider with resolved credentials and connection configuration.
//!
//! ## Phase 6B Providers (sqlx-based)
//! - PostgreSQL — via `sqlx::PgPool`
//! - MySQL — via `sqlx::MySqlPool`
//! - Redshift — via `sqlx::PgPool` (Postgres-compatible)
//!
//! ## Phase 6C Providers (HTTP/REST-based)
//! - ClickHouse — via HTTP REST API
//! - Snowflake — via REST API (`/api/v2/statements`)
//! - Databricks — via SQL Statement Execution API
//!
//! ## Phase 6D Providers (TDS-based)
//! - SQL Server — via `tiberius` (TDS protocol)
//! - Azure Synapse — via `tiberius` (TDS protocol)
//!
//! ## Phase 6E Providers (REST/OAuth-based)
//! - BigQuery — via REST API (3 auth modes: kyomi_oauth, enterprise_oauth, service_account)

use crate::net_policy::NetworkPolicy;
use kyomi_connect_protocol::DatasourceType;

use crate::provider::DatasourceProvider;

#[cfg(feature = "bigquery")]
use crate::providers::bigquery::BigQueryProvider;
#[cfg(all(feature = "clickhouse", not(feature = "datafusion-providers")))]
use crate::providers::clickhouse::ClickHouseProvider;
#[cfg(feature = "datafusion-providers")]
use crate::providers::clickhouse_datafusion::DataFusionClickHouseProvider;
#[cfg(feature = "databricks")]
use crate::providers::databricks::DatabricksProvider;
#[cfg(feature = "flaredb")]
use crate::providers::flaredb::FlareDbProvider;
#[cfg(feature = "mysql")]
use crate::providers::mysql::MySqlProvider;
#[cfg(feature = "postgres")]
use crate::providers::postgres::PostgresProvider;
#[cfg(feature = "redshift")]
use crate::providers::redshift::RedshiftProvider;
#[cfg(feature = "snowflake")]
use crate::providers::snowflake::SnowflakeProvider;
#[cfg(feature = "sqlserver")]
use crate::providers::sqlserver::SqlServerProvider;
#[cfg(feature = "synapse")]
use crate::providers::synapse::SynapseProvider;

// ---------------------------------------------------------------------------
// UserContext — additional context for BigQuery OAuth
// ---------------------------------------------------------------------------

/// Additional user context needed by BigQuery providers.
///
/// BigQuery's `kyomi_oauth` auth mode requires the user's OAuth data
/// (stored in `User.oauth_data`), which is not part of the datasource
/// credential system.
#[derive(Clone)]
pub struct UserContext {
    /// User's OAuth data (from `User.oauth_data` column).
    /// Contains `access_token`, `refresh_token`, etc. for Google OAuth.
    pub oauth_data: Option<serde_json::Value>,
    /// User's email address.
    pub user_email: String,
    /// Current workspace ID.
    pub workspace_id: String,
}

/// `oauth_data` holds the user's tokens and the OAuth client secret, so
/// `Debug` never shows it.
impl std::fmt::Debug for UserContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserContext")
            .field(
                "oauth_data",
                &self.oauth_data.as_ref().map(|_| "[REDACTED]"),
            )
            .field("user_email", &self.user_email)
            .field("workspace_id", &self.workspace_id)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Shared credential resolution
// ---------------------------------------------------------------------------

/// Resolve credentials from connection config when shared credentials are enabled.
///
/// When `shared_credentials` is `true` in the connection config, the username
/// and password are stored in the connection config itself (as `shared_username`
/// and `shared_password`) rather than in per-user credential records.
///
/// Returns the original credentials if shared credentials are not enabled,
/// or a new JSON object with the shared credentials merged in.
pub fn resolve_shared_credentials(
    connection_config: &serde_json::Value,
    credentials: &serde_json::Value,
) -> serde_json::Value {
    let shared = connection_config
        .get("shared_credentials")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if !shared {
        return credentials.clone();
    }

    // Start with the existing credentials, ensuring it's a JSON object
    let mut resolved = if credentials.is_object() {
        credentials.clone()
    } else {
        serde_json::json!({})
    };

    let Some(obj) = resolved.as_object_mut() else {
        return credentials.clone();
    };

    // Copy shared_username -> username
    if let Some(username) = connection_config.get("shared_username")
        && username.is_string()
        && !username.as_str().unwrap_or("").is_empty()
    {
        obj.insert("username".into(), username.clone());
    }

    // Copy shared_password -> password
    if let Some(password) = connection_config.get("shared_password")
        && password.is_string()
        && !password.as_str().unwrap_or("").is_empty()
    {
        obj.insert("password".into(), password.clone());
    }

    resolved
}

// ---------------------------------------------------------------------------
// Provider factory
// ---------------------------------------------------------------------------

/// Create a [`DatasourceProvider`] for the given datasource type.
///
/// This is the main entry point for creating provider instances. It:
/// 1. Resolves shared credentials if applicable.
/// 2. Matches on the datasource type to construct the appropriate provider.
/// 3. Returns a boxed trait object for use by the query execution layer.
///
/// # Arguments
/// * `ds_type` - The datasource type to create a provider for.
/// * `connection_config` - Datasource-level configuration from `DatasourceConfig`.
/// * `credentials` - Decrypted user-level credentials.
/// * `user_context` - Optional additional context (required for BigQuery).
///
/// # Errors
/// Returns an error if the provider type is not yet implemented (Phase 6E)
/// or if the configuration is invalid.
pub async fn create_provider(
    ds_type: &DatasourceType,
    connection_config: &serde_json::Value,
    credentials: &serde_json::Value,
    user_context: Option<&UserContext>,
) -> kyomi_connect_protocol::Result<Box<dyn DatasourceProvider>> {
    create_provider_with_network(
        ds_type,
        connection_config,
        credentials,
        user_context,
        &NetworkPolicy::unrestricted(),
    )
    .await
}

/// Like [`create_provider`], but every host a user typed is reached only at an
/// address `network` accepts: the SQL, HTTP, gRPC and SSH-bastion providers
/// resolve it, check it and connect to that checked address (see
/// [`NetworkPolicy`]). BigQuery's endpoints are fixed and not affected.
///
/// # Errors
///
/// As [`create_provider`], plus the policy's refusal.
pub async fn create_provider_with_network(
    ds_type: &DatasourceType,
    connection_config: &serde_json::Value,
    credentials: &serde_json::Value,
    #[cfg_attr(not(feature = "bigquery"), allow(unused_variables))] user_context: Option<
        &UserContext,
    >,
    network: &NetworkPolicy,
) -> kyomi_connect_protocol::Result<Box<dyn DatasourceProvider>> {
    // Resolve shared credentials before passing to provider constructors.
    #[cfg(any(
        feature = "postgres",
        feature = "mysql",
        feature = "redshift",
        feature = "clickhouse",
        feature = "datafusion-providers",
        feature = "snowflake",
        feature = "databricks",
        feature = "sqlserver",
        feature = "synapse",
        feature = "bigquery",
        feature = "flaredb"
    ))]
    let resolved_credentials = resolve_shared_credentials(connection_config, credentials);
    #[cfg(not(any(
        feature = "postgres",
        feature = "mysql",
        feature = "redshift",
        feature = "clickhouse",
        feature = "datafusion-providers",
        feature = "snowflake",
        feature = "databricks",
        feature = "sqlserver",
        feature = "synapse",
        feature = "bigquery",
        feature = "flaredb"
    )))]
    let _ = (connection_config, credentials, network);

    match ds_type {
        #[cfg(feature = "postgres")]
        DatasourceType::Postgres => {
            let provider = PostgresProvider::new_with_network(
                connection_config,
                &resolved_credentials,
                network,
            )
            .await?;
            Ok(Box::new(provider))
        }
        #[cfg(not(feature = "postgres"))]
        DatasourceType::Postgres => Err(kyomi_connect_protocol::Error::NotSupported(
            "PostgreSQL provider is not enabled (feature 'postgres')".into(),
        )),

        #[cfg(feature = "mysql")]
        DatasourceType::MySQL => {
            let provider =
                MySqlProvider::new_with_network(connection_config, &resolved_credentials, network)
                    .await?;
            Ok(Box::new(provider))
        }
        #[cfg(not(feature = "mysql"))]
        DatasourceType::MySQL => Err(kyomi_connect_protocol::Error::NotSupported(
            "MySQL provider is not enabled (feature 'mysql')".into(),
        )),

        #[cfg(feature = "redshift")]
        DatasourceType::Redshift => {
            let provider = RedshiftProvider::new_with_network(
                connection_config,
                &resolved_credentials,
                network,
            )
            .await?;
            Ok(Box::new(provider))
        }
        #[cfg(not(feature = "redshift"))]
        DatasourceType::Redshift => Err(kyomi_connect_protocol::Error::NotSupported(
            "Redshift provider is not enabled (feature 'redshift')".into(),
        )),

        #[cfg(feature = "datafusion-providers")]
        DatasourceType::ClickHouse => {
            let provider = DataFusionClickHouseProvider::new_with_network(
                connection_config,
                &resolved_credentials,
                network,
            )
            .await?;
            Ok(Box::new(provider))
        }
        #[cfg(all(feature = "clickhouse", not(feature = "datafusion-providers")))]
        DatasourceType::ClickHouse => {
            let provider = ClickHouseProvider::new_with_network(
                connection_config,
                &resolved_credentials,
                network,
            )
            .await?;
            Ok(Box::new(provider))
        }
        #[cfg(not(any(feature = "clickhouse", feature = "datafusion-providers")))]
        DatasourceType::ClickHouse => Err(kyomi_connect_protocol::Error::NotSupported(
            "ClickHouse provider is not enabled (feature 'clickhouse' or 'datafusion-providers')"
                .into(),
        )),

        #[cfg(feature = "snowflake")]
        DatasourceType::Snowflake => {
            let provider = SnowflakeProvider::new_with_network(
                connection_config,
                &resolved_credentials,
                network,
            )
            .await?;
            Ok(Box::new(provider))
        }
        #[cfg(not(feature = "snowflake"))]
        DatasourceType::Snowflake => Err(kyomi_connect_protocol::Error::NotSupported(
            "Snowflake provider is not enabled (feature 'snowflake')".into(),
        )),

        #[cfg(feature = "databricks")]
        DatasourceType::Databricks => {
            let provider = DatabricksProvider::new_with_network(
                connection_config,
                &resolved_credentials,
                network,
            )
            .await?;
            Ok(Box::new(provider))
        }
        #[cfg(not(feature = "databricks"))]
        DatasourceType::Databricks => Err(kyomi_connect_protocol::Error::NotSupported(
            "Databricks provider is not enabled (feature 'databricks')".into(),
        )),

        #[cfg(feature = "sqlserver")]
        DatasourceType::SqlServer => {
            let provider = SqlServerProvider::new_with_network(
                connection_config,
                &resolved_credentials,
                network,
            )
            .await?;
            Ok(Box::new(provider))
        }
        #[cfg(not(feature = "sqlserver"))]
        DatasourceType::SqlServer => Err(kyomi_connect_protocol::Error::NotSupported(
            "SQL Server provider is not enabled (feature 'sqlserver')".into(),
        )),

        #[cfg(feature = "synapse")]
        DatasourceType::Synapse => {
            let provider = SynapseProvider::new_with_network(
                connection_config,
                &resolved_credentials,
                network,
            )
            .await?;
            Ok(Box::new(provider))
        }
        #[cfg(not(feature = "synapse"))]
        DatasourceType::Synapse => Err(kyomi_connect_protocol::Error::NotSupported(
            "Azure Synapse provider is not enabled (feature 'synapse')".into(),
        )),

        #[cfg(feature = "bigquery")]
        DatasourceType::BigQuery => {
            let provider =
                BigQueryProvider::new(connection_config, &resolved_credentials, user_context)
                    .await?;
            Ok(Box::new(provider))
        }
        #[cfg(not(feature = "bigquery"))]
        DatasourceType::BigQuery => Err(kyomi_connect_protocol::Error::NotSupported(
            "BigQuery provider is not enabled (feature 'bigquery')".into(),
        )),

        #[cfg(feature = "flaredb")]
        DatasourceType::FlareDb => {
            let provider = FlareDbProvider::new_with_network(
                connection_config,
                &resolved_credentials,
                network,
            )
            .await?;
            Ok(Box::new(provider))
        }
        #[cfg(not(feature = "flaredb"))]
        DatasourceType::FlareDb => Err(kyomi_connect_protocol::Error::NotSupported(
            "FlareDB provider is not enabled (feature 'flaredb')".into(),
        )),
    }
}

/// Check the hosts Kyomi would dial for this datasource against `network`,
/// without connecting: for a save path, so a refused host is rejected when it is
/// typed and not only when it is first used. With an SSH tunnel Kyomi dials the
/// bastion (the database is dialled from the bastion's network); otherwise it dials
/// the database host. BigQuery's endpoints are fixed. An unrestricted policy
/// accepts everything.
///
/// # Errors
///
/// The policy's refusal, or a lookup failure.
pub async fn check_datasource_hosts(
    ds_type: &DatasourceType,
    connection_config: &serde_json::Value,
    network: &NetworkPolicy,
) -> kyomi_connect_protocol::Result<()> {
    // A bad account name is refused whatever the policy, so it is never saved.
    if *ds_type == DatasourceType::Snowflake
        && let Some(account) = connection_config.get("account").and_then(|v| v.as_str())
    {
        crate::snowflake_account_url(account)?;
    }
    if !network.is_restricted() {
        return Ok(());
    }
    let port = connection_config
        .get("port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(0); // no port in config: any numeric port checks the same resolved addresses
    #[cfg(feature = "ssh")]
    if matches!(
        ds_type,
        DatasourceType::Postgres
            | DatasourceType::MySQL
            | DatasourceType::Redshift
            | DatasourceType::ClickHouse
            | DatasourceType::SqlServer
            | DatasourceType::Synapse
    ) {
        match crate::ssh_tunnel::SshTunnelConfig::from_connection_config(connection_config) {
            Some(Ok(ssh)) => return network.check_host(&ssh.host, ssh.port).await,
            Some(Err(e)) => return Err(e),
            None => {}
        }
    }
    let text = |key: &str| connection_config.get(key).and_then(|v| v.as_str());
    let (host, port) = match ds_type {
        DatasourceType::ClickHouse => {
            // Judge where the request URL really goes, as the provider does.
            let host = text("host").unwrap_or("localhost");
            return network
                .pin_http_url(reqwest::Client::builder(), &format!("http://{host}:{port}"))
                .await
                .map(|_| ());
        }
        DatasourceType::Postgres
        | DatasourceType::MySQL
        | DatasourceType::SqlServer
        | DatasourceType::FlareDb => (text("host").unwrap_or("localhost").to_string(), port),
        DatasourceType::Redshift => match text("host") {
            Some(host) => (host.to_string(), port),
            None => return Ok(()), // the provider reports the missing host itself
        },
        DatasourceType::Synapse => match text("server") {
            Some(host) => (host.to_string(), 0),
            None => return Ok(()),
        },
        DatasourceType::Databricks => match text("server_hostname") {
            // Judge where the request URL really goes, as the provider does.
            Some(host) => {
                return network
                    .pin_http_url(reqwest::Client::builder(), &format!("https://{host}"))
                    .await
                    .map(|_| ());
            }
            None => return Ok(()),
        },
        DatasourceType::Snowflake => match text("account") {
            // Judge where the request URL really goes, as the provider does.
            Some(account) => {
                return network
                    .pin_http_url(
                        reqwest::Client::builder(),
                        &crate::snowflake_account_url(account)?,
                    )
                    .await
                    .map(|_| ());
            }
            None => return Ok(()),
        },
        DatasourceType::BigQuery => return Ok(()),
    };
    network.check_host(&host, port).await
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_shared_credentials_when_not_shared() {
        let config = serde_json::json!({
            "host": "localhost",
            "port": 5432,
        });
        let creds = serde_json::json!({
            "username": "user1",
            "password": "pass1",
        });
        let resolved = resolve_shared_credentials(&config, &creds);
        assert_eq!(resolved["username"], "user1");
        assert_eq!(resolved["password"], "pass1");
    }

    #[test]
    fn resolve_shared_credentials_when_shared() {
        let config = serde_json::json!({
            "host": "localhost",
            "port": 5432,
            "shared_credentials": true,
            "shared_username": "shared_user",
            "shared_password": "shared_pass",
        });
        let creds = serde_json::json!({});
        let resolved = resolve_shared_credentials(&config, &creds);
        assert_eq!(resolved["username"], "shared_user");
        assert_eq!(resolved["password"], "shared_pass");
    }

    #[test]
    fn resolve_shared_credentials_shared_overrides_existing() {
        let config = serde_json::json!({
            "shared_credentials": true,
            "shared_username": "shared_user",
            "shared_password": "shared_pass",
        });
        let creds = serde_json::json!({
            "username": "original_user",
            "password": "original_pass",
        });
        let resolved = resolve_shared_credentials(&config, &creds);
        assert_eq!(resolved["username"], "shared_user");
        assert_eq!(resolved["password"], "shared_pass");
    }

    #[test]
    fn resolve_shared_credentials_shared_flag_false() {
        let config = serde_json::json!({
            "shared_credentials": false,
            "shared_username": "shared_user",
            "shared_password": "shared_pass",
        });
        let creds = serde_json::json!({
            "username": "user1",
            "password": "pass1",
        });
        let resolved = resolve_shared_credentials(&config, &creds);
        assert_eq!(resolved["username"], "user1");
        assert_eq!(resolved["password"], "pass1");
    }

    #[test]
    fn resolve_shared_credentials_empty_shared_values_not_applied() {
        let config = serde_json::json!({
            "shared_credentials": true,
            "shared_username": "",
            "shared_password": "",
        });
        let creds = serde_json::json!({
            "username": "user1",
        });
        let resolved = resolve_shared_credentials(&config, &creds);
        // Empty shared values should not overwrite existing
        assert_eq!(resolved["username"], "user1");
    }

    #[cfg(feature = "bigquery")]
    #[tokio::test]
    async fn create_provider_bigquery_requires_auth() {
        // BigQuery without proper auth should fail with a meaningful error.
        let config = serde_json::json!({
            "auth_mode": "enterprise_oauth",
        });
        let creds = serde_json::json!({});

        let result = create_provider(&DatasourceType::BigQuery, &config, &creds, None).await;
        assert!(
            result.is_err(),
            "Expected error for BigQuery without credentials"
        );
        let err_msg = match result {
            Err(e) => e.to_string(),
            Ok(_) => panic!("Expected error for BigQuery without credentials"),
        };
        assert!(
            err_msg.contains("oauth_access_token"),
            "Error should mention missing oauth_access_token, got: {err_msg}"
        );
    }

    // -- Network policy (KYO-1027) ------------------------------------------------

    /// Accepts only addresses outside the private ranges, like the embedder's rule.
    fn public_only(ip: std::net::IpAddr) -> bool {
        match ip {
            std::net::IpAddr::V4(v4) => {
                !(v4.is_private() || v4.is_loopback() || v4.is_link_local())
            }
            std::net::IpAddr::V6(v6) => !v6.is_loopback(),
        }
    }

    /// Resolves every name to one private address.
    struct ResolvesInside;

    #[async_trait::async_trait]
    impl crate::net_policy::Resolver for ResolvesInside {
        async fn resolve(
            &self,
            _host: &str,
            port: u16,
        ) -> std::io::Result<Vec<std::net::SocketAddr>> {
            Ok(vec![std::net::SocketAddr::from(([10, 1, 2, 3], port))])
        }
    }

    /// One datasource per provider that dials a host the user typed, each pointed
    /// at `host`.
    fn user_host_datasources(
        host: &str,
        port: u16,
    ) -> Vec<(DatasourceType, serde_json::Value, serde_json::Value)> {
        let sql_creds = serde_json::json!({"username": "u", "password": "p"});
        let mut out = Vec::new();
        #[cfg(feature = "postgres")]
        out.push((
            DatasourceType::Postgres,
            serde_json::json!({"host": host, "port": port, "database": "d", "ssl_mode": "disable"}),
            sql_creds.clone(),
        ));
        #[cfg(feature = "mysql")]
        out.push((
            DatasourceType::MySQL,
            serde_json::json!({"host": host, "port": port, "database": "d", "ssl_mode": "disabled"}),
            sql_creds.clone(),
        ));
        #[cfg(feature = "redshift")]
        out.push((
            DatasourceType::Redshift,
            serde_json::json!({"host": host, "port": port, "database": "d", "ssl_mode": "disable"}),
            sql_creds.clone(),
        ));
        #[cfg(any(feature = "clickhouse", feature = "datafusion-providers"))]
        out.push((
            DatasourceType::ClickHouse,
            serde_json::json!({"host": host, "port": port}),
            sql_creds.clone(),
        ));
        #[cfg(feature = "sqlserver")]
        out.push((
            DatasourceType::SqlServer,
            serde_json::json!({"host": host, "port": port, "database": "d"}),
            sql_creds.clone(),
        ));
        #[cfg(feature = "synapse")]
        out.push((
            DatasourceType::Synapse,
            serde_json::json!({"server": host, "database": "d"}),
            sql_creds.clone(),
        ));
        #[cfg(feature = "flaredb")]
        out.push((
            DatasourceType::FlareDb,
            serde_json::json!({"host": host, "port": port}),
            serde_json::json!({}),
        ));
        #[cfg(feature = "databricks")]
        out.push((
            DatasourceType::Databricks,
            serde_json::json!({"server_hostname": host, "http_path": "/sql/1.0/warehouses/abc"}),
            serde_json::json!({"access_token": "t"}),
        ));
        out
    }

    #[tokio::test]
    async fn every_user_host_provider_refuses_a_private_literal_without_dialling_it() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let policy = NetworkPolicy::restricted(public_only);
        for (ds_type, config, creds) in user_host_datasources("127.0.0.1", port) {
            let result =
                create_provider_with_network(&ds_type, &config, &creds, None, &policy).await;
            let err = result
                .err()
                .unwrap_or_else(|| panic!("{ds_type} must refuse 127.0.0.1"));
            assert_eq!(
                err.to_string(),
                crate::net_policy::ADDRESS_REFUSED,
                "{ds_type}"
            );
        }
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), listener.accept())
                .await
                .is_err(),
            "a refused host must not be dialled"
        );
    }

    #[tokio::test]
    async fn every_user_host_provider_refuses_a_name_that_resolves_inside() {
        let policy = NetworkPolicy::restricted(public_only)
            .with_resolver(std::sync::Arc::new(ResolvesInside));
        for (ds_type, config, creds) in user_host_datasources("db.example.com", 5432) {
            let result =
                create_provider_with_network(&ds_type, &config, &creds, None, &policy).await;
            let err = result
                .err()
                .unwrap_or_else(|| panic!("{ds_type} must refuse"));
            assert_eq!(
                err.to_string(),
                crate::net_policy::ADDRESS_REFUSED,
                "{ds_type}"
            );
        }
    }

    // Snowflake's host is always under snowflakecomputing.com, so it cannot be
    // a literal address and has its own tests here.
    #[cfg(feature = "snowflake")]
    #[tokio::test]
    async fn a_snowflake_account_host_that_resolves_inside_is_refused() {
        let policy = NetworkPolicy::restricted(public_only)
            .with_resolver(std::sync::Arc::new(ResolvesInside));
        let config = serde_json::json!({"account": "xy12345"});
        let creds = serde_json::json!({"oauth_access_token": "t"});

        let saved = check_datasource_hosts(&DatasourceType::Snowflake, &config, &policy).await;
        let created = create_provider_with_network(
            &DatasourceType::Snowflake,
            &config,
            &creds,
            None,
            &policy,
        )
        .await
        .map(|_| ());

        for result in [saved, created] {
            assert_eq!(
                result.unwrap_err().to_string(),
                crate::net_policy::ADDRESS_REFUSED
            );
        }
    }

    #[cfg(feature = "snowflake")]
    #[tokio::test]
    async fn a_bad_snowflake_account_is_refused_when_saving_and_connecting() {
        let config = serde_json::json!({"account": "my/account"});
        let creds = serde_json::json!({"username": "u", "password": "p"});
        let network = NetworkPolicy::unrestricted();

        let saved = check_datasource_hosts(&DatasourceType::Snowflake, &config, &network).await;
        let created = create_provider_with_network(
            &DatasourceType::Snowflake,
            &config,
            &creds,
            None,
            &network,
        )
        .await
        .map(|_| ());

        for result in [saved, created] {
            let error = result.unwrap_err().to_string();
            assert!(error.contains("account name is not valid"), "{error}");
        }
    }

    /// Resolves every name to one public address.
    #[cfg(feature = "clickhouse")]
    struct ResolvesOutside;

    #[cfg(feature = "clickhouse")]
    #[async_trait::async_trait]
    impl crate::net_policy::Resolver for ResolvesOutside {
        async fn resolve(
            &self,
            _host: &str,
            port: u16,
        ) -> std::io::Result<Vec<std::net::SocketAddr>> {
            Ok(vec![std::net::SocketAddr::from(([93, 184, 216, 34], port))])
        }
    }

    #[cfg(feature = "clickhouse")]
    #[tokio::test]
    async fn the_clickhouse_address_check_judges_the_url_the_provider_dials() {
        let policy = NetworkPolicy::restricted(public_only)
            .with_resolver(std::sync::Arc::new(ResolvesOutside));
        let config = serde_json::json!({"host": "127.0.0.1:1/x", "port": 8123});
        let creds = serde_json::json!({"username": "u", "password": "p"});

        let saved = check_datasource_hosts(&DatasourceType::ClickHouse, &config, &policy).await;
        let created = create_provider_with_network(
            &DatasourceType::ClickHouse,
            &config,
            &creds,
            None,
            &policy,
        )
        .await
        .map(|_| ());

        for result in [saved, created] {
            assert_eq!(
                result.unwrap_err().to_string(),
                crate::net_policy::ADDRESS_REFUSED
            );
        }
    }

    #[tokio::test]
    async fn the_save_path_check_refuses_the_same_hosts_the_providers_do() {
        let policy = NetworkPolicy::restricted(public_only);
        for (ds_type, config, _) in user_host_datasources("127.0.0.1", 5432) {
            let err = check_datasource_hosts(&ds_type, &config, &policy)
                .await
                .expect_err(&format!("{ds_type} must be refused at save"));
            assert_eq!(
                err.to_string(),
                crate::net_policy::ADDRESS_REFUSED,
                "{ds_type}"
            );
            // An unrestricted policy accepts it.
            check_datasource_hosts(&ds_type, &config, &NetworkPolicy::unrestricted())
                .await
                .unwrap();
        }
        // BigQuery has no user-typed host.
        check_datasource_hosts(&DatasourceType::BigQuery, &serde_json::json!({}), &policy)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn the_databricks_save_check_judges_the_url_the_provider_dials() {
        let policy = NetworkPolicy::restricted(public_only);
        let config = serde_json::json!({
            "server_hostname": "127.0.0.1:443/x#",
            "http_path": "/sql/1.0/warehouses/abc",
        });
        let err = check_datasource_hosts(&DatasourceType::Databricks, &config, &policy)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), crate::net_policy::ADDRESS_REFUSED);
    }

    #[cfg(feature = "ssh")]
    #[tokio::test]
    async fn ssh_config_does_not_exempt_a_provider_that_never_uses_a_tunnel() {
        let policy = NetworkPolicy::restricted(public_only);
        for (ds_type, config) in [
            (
                DatasourceType::Databricks,
                serde_json::json!({
                    "server_hostname": "127.0.0.1",
                    "http_path": "/sql/1.0/warehouses/abc",
                    "ssh_enabled": true, "ssh_host": "93.184.216.34",
                    "ssh_username": "u", "ssh_private_key": "k",
                }),
            ),
            (
                DatasourceType::FlareDb,
                serde_json::json!({
                    "host": "127.0.0.1", "port": 8123,
                    "ssh_enabled": true, "ssh_host": "93.184.216.34",
                    "ssh_username": "u", "ssh_private_key": "k",
                }),
            ),
        ] {
            let err = check_datasource_hosts(&ds_type, &config, &policy)
                .await
                .unwrap_err();
            assert_eq!(
                err.to_string(),
                crate::net_policy::ADDRESS_REFUSED,
                "{ds_type}"
            );
        }
    }

    #[cfg(feature = "redshift")]
    #[tokio::test]
    async fn redshift_iam_region_endpoint_goes_through_the_network_policy() {
        let policy = NetworkPolicy::restricted(public_only)
            .with_resolver(std::sync::Arc::new(ResolvesInside));
        let config = serde_json::json!({
            "host": "93.184.216.34", "port": 5439, "database": "dev",
            "ssl_mode": "disable",
        });
        let creds = serde_json::json!({
            "iam": true,
            "cluster_identifier": "mycluster",
            "region": "us-east-1",
            "db_user": "admin",
            "access_key_id": "AKID",
            "secret_access_key": "SECRET",
        });
        let err =
            create_provider_with_network(&DatasourceType::Redshift, &config, &creds, None, &policy)
                .await
                .err()
                .expect("a private resolution of the IAM endpoint must be refused");
        assert_eq!(err.to_string(), crate::net_policy::ADDRESS_REFUSED);
    }

    #[cfg(feature = "ssh")]
    #[tokio::test]
    async fn with_an_ssh_tunnel_the_bastion_is_judged_not_the_database_host() {
        let policy = NetworkPolicy::restricted(public_only);
        // A private database host behind a public bastion is fine: it is dialled from
        // the bastion's network. A private bastion is refused.
        let behind_public_bastion = serde_json::json!({
            "host": "10.0.0.5", "ssh_enabled": true, "ssh_host": "93.184.216.34",
            "ssh_username": "u", "ssh_private_key": "k",
        });
        check_datasource_hosts(&DatasourceType::Postgres, &behind_public_bastion, &policy)
            .await
            .unwrap();
        let private_bastion = serde_json::json!({
            "host": "93.184.216.34", "ssh_enabled": true, "ssh_host": "10.0.0.5",
            "ssh_username": "u", "ssh_private_key": "k",
        });
        let err = check_datasource_hosts(&DatasourceType::Postgres, &private_bastion, &policy)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), crate::net_policy::ADDRESS_REFUSED);
    }

    #[tokio::test]
    async fn the_refusal_does_not_depend_on_whether_anything_listens() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap().port();
        let closed = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let policy = NetworkPolicy::restricted(public_only);
        for ((ds_type, config_open, creds), (_, config_closed, _)) in
            user_host_datasources("127.0.0.1", open)
                .into_iter()
                .zip(user_host_datasources("127.0.0.1", closed))
        {
            let a = create_provider_with_network(&ds_type, &config_open, &creds, None, &policy)
                .await
                .err()
                .map(|e| e.to_string());
            let b = create_provider_with_network(&ds_type, &config_closed, &creds, None, &policy)
                .await
                .err()
                .map(|e| e.to_string());
            assert_eq!(a, b, "{ds_type}");
        }
    }

    #[test]
    fn user_context_debug_never_shows_oauth_data() {
        let ctx = UserContext {
            oauth_data: Some(serde_json::json!({
                "google_oauth_tokens": {"access_token": "at-secret", "refresh_token": "rt-secret"},
                "google_oauth_client_secret": "cs-secret",
            })),
            user_email: "u@example.com".into(),
            workspace_id: "ws-1".into(),
        };

        let shown = format!("{ctx:?} {ctx:#?}");

        for secret in ["at-secret", "rt-secret", "cs-secret"] {
            assert!(!shown.contains(secret), "{shown}");
        }
        assert!(
            shown.contains("u@example.com") && shown.contains("ws-1"),
            "{shown}"
        );
    }
}
