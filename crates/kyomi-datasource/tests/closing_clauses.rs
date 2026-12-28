//! A query that ends in a clause that must stay last still runs: the row limit
//! is written before the clause.
//!
//! Run with: `cargo test -p kyomi-datasource --test closing_clauses -- --ignored`.
//! Servers are those of the `value_types_*` tests, overridden the same way.

mod value_support;

use kyomi_datasource::provider::DatasourceProvider;
use serde_json::json;
use value_support::{env_or, provider, read};

/// `sql` returns `rows` rows, buffered and streamed.
async fn returns(db: &dyn DatasourceProvider, sql: &str, rows: usize) {
    let column = read(db, sql).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
    assert_eq!(column.cells.len(), rows, "{sql}");
}

#[tokio::test]
#[ignore]
async fn clickhouse_settings_and_format() {
    let port: u16 = env_or("KYOMI_TEST_CLICKHOUSE_PORT", "8124")
        .parse()
        .unwrap();
    let db = provider(
        "clickhouse",
        json!({"host": "127.0.0.1", "port": port, "database": "default"}),
        json!({
            "username": env_or("KYOMI_TEST_CLICKHOUSE_USER", "test_user"),
            "password": env_or("KYOMI_TEST_CLICKHOUSE_PASSWORD", "test_password"),
        }),
    )
    .await;
    for clause in [
        "SETTINGS max_threads = 1",
        "FORMAT JSON",
        "FORMAT TSV SETTINGS max_threads = 1",
        "SETTINGS max_threads = 1 FORMAT TSV",
        "-- trailing\nSETTINGS max_threads = 1",
        "-- trailing\nFORMAT JSON",
    ] {
        returns(
            db.as_ref(),
            &format!("SELECT number FROM numbers(3) {clause}"),
            3,
        )
        .await;
    }
}

#[tokio::test]
#[ignore]
async fn mysql_locking_clauses() {
    let port: u16 = env_or("KYOMI_TEST_MYSQL_PORT", "3308").parse().unwrap();
    let db = provider(
        "mysql",
        json!({"host": "127.0.0.1", "port": port, "database": "test_db", "ssl_mode": "disable"}),
        json!({"username": "test_user", "password": "test_password"}),
    )
    .await;
    for clause in ["FOR UPDATE", "FOR SHARE", "LOCK IN SHARE MODE"] {
        returns(db.as_ref(), &format!("SELECT 1 AS n FROM DUAL {clause}"), 1).await;
    }
}

#[tokio::test]
#[ignore]
async fn sql_server_option_clause() {
    let port: u16 = env_or("KYOMI_TEST_SQLSERVER_PORT", "1434").parse().unwrap();
    let db = provider(
        "sqlserver",
        json!({
            "host": "127.0.0.1",
            "port": port,
            "database": env_or("KYOMI_TEST_SQLSERVER_DATABASE", "test_db"),
            "trust_server_certificate": true,
        }),
        json!({
            "username": env_or("KYOMI_TEST_SQLSERVER_USER", "test_user"),
            "password": env_or("KYOMI_TEST_SQLSERVER_PASSWORD", "test_password"),
        }),
    )
    .await;
    for sql in [
        "SELECT name FROM sys.databases WHERE database_id = 1 OPTION (MAXDOP 1)",
        "SELECT name FROM sys.databases WHERE database_id = 1 ORDER BY name OPTION (MAXDOP 1)",
        "SELECT name FROM sys.databases WHERE database_id = 1 -- trailing\nOPTION (MAXDOP 1)",
    ] {
        returns(db.as_ref(), sql, 1).await;
    }
    for sql in [
        "SELECT name FROM sys.databases WHERE database_id = 1 FOR JSON PATH",
        "SELECT name FROM sys.databases WHERE database_id = 1 ORDER BY name FOR XML AUTO",
        "SELECT name FROM sys.databases WHERE database_id = 1 FOR JSON AUTO OPTION (MAXDOP 1)",
    ] {
        returns(db.as_ref(), sql, 1).await;
    }
}
