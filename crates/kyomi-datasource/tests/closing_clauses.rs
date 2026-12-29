//! A query that ends in a clause that must stay last still runs: a row limit
//! is written before the clause. SQL Server's `FOR JSON` and `FOR XML` get
//! none, so that their document is whole.
//!
//! Run with: `cargo test -p kyomi-datasource --test closing_clauses -- --ignored`.
//! Servers are those of the `value_types_*` tests, overridden the same way.

mod value_support;

use arrow::array::{AsArray, RecordBatch};
use arrow::ipc::reader::StreamReader;
use futures_util::StreamExt;
use kyomi_connect_protocol::ArrowStreamEvent;
use kyomi_datasource::provider::{DatasourceProvider, QueryStatus};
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

async fn sql_server() -> Box<dyn DatasourceProvider> {
    let port: u16 = env_or("KYOMI_TEST_SQLSERVER_PORT", "1434").parse().unwrap();
    provider(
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
    .await
}

#[tokio::test]
#[ignore]
async fn sql_server_option_clause() {
    let db = sql_server().await;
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

/// The text of a `FOR JSON` or `FOR XML` result, which SQL Server sends as one
/// or more rows, asked for with a limit of 5.
async fn documents(db: &dyn DatasourceProvider, sql: &str) -> [String; 2] {
    let joined = |batch: &RecordBatch| -> String {
        batch
            .column(0)
            .as_string::<i32>()
            .iter()
            .flatten()
            .collect()
    };

    let result = db
        .execute_query(sql, Some(5), None, false, None)
        .await
        .unwrap();
    assert_eq!(
        result.status,
        QueryStatus::Success,
        "{sql}: {:?}",
        result.error
    );
    let buffered = joined(&result.record_batch.unwrap());

    let mut stream = db
        .execute_query_stream_arrow(sql, Some(5), None, false, None)
        .await
        .unwrap();
    let mut streamed = String::new();
    while let Some(event) = stream.next().await {
        if let ArrowStreamEvent::Batch { ipc_bytes, .. } =
            event.unwrap_or_else(|e| panic!("{sql}: {e}"))
        {
            for batch in StreamReader::try_new(ipc_bytes.as_slice(), None).unwrap() {
                streamed.push_str(&joined(&batch.unwrap()));
            }
        }
    }
    [buffered, streamed]
}

#[tokio::test]
#[ignore]
async fn sql_server_documents_are_whole() {
    let db = sql_server().await;
    // 10,000 rows.
    let digits = "(VALUES (0),(1),(2),(3),(4),(5),(6),(7),(8),(9))";
    let rows = format!(
        "SELECT a.d + 10 * b.d + 100 * c.d + 1000 * e.d AS n \
         FROM {digits} a(d) CROSS JOIN {digits} b(d) \
         CROSS JOIN {digits} c(d) CROSS JOIN {digits} e(d)"
    );
    for (clause, mark) in [("FOR JSON PATH", "\"n\":"), ("FOR XML PATH", "<n>")] {
        for text in documents(db.as_ref(), &format!("{rows} {clause}")).await {
            assert_eq!(text.matches(mark).count(), 10_000, "{clause}");
        }
    }
}
