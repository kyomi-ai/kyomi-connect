//! Every SQL Server column type shows its value, against a real SQL Server.
//! Azure Synapse reads values with the same code.
//!
//! Run with: `cargo test -p kyomi-datasource --test value_types_sqlserver -- --ignored`
//! (override `KYOMI_TEST_SQLSERVER_PORT`, `..._USER`, `..._PASSWORD` and
//! `..._DATABASE`).

#[path = "value_support/shape.rs"]
mod shape_support;
mod value_support;

use kyomi_datasource::provider::DatasourceProvider;
use serde_json::json;
use shape_support::assert_empty_keeps_columns;
use value_support::{env_or, provider, read};

async fn sqlserver() -> Box<dyn DatasourceProvider> {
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

#[rustfmt::skip]
const CASES: &[(&str, &str)] = &[
    // Shown before this change; the form must not move.
    ("CAST(1 AS bit)", "true"),
    ("CAST(255 AS tinyint)", "255.0"),
    ("CAST(-5 AS smallint)", "-5.0"),
    ("CAST(42 AS int)", "42.0"),
    ("CAST(42 AS bigint)", "42.0"),
    ("CAST(1.5 AS real)", "1.5"),
    ("CAST(-2.25 AS float)", "-2.25"),
    ("CAST(1234.50 AS decimal(10,2))", "1234.5"),
    ("CAST(-0.5 AS numeric(5,1))", "-0.5"),
    ("CAST(12.5 AS money)", "12.5"),
    ("CAST('ab' AS char(4))", "ab  "),
    ("N'héllo'", "héllo"),
    ("CAST('a3f1c2d4-0000-4000-8000-000000000001' AS uniqueidentifier)", "a3f1c2d4-0000-4000-8000-000000000001"),
    ("0x00FF10", "0x00FF10"),
    ("CAST('2026-01-02' AS date)", "2026-01-02"),
    ("CAST('03:04:05.5' AS time)", "03:04:05.500000"),
    ("CAST('2026-01-02 03:04:05.5' AS datetime2)", "2026-01-02T03:04:05.500"),
    ("CAST('2026-01-02 03:04:05' AS datetime)", "2026-01-02T03:04:05"),
    ("CAST('2026-01-02 03:04:00' AS smalldatetime)", "2026-01-02T03:04:00"),
    ("CAST('2026-01-02 03:04:05 +01:00' AS datetimeoffset)", "2026-01-02T02:04:05Z"),
    // Blank before this change.
    ("CAST('<a>1</a>' AS xml)", "<a>1</a>"),
    ("CAST(CAST(5 AS int) AS sql_variant)", "5"),
    ("CAST(CAST(1.50 AS decimal(10,2)) AS sql_variant)", "1.50"),
    ("CAST(CAST(1 AS bit) AS sql_variant)", "1"),
    ("CAST(CAST('2026-01-02' AS date) AS sql_variant)", "2026-01-02"),
    ("CAST(CAST('2026-01-02 03:04:05.5' AS datetime2) AS sql_variant)", "2026-01-02 03:04:05.500"),
    ("CAST(CAST('2026-01-02 03:04:05 +01:00' AS datetimeoffset) AS sql_variant)", "2026-01-02 03:04:05 +01:00"),
    ("CAST(N'text' AS sql_variant)", "text"),
    ("geography::Point(1, 2, 4326)", "0xE6100000010C000000000000F03F0000000000000040"),
    ("CAST('/1/' AS hierarchyid)", "0x58"),
];

#[tokio::test]
#[ignore]
async fn every_column_type_shows_its_value() {
    let db = sqlserver().await;
    let mut wrong = Vec::new();
    for (expression, expected) in CASES {
        let sql = format!("SELECT {expression} AS v");
        let shown = read(db.as_ref(), &sql).await.map(|c| c.cells[0].clone());
        if shown != Ok(Some(expected.to_string())) {
            wrong.push(format!("{expression}: {shown:?}, expected {expected}"));
        }
        let null = format!("SELECT CASE WHEN 1 = 0 THEN {expression} END AS v");
        if !expression.contains("geography") {
            let shown = read(db.as_ref(), &null).await.map(|c| c.cells[0].clone());
            if shown != Ok(None) {
                wrong.push(format!("{null}: {shown:?}, expected a blank"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
#[ignore]
async fn an_empty_result_keeps_its_columns() {
    let db = sqlserver().await;
    let columns = "CAST(1 AS int) AS id, CAST(2 AS bigint) AS total, \
         CAST(3.5 AS decimal(10,2)) AS price, CAST(1 AS bit) AS paid, N'a' AS team, \
         CAST('2026-01-02' AS date) AS day, CAST('2026-01-02 03:04:05' AS datetime2) AS at, \
         CAST('03:04:05' AS time) AS opens, \
         CAST('2026-01-02 03:04:05 +01:00' AS datetimeoffset) AS at_tz";
    let full = format!("SELECT {columns}");
    let empty = format!("SELECT {columns} WHERE 1 = 0");
    assert_empty_keeps_columns(db.as_ref(), &full, &empty).await;
}
