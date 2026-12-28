//! Every ClickHouse column type shows its value, against a real ClickHouse,
//! for an ordinary user and for a read-only one (`readonly = 1`), who may not
//! change settings.
//!
//! Run with: `cargo test -p kyomi-datasource --test value_types_clickhouse -- --ignored`,
//! and again with `--features datafusion-providers`, which builds the provider
//! that runs through DataFusion.
//! Both users and the port are overridable with `KYOMI_TEST_CLICKHOUSE_PORT`,
//! `..._USER`, `..._PASSWORD`, `..._RO_USER` and `..._RO_PASSWORD`.

#[path = "value_support/shape.rs"]
mod shape_support;
mod value_support;

use kyomi_datasource::provider::DatasourceProvider;
use serde_json::json;
use shape_support::assert_empty_keeps_columns;
use value_support::{env_or, provider, read};

async fn clickhouse(user: &str, password: &str) -> Box<dyn DatasourceProvider> {
    let port: u16 = env_or("KYOMI_TEST_CLICKHOUSE_PORT", "8124")
        .parse()
        .unwrap();
    provider(
        "clickhouse",
        json!({"host": "127.0.0.1", "port": port, "database": "default"}),
        json!({"username": user, "password": password}),
    )
    .await
}

/// Expression, what an ordinary user sees, and what a read-only user sees when
/// that differs. `None` is a blank cell.
type Case = (
    &'static str,
    Option<&'static str>,
    Option<Option<&'static str>>,
);

const SAME: Option<Option<&str>> = None;

#[rustfmt::skip]
const CASES: &[Case] = &[
    ("toInt8(-5)", Some("-5.0"), SAME),
    ("toUInt64(42)", Some("42.0"), SAME),
    ("toInt128('-170141183460469231731687303715884105728')", Some("-1.7014118346046923e38"), SAME),
    ("toFloat64(1.5)", Some("1.5"), SAME),
    ("nan", Some("NaN"), SAME),
    ("inf", Some("inf"), SAME),
    ("-inf", Some("-inf"), SAME),
    ("toNullable(toFloat32(nan))", Some("NaN"), SAME),
    ("CAST(NULL, 'Nullable(Float64)')", None, SAME),
    ("toDecimal64('1234.5', 2)", Some("1234.5"), SAME),
    ("true", Some("true"), SAME),
    ("'héllo'", Some("héllo"), SAME),
    ("CAST(NULL, 'Nullable(String)')", None, SAME),
    // Types that hold NULL without saying Nullable first.
    ("CAST(NULL, 'Variant(String, UInt8)')", None, SAME),
    ("CAST(NULL, 'Dynamic')", None, SAME),
    ("CAST(NULL, 'Dynamic(max_types=2)')", None, SAME),
    ("CAST(NULL, 'Geometry')", None, SAME),
    ("CAST(NULL, 'SimpleAggregateFunction(anyLast, Nullable(String))')", None, SAME),
    ("CAST(NULL, 'SimpleAggregateFunction(anyLast, LowCardinality(Nullable(String)))')", None, SAME),
    ("'\u{1d3a}\u{1d41}\u{1d38}\u{1d38}'", Some("\u{1d3a}\u{1d41}\u{1d38}\u{1d38}"), SAME),
    // The one case the read-only format cannot tell apart.
    ("toNullable('\u{1d3a}\u{1d41}\u{1d38}\u{1d38}')", Some("\u{1d3a}\u{1d41}\u{1d38}\u{1d38}"), Some(None)),
    ("toDate('2026-01-02')", Some("2026-01-02"), SAME),
    ("toDate32('1900-01-02')", Some("1900-01-02"), SAME),
    ("toDateTime('2026-01-02 03:04:05')", Some("2026-01-02T03:04:05"), SAME),
    ("toDateTime64('2026-01-02 03:04:05.5', 3)", Some("2026-01-02T03:04:05.500"), SAME),
    ("toDateTime64('2026-01-02 03:04:05.5', 3, 'Europe/Paris')", Some("2026-01-02T02:04:05.500"), SAME),
    ("toDateTime('2026-01-02 03:04:05', 'Europe/Paris')", Some("2026-01-02 03:04:05"), SAME),
    ("toUUID('a3f1c2d4-0000-4000-8000-000000000001')", Some("a3f1c2d4-0000-4000-8000-000000000001"), SAME),
    ("toIPv4('10.0.0.1')", Some("10.0.0.1"), SAME),
    ("toIPv6('2001:db8::1')", Some("2001:db8::1"), SAME),
    ("CAST('a', 'Enum8(\\'a\\' = 1)')", Some("a"), SAME),
    ("toFixedString('ab', 2)", Some("ab"), SAME),
    ("toLowCardinality('low')", Some("low"), SAME),
    ("toIntervalDay(3)", Some("3.0"), SAME),
    ("[1, 2]", Some("[1,2]"), SAME),
    ("['a', NULL]", Some("[\"a\",null]"), Some(Some("['a',NULL]"))),
    ("[1.5, nan]", Some("[1.5,\"nan\"]"), Some(Some("[1.5,nan]"))),
    ("map('k', 1)", Some("{\"k\":1}"), Some(Some("{'k':1}"))),
    ("tuple(1, 'a')", Some("[1,\"a\"]"), Some(Some("(1,'a')"))),
    ("(1.0, 2.0)::Point", Some("[1,2]"), Some(Some("(1,2)"))),
];

#[tokio::test]
#[ignore]
async fn every_column_type_shows_its_value_to_both_users() {
    let ordinary = clickhouse(
        &env_or("KYOMI_TEST_CLICKHOUSE_USER", "test_user"),
        &env_or("KYOMI_TEST_CLICKHOUSE_PASSWORD", "test_password"),
    )
    .await;
    let read_only = clickhouse(
        &env_or("KYOMI_TEST_CLICKHOUSE_RO_USER", "readonly_user"),
        &env_or("KYOMI_TEST_CLICKHOUSE_RO_PASSWORD", "readonly_password"),
    )
    .await;

    let mut wrong = Vec::new();
    for (expression, expected, expected_read_only) in CASES {
        let sql = format!("SELECT {expression} AS v");
        for (who, db, expected) in [
            ("ordinary", &ordinary, *expected),
            (
                "read-only",
                &read_only,
                expected_read_only.unwrap_or(*expected),
            ),
        ] {
            let shown = read(db.as_ref(), &sql).await.map(|c| c.cells[0].clone());
            if shown != Ok(expected.map(str::to_string)) {
                wrong.push(format!(
                    "{who} {expression}: {shown:?}, expected {expected:?}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
#[ignore]
async fn an_aggregation_state_fails_naming_the_column() {
    let db = clickhouse(
        &env_or("KYOMI_TEST_CLICKHOUSE_USER", "test_user"),
        &env_or("KYOMI_TEST_CLICKHOUSE_PASSWORD", "test_password"),
    )
    .await;
    let error = read(db.as_ref(), "SELECT uniqState(1) AS v")
        .await
        .unwrap_err();
    assert!(error.contains("column \"v\""), "{error}");
}

#[tokio::test]
#[ignore]
async fn an_empty_result_keeps_its_columns() {
    let db = clickhouse(
        &env_or("KYOMI_TEST_CLICKHOUSE_USER", "test_user"),
        &env_or("KYOMI_TEST_CLICKHOUSE_PASSWORD", "test_password"),
    )
    .await;
    let columns = "toUInt64(1) AS id, 'a' AS team, true AS paid, 2.5 AS ratio, \
         toDate('2026-01-02') AS day, toDateTime('2026-01-02 03:04:05') AS at, \
         [1, 2] AS tags, CAST(NULL, 'Nullable(String)') AS note";
    let full = format!("SELECT {columns}");
    let empty = format!("SELECT {columns} WHERE 0");
    assert_empty_keeps_columns(db.as_ref(), &full, &empty).await;
}
