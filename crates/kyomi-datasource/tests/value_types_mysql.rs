//! Every MySQL column type shows its value, against a real MySQL 8.4.
//!
//! Run with: `cargo test -p kyomi-datasource --test value_types_mysql -- --ignored`
//! against `test_user`/`test_password`/`test_db` on port 3308 (override with
//! `KYOMI_TEST_MYSQL_PORT`).

#[path = "value_support/execute.rs"]
mod execute_support;
mod value_support;

use arrow::datatypes::{DataType, TimeUnit};
use execute_support::execute;
use kyomi_datasource::provider::DatasourceProvider;
use serde_json::json;
use value_support::{env_or, provider, read};

async fn mysql() -> Box<dyn DatasourceProvider> {
    let port: u16 = env_or("KYOMI_TEST_MYSQL_PORT", "3308").parse().unwrap();
    provider(
        "mysql",
        json!({"host": "127.0.0.1", "port": port, "database": "test_db", "ssl_mode": "disable"}),
        json!({"username": "test_user", "password": "test_password"}),
    )
    .await
}

#[tokio::test]
#[ignore]
async fn timestamp_column_shows_its_value() {
    let db = mysql().await;
    execute(db.as_ref(), "DROP TABLE IF EXISTS vt_timestamp").await;
    execute(
        db.as_ref(),
        "CREATE TABLE vt_timestamp (id INT, v TIMESTAMP(6) NULL)",
    )
    .await;
    execute(
        db.as_ref(),
        "INSERT INTO vt_timestamp VALUES (1, '2026-01-02 03:04:05.123456'), (2, NULL), \
         (3, '1999-12-31 23:59:59')",
    )
    .await;

    let column = read(db.as_ref(), "SELECT v FROM vt_timestamp ORDER BY id")
        .await
        .unwrap();

    assert_eq!(
        column.data_type,
        DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into()))
    );
    assert_eq!(
        column.cells,
        [
            Some("2026-01-02T03:04:05.123456Z".to_string()),
            None,
            Some("1999-12-31T23:59:59Z".to_string()),
        ]
    );
}

/// `expression` of a column declared `ddl`, holding `literal` and then NULL.
async fn shown(
    db: &dyn DatasourceProvider,
    table: &str,
    ddl: &str,
    literal: &str,
) -> Vec<Option<String>> {
    let table = format!("vt_{table}");
    execute(db, &format!("DROP TABLE IF EXISTS {table}")).await;
    execute(db, &format!("CREATE TABLE {table} (id INT, v {ddl} NULL)")).await;
    // A lenient sql_mode lets the zero dates in.
    execute(
        db,
        &format!("INSERT IGNORE INTO {table} VALUES (1, {literal}), (2, NULL)"),
    )
    .await;
    let column = read(db, &format!("SELECT v FROM {table} ORDER BY id"))
        .await
        .unwrap_or_else(|e| panic!("{ddl} {literal}: {e}"));
    assert_eq!(column.cells[1], None, "{ddl}: NULL stays blank");
    column.cells[..1].to_vec()
}

#[tokio::test]
#[ignore]
async fn every_column_type_shows_its_value() {
    let db = mysql().await;
    #[rustfmt::skip]
    let cases = [
        // Shown before this change; the form must not move.
        ("tinyint", "TINYINT", "-5", "-5.0"),
        ("tinyint1", "TINYINT(1)", "1", "true"),
        ("tinyint1_two", "TINYINT(1)", "2", "true"),
        ("bool", "BOOLEAN", "0", "false"),
        ("smallint", "SMALLINT UNSIGNED", "65535", "65535.0"),
        ("int", "INT", "-2147483648", "-2147483648.0"),
        ("bigint", "BIGINT UNSIGNED", "42", "42.0"),
        ("float", "FLOAT", "1.5", "1.5"),
        ("double", "DOUBLE", "-2.25", "-2.25"),
        ("decimal", "DECIMAL(10,2)", "1234.50", "1234.5"),
        ("year", "YEAR", "2026", "2026.0"),
        ("date", "DATE", "'2026-01-02'", "2026-01-02"),
        ("datetime", "DATETIME(6)", "'2026-01-02 03:04:05.5'", "2026-01-02T03:04:05.500"),
        ("time", "TIME(6)", "'03:04:05.5'", "03:04:05.500000"),
        ("char", "CHAR(4)", "'ab'", "ab"),
        ("varchar", "VARCHAR(10)", "'héllo'", "héllo"),
        ("text", "TEXT", "'some text'", "some text"),
        ("enum", "ENUM('red','green')", "'green'", "green"),
        ("set", "SET('a','b','c')", "'a,c'", "a,c"),
        ("varbinary_text", "VARBINARY(10)", "'plain'", "plain"),
        // MySQL flags text in a `_bin` collation as binary; it is still text.
        ("varchar_bin", "VARCHAR(10) COLLATE utf8mb4_bin", "CONCAT('a', CHAR(1 USING utf8mb4), 'b')", "a\u{1}b"),
        ("char_bin", "CHAR(4) COLLATE utf8mb4_bin", "CONCAT('a', CHAR(27 USING utf8mb4))", "a\u{1b}"),
        ("text_bin", "TEXT COLLATE utf8mb4_bin", "CONCAT('a', CHAR(0 USING utf8mb4), 'b')", "a\0b"),
        // Blank or wrong before this change.
        ("json", "JSON", "'{\"a\": [1, 2]}'", "{\"a\": [1, 2]}"),
        ("decimal65", "DECIMAL(65,30)", "'12345678901234567890123456789012.5'", "1.2345678901234567e31"),
        ("time_long", "TIME", "'100:00:00'", "100:00:00.000000"),
        ("time_negative", "TIME(6)", "'-01:02:03.25'", "-01:02:03.250000"),
        ("bit8", "BIT(8)", "b'10100101'", "165.0"),
        ("bit1", "BIT(1)", "b'1'", "true"),
        ("binary", "VARBINARY(10)", "X'00FF10'", "0x00FF10"),
        ("blob", "BLOB", "X'FFD8FFE0'", "0xFFD8FFE0"),
        ("point", "POINT", "ST_GeomFromText('POINT(1 2)')", "0x000000000101000000000000000000F03F0000000000000040"),
    ];
    let mut wrong = Vec::new();
    for (table, ddl, literal, expected) in cases {
        let cells = shown(db.as_ref(), table, ddl, literal).await;
        if cells[0].as_deref() != Some(expected) {
            wrong.push(format!("{ddl} {literal}: {cells:?}, expected {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
