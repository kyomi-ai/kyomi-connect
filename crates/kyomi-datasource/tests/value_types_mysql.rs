//! Every MySQL column type shows its value, against a real MySQL 8.4.
//!
//! Run with: `cargo test -p kyomi-datasource --test value_types_mysql -- --ignored`
//! against `test_user`/`test_password`/`test_db` on port 3308 (override with
//! `KYOMI_TEST_MYSQL_PORT`).

mod value_support;

use arrow::datatypes::{DataType, TimeUnit};
use kyomi_datasource::provider::DatasourceProvider;
use serde_json::json;
use value_support::{env_or, execute, provider, read};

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
