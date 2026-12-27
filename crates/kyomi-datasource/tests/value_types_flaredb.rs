//! An empty result keeps its columns, against a real FlareDB.
//!
//! Run with: `cargo test -p kyomi-datasource --test value_types_flaredb -- --ignored`
//! against Flight SQL on port 8815 (override with `KYOMI_TEST_FLAREDB_PORT`).

#[path = "value_support/shape.rs"]
mod shape_support;

use kyomi_datasource::provider::DatasourceProvider;
use serde_json::json;
use shape_support::assert_empty_keeps_columns;

async fn flaredb() -> Box<dyn DatasourceProvider> {
    let port: u16 =
        std::env::var("KYOMI_TEST_FLAREDB_PORT").map_or(8815, |port| port.parse().unwrap());
    kyomi_datasource::create_provider(
        &"flaredb".parse().unwrap(),
        &json!({"host": "127.0.0.1", "port": port}),
        &json!({}),
        None,
    )
    .await
    .unwrap()
}

#[tokio::test]
#[ignore]
async fn an_empty_result_keeps_its_columns() {
    let db = flaredb().await;
    let rows = "(VALUES (CAST(1 AS BIGINT), 'a', true, CAST(2.5 AS DOUBLE), \
         CAST('2026-01-02' AS DATE), CAST('2026-01-02T03:04:05' AS TIMESTAMP), \
         make_array(1, 2))) AS t(id, team, paid, ratio, day, at, tags)";
    let full = format!("SELECT * FROM {rows}");
    let empty = format!("SELECT * FROM {rows} WHERE false");
    assert_empty_keeps_columns(db.as_ref(), &full, &empty).await;
}
