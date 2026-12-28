//! A ClickHouse result, streamed or buffered, is every row asked for, or an error.
//!
//! Run with: `cargo test -p kyomi-datasource --test clickhouse_stream -- --ignored`
//! against a server whose test user may manage access (the Docker image with
//! `CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1`). The tests create their own users
//! with profile settings. The port and the user are overridable with
//! `KYOMI_TEST_CLICKHOUSE_PORT`, `..._USER` and `..._PASSWORD`.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use arrow::array::{Array, AsArray};
use arrow::compute::cast;
use arrow::datatypes::{DataType, UInt64Type};
use arrow::ipc::reader::StreamReader;
use futures_util::StreamExt;
use kyomi_connect_protocol::{ArrowStream, ArrowStreamEvent};
use kyomi_datasource::provider::{DatasourceProvider, QueryStatus};
use serde_json::json;

const PASSWORD: &str = "test_password";

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

fn port() -> u16 {
    env_or("KYOMI_TEST_CLICKHOUSE_PORT", "8124")
        .parse()
        .unwrap()
}

async fn provider(user: &str, password: &str) -> Box<dyn DatasourceProvider> {
    let kind: kyomi_connect_protocol::DatasourceType = "clickhouse".parse().unwrap();
    kyomi_datasource::create_provider(
        &kind,
        &json!({"host": "127.0.0.1", "port": port(), "database": "default"}),
        &json!({"username": user, "password": password}),
        None,
    )
    .await
    .unwrap()
}

async fn admin() -> Box<dyn DatasourceProvider> {
    provider(
        &env_or("KYOMI_TEST_CLICKHOUSE_USER", "test_user"),
        &env_or("KYOMI_TEST_CLICKHOUSE_PASSWORD", PASSWORD),
    )
    .await
}

/// Run a statement with no result, as the administrator.
async fn statement(sql: &str) {
    let response = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{}/", port()))
        .basic_auth(
            env_or("KYOMI_TEST_CLICKHOUSE_USER", "test_user"),
            Some(env_or("KYOMI_TEST_CLICKHOUSE_PASSWORD", PASSWORD)),
        )
        .body(sql.to_string())
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body = response.text().await.unwrap();
    assert!(status.is_success(), "{sql}: {body}");
}

/// A user whose profile holds `settings`.
async fn user_with(name: &str, settings: &str) -> Box<dyn DatasourceProvider> {
    statement(&format!(
        "CREATE USER OR REPLACE {name} IDENTIFIED BY '{PASSWORD}' SETTINGS {settings}"
    ))
    .await;
    statement(&format!("GRANT SELECT ON *.* TO {name}")).await;
    provider(name, PASSWORD).await
}

/// What a stream gave: the first column of its rows, and how it ended.
struct Streamed {
    values: Vec<u64>,
    end: Result<u64, String>,
}

/// Read a stream to its end, waiting `between` before each batch after the first.
async fn drain(mut stream: ArrowStream, between: impl Fn(u32) -> Duration) -> Streamed {
    let mut values = Vec::new();
    let mut end = None;
    while let Some(event) = stream.next().await {
        assert!(end.is_none(), "an event followed the end");
        match event {
            Ok(ArrowStreamEvent::Schema { .. }) => {}
            Ok(ArrowStreamEvent::Batch {
                ipc_bytes,
                chunk_index,
            }) => {
                for batch in StreamReader::try_new(ipc_bytes.as_slice(), None).unwrap() {
                    let column = cast(batch.unwrap().column(0), &DataType::UInt64).unwrap();
                    values.extend(column.as_primitive::<UInt64Type>().values().iter());
                    assert_eq!(column.null_count(), 0);
                }
                tokio::time::sleep(between(chunk_index)).await;
            }
            Ok(ArrowStreamEvent::Complete {
                total_rows_returned,
                ..
            }) => end = Some(Ok(total_rows_returned)),
            Err(e) => end = Some(Err(e.to_string())),
        }
    }
    Streamed {
        values,
        end: end.expect("the stream ended without saying how"),
    }
}

async fn stream(provider: &dyn DatasourceProvider, sql: &str) -> Streamed {
    let stream = provider
        .execute_query_stream_arrow(sql, None, None, false, None)
        .await
        .unwrap();
    drain(stream, |_| Duration::ZERO).await
}

/// Every number below `count`, once each.
fn assert_all(streamed: &Streamed, count: u64) {
    assert_eq!(streamed.end, Ok(count));
    assert_eq!(streamed.values.len() as u64, count);
    let distinct: HashSet<u64> = streamed.values.iter().copied().collect();
    assert_eq!(distinct.len() as u64, count, "rows repeated or missing");
    assert_eq!(distinct.iter().max(), Some(&(count - 1)));
}

fn assert_error(streamed: &Streamed, naming: &str) {
    match &streamed.end {
        Ok(rows) => panic!("completed with {rows} rows, not an error naming {naming}"),
        Err(e) => assert!(e.contains(naming), "{naming} not in: {e}"),
    }
}

const NUMBERS: &str = "SELECT number FROM numbers(100000)";

#[tokio::test]
#[ignore]
async fn an_unordered_result_arrives_once_each() {
    statement("CREATE TABLE IF NOT EXISTS default.stream_keys (k UInt64) ENGINE=MergeTree ORDER BY tuple()")
        .await;
    statement("TRUNCATE TABLE default.stream_keys").await;
    statement("INSERT INTO default.stream_keys SELECT number FROM numbers(2000000)").await;
    let provider = admin().await;

    let streamed = stream(
        provider.as_ref(),
        "SELECT k FROM default.stream_keys WHERE k < 100000 GROUP BY k",
    )
    .await;

    assert_all(&streamed, 100_000);
}

#[tokio::test]
#[ignore]
async fn a_slow_reader_gets_every_row() {
    let provider = admin().await;
    // Each row is about 1 kB on the wire: 200 MB, taken at about 5 MB a second.
    let sql = "SELECT number, repeat('x', 1000) FROM numbers(200000)";
    let stream = provider
        .execute_query_stream_arrow(sql, None, None, false, None)
        .await
        .unwrap();
    let start = Instant::now();

    let streamed = drain(stream, |_| Duration::from_secs(2)).await;

    assert!(start.elapsed() > Duration::from_secs(30));
    assert_all(&streamed, 200_000);
}

#[tokio::test]
#[ignore]
async fn a_reader_that_stops_gets_an_error() {
    let provider = admin().await;
    let stream = provider
        .execute_query_stream_arrow(
            "SELECT number FROM numbers(20000000)",
            None,
            None,
            false,
            None,
        )
        .await
        .unwrap();

    let streamed = drain(stream, |chunk| {
        Duration::from_secs(if chunk == 0 { 45 } else { 0 })
    })
    .await;

    assert!(streamed.values.len() < 20_000_000);
    assert_error(&streamed, "stopped reading");
}

#[tokio::test]
#[ignore]
async fn a_failure_partway_reaches_the_reader_as_the_server_wrote_it() {
    let provider = admin().await;

    let failed = stream(
        provider.as_ref(),
        "SELECT number + throwIf(number = 200000, 'boom') FROM numbers(1000000)",
    )
    .await;
    assert_error(&failed, "boom");

    let timed_out = stream(
        provider.as_ref(),
        "SELECT number + sleepEachRow(0.001) FROM numbers(100000) \
         SETTINGS max_execution_time = 1, max_block_size = 100",
    )
    .await;
    assert_error(&timed_out, "TIMEOUT_EXCEEDED");
}

/// The queries the server is running whose text holds `marker`.
async fn running(provider: &dyn DatasourceProvider, marker: &str) -> u64 {
    let sql = format!(
        "SELECT count() FROM system.processes WHERE query LIKE '%{marker}%' \
         AND query NOT LIKE '%system.processes%'"
    );
    stream(provider, &sql).await.values[0]
}

#[tokio::test]
#[ignore]
async fn a_dropped_reader_ends_the_query() {
    let provider = admin().await;
    let mut stream = provider
        .execute_query_stream_arrow(
            "SELECT number AS dropped_reader FROM system.numbers",
            None,
            None,
            false,
            None,
        )
        .await
        .unwrap();
    stream.next().await.unwrap().unwrap();
    assert_eq!(running(provider.as_ref(), "dropped_reader").await, 1);

    drop(stream);

    let start = Instant::now();
    while running(provider.as_ref(), "dropped_reader").await != 0 {
        assert!(start.elapsed() < Duration::from_secs(10), "still running");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
#[ignore]
async fn no_rows_completes() {
    let provider = admin().await;

    let streamed = stream(provider.as_ref(), "SELECT number FROM numbers(0)").await;

    assert_eq!(streamed.end, Ok(0));
}

#[tokio::test]
#[ignore]
async fn a_profile_limit_or_offset_does_not_shorten_a_result() {
    for (name, settings) in [
        ("stream_limit_high", "limit = 25000"),
        ("stream_limit_low", "limit = 500"),
        ("stream_offset", "offset = 5"),
        ("stream_extremes_limit", "extremes = 1, limit = 500"),
        // ClickHouse lets a read-only user override these two.
        ("stream_ro_limit", "readonly = 1, limit = 25000, offset = 5"),
        ("stream_ro", "readonly = 1"),
        ("stream_unset_bounds", "limit MIN 1000"),
        ("stream_extremes", "extremes = 1"),
        ("stream_few_rows", "max_result_rows = 200000"),
    ] {
        let provider = user_with(name, settings).await;

        let streamed = stream(provider.as_ref(), NUMBERS).await;

        assert_eq!(streamed.end, Ok(100_000), "{settings}");
        assert_all(&streamed, 100_000);
    }
}

#[tokio::test]
#[ignore]
async fn a_limit_or_offset_held_by_a_constraint_is_an_error() {
    for (name, settings, setting) in [
        ("stream_min_limit", "limit = 25000 MIN 1000", "limit"),
        ("stream_const_limit", "limit = 25000 CONST", "limit"),
        ("stream_const_offset", "offset = 5 CONST", "offset"),
    ] {
        let provider = user_with(name, settings).await;

        let streamed = stream(provider.as_ref(), NUMBERS).await;

        assert_eq!(streamed.values.len(), 0, "{settings}");
        assert_error(&streamed, setting);
    }
}

#[tokio::test]
#[ignore]
async fn a_cap_that_would_cut_quietly_is_an_error_instead() {
    for (name, settings, setting) in [
        (
            "stream_rows_break",
            "max_result_rows = 20000, result_overflow_mode = 'break'",
            "Limit for result exceeded",
        ),
        (
            "stream_read_break",
            "max_rows_to_read = 20000, read_overflow_mode = 'break'",
            "TOO_MANY_ROWS",
        ),
        (
            "stream_time_break",
            "max_execution_time = 1, timeout_overflow_mode = 'break'",
            "TIMEOUT_EXCEEDED",
        ),
    ] {
        let provider = user_with(name, settings).await;
        let sql = if name == "stream_time_break" {
            "SELECT number + sleepEachRow(0.001) FROM numbers(100000) SETTINGS max_block_size = 100"
        } else {
            NUMBERS
        };

        let streamed = stream(provider.as_ref(), sql).await;

        assert_error(&streamed, setting);
    }
}

/// The settings read is not refused by a cap far below what it asks about, and
/// `extremes` does not hide a cap.
#[tokio::test]
#[ignore]
async fn the_settings_are_read_under_any_profile() {
    let few = user_with("stream_five_rows", "max_result_rows = 5").await;
    let streamed = stream(few.as_ref(), "SELECT number FROM numbers(3)").await;
    assert_all(&streamed, 3);

    let extremes = user_with(
        "stream_extremes_time",
        "extremes = 1, max_execution_time = 1, timeout_overflow_mode = 'break'",
    )
    .await;
    let streamed = stream(
        extremes.as_ref(),
        "SELECT number + sleepEachRow(0.001) FROM numbers(100000) SETTINGS max_block_size = 100",
    )
    .await;
    assert_error(&streamed, "TIMEOUT_EXCEEDED");
}

#[tokio::test]
#[ignore]
async fn a_read_only_user_is_told_when_a_cap_was_reached() {
    for (name, settings, cap) in [
        (
            "stream_ro_rows",
            "readonly = 1, max_result_rows = 20000, result_overflow_mode = 'break'",
            "max_result_rows",
        ),
        (
            "stream_ro_bytes",
            "readonly = 1, max_result_bytes = 100000, result_overflow_mode = 'break'",
            "max_result_bytes",
        ),
        (
            "stream_ro_read",
            "readonly = 1, max_rows_to_read = 20000, read_overflow_mode = 'break'",
            "max_rows_to_read",
        ),
        (
            "stream_ro_time",
            // Small blocks: ClickHouse refuses to sleep for a whole default one.
            "readonly = 1, max_execution_time = 1, timeout_overflow_mode = 'break', \
             max_block_size = 100",
            "max_execution_time",
        ),
    ] {
        let provider = user_with(name, settings).await;

        let small = stream(provider.as_ref(), "SELECT number FROM numbers(100)").await;
        assert_all(&small, 100);

        let sql = if cap == "max_execution_time" {
            "SELECT number + sleepEachRow(0.001) FROM numbers(100000)"
        } else {
            NUMBERS
        };
        let cut = stream(provider.as_ref(), sql).await;
        assert_error(&cut, cap);
    }
}

/// How many rows a buffered query returned, or why it failed.
async fn buffered(
    provider: &dyn DatasourceProvider,
    sql: &str,
    limit: u32,
) -> Result<usize, String> {
    let result = provider
        .execute_query(sql, Some(limit), None, false, None)
        .await
        .unwrap();
    match result.status {
        QueryStatus::Success => Ok(result.record_batch.map_or(0, |b| b.num_rows())),
        _ => Err(result.error.unwrap_or_default()),
    }
}

#[tokio::test]
#[ignore]
async fn a_profile_limit_or_offset_does_not_shorten_a_buffered_result() {
    for (name, settings) in [
        ("buffered_limit", "limit = 500"),
        ("buffered_offset", "offset = 5"),
    ] {
        let provider = user_with(name, settings).await;

        let rows = buffered(provider.as_ref(), NUMBERS, 100_000).await;

        assert_eq!(rows, Ok(100_000), "{settings}");
    }
}

#[tokio::test]
#[ignore]
async fn a_buffered_result_a_cap_would_cut_is_an_error() {
    for (name, settings, naming) in [
        (
            "buffered_break",
            "max_result_rows = 20000, result_overflow_mode = 'break'",
            "Limit for result exceeded",
        ),
        (
            "buffered_ro_break",
            "readonly = 1, max_result_rows = 20000, result_overflow_mode = 'break'",
            "max_result_rows",
        ),
    ] {
        let provider = user_with(name, settings).await;

        let error = buffered(provider.as_ref(), NUMBERS, 100_000)
            .await
            .expect_err(settings);

        assert!(error.contains(naming), "{naming} not in: {error}");
    }
}

/// A cap that holds the same number as the limit written into the query took
/// nothing. A stream writes none, so the same cap cuts it.
#[tokio::test]
#[ignore]
async fn a_result_that_fills_the_limit_asked_for_is_complete() {
    let provider = user_with(
        "cap_at_limit",
        "readonly = 1, max_result_rows = 20000, result_overflow_mode = 'break', \
         max_block_size = 1000",
    )
    .await;

    assert_eq!(
        buffered(provider.as_ref(), NUMBERS, 20_000).await,
        Ok(20_000)
    );
    assert!(buffered(provider.as_ref(), NUMBERS, 30_000).await.is_err());

    let stream = provider
        .execute_query_stream_arrow(NUMBERS, Some(20_000), None, false, None)
        .await
        .unwrap();
    assert_error(&drain(stream, |_| Duration::ZERO).await, "max_result_rows");
}
