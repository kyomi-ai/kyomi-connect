//! A result that cannot be read whole fails; it never comes back shorter.

use std::io::Write;

use super::*;
use flate2::{Compression, write::GzEncoder};
use futures_util::StreamExt;
use kyomi_connect_protocol::ArrowStreamEvent;
use serde_json::json;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const STATEMENTS: &str = "/api/v2/statements";

fn provider(server: &MockServer) -> SnowflakeProvider {
    SnowflakeProvider {
        client: reqwest::Client::new(),
        api_base: server.uri(),
        token: "fixture".into(),
        auth_type: AuthType::SessionOrOAuth,
        warehouse: None,
        database: None,
        schema: None,
        role: None,
    }
}

/// A finished statement whose partitions announce `row_counts`, with `data`
/// as partition 0.
fn statement(row_counts: &[u64], data: serde_json::Value) -> serde_json::Value {
    let partitions: Vec<_> = row_counts.iter().map(|n| json!({"rowCount": n})).collect();
    let mut body = json!({
        "statementHandle": "st",
        "resultSetMetaData": {
            "rowType": [{"name": "n", "type": "text"}],
            "partitionInfo": partitions,
        },
    });
    body["data"] = data;
    body
}

async fn server(
    statement_body: serde_json::Value,
    partition: Option<ResponseTemplate>,
) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(STATEMENTS))
        .respond_with(ResponseTemplate::new(200).set_body_json(statement_body))
        .mount(&server)
        .await;
    if let Some(partition) = partition {
        Mock::given(method("GET"))
            .and(path(format!("{STATEMENTS}/st")))
            .and(query_param("partition", "1"))
            .respond_with(partition)
            .mount(&server)
            .await;
    }
    server
}

fn two_partitions() -> serde_json::Value {
    statement(&[1, 1], json!([["1"]]))
}

fn second_partition() -> Vec<u8> {
    br#"{"data":[["2"]]}"#.to_vec()
}

fn gzipped(body: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

fn gzip_response(body: Vec<u8>) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("content-encoding", "gzip")
        .set_body_raw(body, "application/json")
}

async fn buffered(server: &MockServer, limit: Option<u32>) -> QueryResult {
    provider(server)
        .execute_query("SELECT n FROM t", limit, None, false, None)
        .await
        .unwrap()
}

async fn streamed(server: &MockServer) -> (u64, bool) {
    let mut stream = provider(server)
        .execute_query_stream_arrow("SELECT n FROM t", None, None, false, None)
        .await
        .unwrap();
    let (mut rows, mut completed, mut failed) = (0, false, false);
    while let Some(event) = stream.next().await {
        match event {
            Ok(ArrowStreamEvent::Complete {
                total_rows_returned,
                ..
            }) => {
                rows = total_rows_returned;
                completed = true;
            }
            Ok(_) => {}
            Err(_) => failed = true,
        }
    }
    assert!(
        completed != failed,
        "a stream ends in exactly one of the two"
    );
    (rows, failed)
}

async fn assert_query_fails(server: &MockServer) {
    let result = buffered(server, None).await;
    assert_eq!(
        result.status,
        QueryStatus::Error,
        "returned {:?} rows as a success",
        result.record_batch.map(|b| b.num_rows())
    );
    assert!(streamed(server).await.1, "the stream completed");
}

async fn assert_both_partitions(response: ResponseTemplate) {
    let server = server(two_partitions(), Some(response)).await;
    assert_eq!(
        buffered(&server, None)
            .await
            .record_batch
            .unwrap()
            .num_rows(),
        2
    );
    assert_eq!(streamed(&server).await, (2, false));
}

#[tokio::test]
async fn every_partition_is_read() {
    assert_both_partitions(
        ResponseTemplate::new(200).set_body_raw(second_partition(), "application/json"),
    )
    .await;
}

#[tokio::test]
async fn gzipped_partition_is_read() {
    assert_both_partitions(gzip_response(gzipped(&second_partition()))).await;
}

#[tokio::test]
async fn gzipped_partition_cut_short_fails() {
    let mut body = gzipped(&second_partition());
    body.truncate(body.len() - 6);
    assert_query_fails(&server(two_partitions(), Some(gzip_response(body))).await).await;
}

#[tokio::test]
async fn partition_with_http_error_status_fails() {
    let partition = ResponseTemplate::new(500).set_body_json(json!({"message": "boom"}));
    assert_query_fails(&server(two_partitions(), Some(partition)).await).await;
}

#[tokio::test]
async fn partition_without_the_rows_it_announces_fails() {
    let partition = ResponseTemplate::new(200).set_body_json(json!({}));
    assert_query_fails(&server(two_partitions(), Some(partition)).await).await;
}

#[tokio::test]
async fn first_partition_without_the_rows_it_announces_fails() {
    let mut body = statement(&[1], json!(null));
    body.as_object_mut().unwrap().remove("data");
    assert_query_fails(&server(body, None).await).await;
}

#[tokio::test]
async fn empty_partition_without_data_is_an_empty_success() {
    let mut body = statement(&[0], json!(null));
    body.as_object_mut().unwrap().remove("data");
    let server = server(body, None).await;
    let result = buffered(&server, None).await;
    assert_eq!(result.status, QueryStatus::Success);
    assert_eq!(result.record_batch.unwrap().num_rows(), 0);
    assert_eq!(streamed(&server).await, (0, false));
}

/// Snowflake reports a failed asynchronous statement as HTTP 422 with no
/// `status` field.
#[tokio::test]
async fn failed_statement_found_while_polling_fails() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(STATEMENTS))
        .respond_with(
            ResponseTemplate::new(202)
                .set_body_json(json!({"code": "333334", "statementHandle": "st"})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{STATEMENTS}/st")))
        .respond_with(
            ResponseTemplate::new(422)
                .set_body_json(json!({"code": "000904", "message": "invalid identifier"})),
        )
        .mount(&server)
        .await;
    assert_query_fails(&server).await;
}

#[tokio::test]
async fn listing_a_failed_query_is_an_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(422).set_body_json(json!({"message": "denied"})))
        .mount(&server)
        .await;
    let provider = provider(&server);
    for listing in [
        provider.list_databases().await,
        provider.list_warehouses().await,
    ] {
        assert!(listing.error.is_some_and(|e| e.contains("denied")));
    }
}

#[tokio::test]
async fn still_running_without_a_handle_to_poll_fails() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({"code": "333334"})))
        .mount(&server)
        .await;
    assert_query_fails(&server).await;
}

/// The statement carries the query's own `LIMIT`, so it holds only the rows
/// asked for: all of them are read, whatever the `limit` argument says.
#[tokio::test]
async fn a_query_with_its_own_limit_returns_every_partition() {
    let partition = ResponseTemplate::new(200).set_body_json(json!({"data": [["2"], ["3"]]}));
    let server = server(statement(&[1, 2], json!([["1"]])), Some(partition)).await;
    let result = provider(&server)
        .execute_query("SELECT n FROM t LIMIT 50000", Some(1), None, false, None)
        .await
        .unwrap();
    assert_eq!(result.record_batch.unwrap().num_rows(), 3);
}

/// Snowflake answers a query that matches nothing with `rowType` and an empty
/// `data` array.
#[tokio::test]
async fn empty_result_keeps_its_columns() {
    let server = server(statement(&[0], json!([])), None).await;
    crate::providers::empty_result_support::assert_empty_keeps_columns(
        &provider(&server),
        "SELECT n FROM t WHERE false",
        &["n"],
    )
    .await;
}

/// Snowflake takes `FOR UPDATE` only as the last clause.
#[tokio::test]
async fn the_row_limit_is_written_before_for_update() {
    for clause in ["FOR UPDATE", "FOR UPDATE NOWAIT", "FOR UPDATE WAIT 60"] {
        let server = server(
            two_partitions(),
            Some(gzip_response(gzipped(&second_partition()))),
        )
        .await;

        provider(&server)
            .execute_query(
                &format!("SELECT n FROM t {clause}"),
                None,
                None,
                false,
                None,
            )
            .await
            .unwrap();

        let sent: serde_json::Value = server.received_requests().await.unwrap()[0]
            .body_json()
            .unwrap();
        assert_eq!(
            sent["statement"],
            format!("SELECT n FROM t\nLIMIT 1000 OFFSET 0\n{clause}")
        );
    }
}
