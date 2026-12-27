//! A result that cannot be read whole fails; it never comes back shorter.

use super::*;
use futures_util::StreamExt;
use kyomi_connect_protocol::ArrowStreamEvent;
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const STATEMENTS: &str = "/api/2.0/sql/statements";
const CHUNK_1: &str = "/api/2.0/sql/statements/st/result/chunks/1";

fn provider(server: &MockServer) -> DatabricksProvider {
    DatabricksProvider {
        client: reqwest::Client::new(),
        api_base: server.uri(),
        token: "fixture".into(),
        warehouse_id: "fixture".into(),
        catalog: None,
        schema: None,
    }
}

/// A finished statement: `total_row_count` rows announced, `result` inline.
fn statement(total_row_count: u64, result: serde_json::Value) -> serde_json::Value {
    json!({
        "statement_id": "st",
        "status": {"state": "SUCCEEDED"},
        "manifest": {
            "schema": {"columns": [{"name": "n", "type_text": "INT"}]},
            "total_row_count": total_row_count,
        },
        "result": result,
    })
}

fn first_of_two() -> serde_json::Value {
    statement(
        2,
        json!({"row_count": 1, "data_array": [["1"]], "next_chunk_index": 1}),
    )
}

async fn server(statement_body: serde_json::Value, chunk: Option<ResponseTemplate>) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(STATEMENTS))
        .respond_with(ResponseTemplate::new(200).set_body_json(statement_body))
        .mount(&server)
        .await;
    if let Some(chunk) = chunk {
        Mock::given(method("GET"))
            .and(path(CHUNK_1))
            .respond_with(chunk)
            .mount(&server)
            .await;
    }
    server
}

async fn buffered(server: &MockServer) -> QueryResult {
    provider(server)
        .execute_query("SELECT n FROM t", None, None, false, None)
        .await
        .unwrap()
}

/// Rows delivered and whether the stream ended in an error.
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
    let result = buffered(server).await;
    assert_eq!(
        result.status,
        QueryStatus::Error,
        "returned {:?} rows as a success",
        result.record_batch.map(|b| b.num_rows())
    );
    assert!(result.record_batch.is_none());
    assert!(streamed(server).await.1, "the stream completed");
}

#[tokio::test]
async fn every_chunk_is_read() {
    let chunk =
        ResponseTemplate::new(200).set_body_json(json!({"row_count": 1, "data_array": [["2"]]}));
    let server = server(first_of_two(), Some(chunk)).await;
    assert_eq!(buffered(&server).await.record_batch.unwrap().num_rows(), 2);
    assert_eq!(streamed(&server).await, (2, false));
}

#[tokio::test]
async fn chunk_with_http_error_status_and_json_body_fails() {
    let chunk = ResponseTemplate::new(500).set_body_json(json!({"message": "boom"}));
    assert_query_fails(&server(first_of_two(), Some(chunk)).await).await;
}

#[tokio::test]
async fn chunk_that_cannot_be_parsed_fails() {
    let chunk = ResponseTemplate::new(200).set_body_string("{\"data_array\": [[\"2\"");
    assert_query_fails(&server(first_of_two(), Some(chunk)).await).await;
}

#[tokio::test]
async fn chunk_row_that_is_not_a_row_fails() {
    let chunk = ResponseTemplate::new(200).set_body_json(json!({"data_array": ["2"]}));
    assert_query_fails(&server(first_of_two(), Some(chunk)).await).await;
}

#[tokio::test]
async fn chunk_without_the_rows_it_announces_fails() {
    let chunk = ResponseTemplate::new(200).set_body_json(json!({"row_count": 1}));
    assert_query_fails(&server(first_of_two(), Some(chunk)).await).await;
}

#[tokio::test]
async fn listed_chunk_without_rows_or_count_fails() {
    let chunk = ResponseTemplate::new(200).set_body_json(json!({}));
    assert_query_fails(&server(first_of_two(), Some(chunk)).await).await;
}

#[tokio::test]
async fn fewer_rows_than_the_manifest_announces_fails() {
    let body = statement(2, json!({"row_count": 1, "data_array": [["1"]]}));
    assert_query_fails(&server(body, None).await).await;
}

#[tokio::test]
async fn inline_result_without_the_rows_it_announces_fails() {
    let body = statement(1, json!({"row_count": 1}));
    assert_query_fails(&server(body, None).await).await;
}

#[tokio::test]
async fn empty_result_without_data_array_is_an_empty_success() {
    let server = server(statement(0, json!({"row_count": 0})), None).await;
    let result = buffered(&server).await;
    assert_eq!(result.status, QueryStatus::Success);
    assert_eq!(result.record_batch.unwrap().num_rows(), 0);
    assert_eq!(streamed(&server).await, (0, false));
}

/// The chunk request is never answered; the clock is moved past the timeout.
#[tokio::test]
async fn chunk_that_times_out_fails() {
    let chunk = ResponseTemplate::new(200).set_delay(Duration::from_secs(3600));
    let server = server(first_of_two(), Some(chunk)).await;
    let provider = provider(&server);
    let query = tokio::spawn(async move {
        provider
            .execute_query("SELECT n FROM t", None, None, false, None)
            .await
    });
    while !server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .any(|r| r.url.path() == CHUNK_1)
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::pause();
    tokio::time::advance(crate::DATASOURCE_TIMEOUT_QUERY + Duration::from_secs(1)).await;
    let result = query.await.unwrap().unwrap();
    assert_eq!(result.status, QueryStatus::Error);
}

#[tokio::test]
async fn listing_a_failed_query_is_an_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"message": "denied"})))
        .mount(&server)
        .await;
    let listing = provider(&server).list_catalogs().await;
    assert!(listing.error.is_some_and(|e| e.contains("denied")));
}

/// Databricks answers a query that matches nothing with the manifest's columns
/// and no `data_array`.
#[tokio::test]
async fn empty_result_keeps_its_columns() {
    let server = server(statement(0, json!({"row_count": 0})), None).await;
    crate::providers::empty_result_support::assert_empty_keeps_columns(
        &provider(&server),
        "SELECT n FROM t WHERE false",
        &["n"],
    )
    .await;
}
