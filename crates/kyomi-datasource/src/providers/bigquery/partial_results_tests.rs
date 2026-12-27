//! Every page of a result is read; a page that cannot be read fails the query.

use super::*;
use futures_util::StreamExt;
use kyomi_connect_protocol::ArrowStreamEvent;
use serde_json::{Value, json};
use wiremock::matchers::{method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

const QUERIES: &str = "/projects/p/queries";

async fn provider(server: &MockServer) -> BigQueryProvider {
    BigQueryProvider::new(
        &json!({"auth_mode": "enterprise_oauth", "billing_project": "p"}),
        &json!({"oauth_access_token": "fixture"}),
        None,
    )
    .await
    .unwrap()
    .with_api_bases(&server.uri(), &server.uri())
}

fn page(values: &[&str], token: Option<&str>) -> ResponseTemplate {
    let rows: Vec<Value> = values.iter().map(|v| json!({"f": [{"v": v}]})).collect();
    let mut body = json!({
        "jobComplete": true,
        "schema": {"fields": [{"name": "n", "type": "STRING"}]},
        "rows": rows,
    });
    if let Some(token) = token {
        body["pageToken"] = json!(token);
    }
    ResponseTemplate::new(200).set_body_json(body)
}

/// A server with a finished job whose first page is `first`; `later` pages are
/// looked up by their page token.
async fn server(first: ResponseTemplate, later: Vec<(&str, ResponseTemplate)>) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(QUERIES))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jobReference": {"jobId": "job"},
            "status": {"state": "DONE"},
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{QUERIES}/job")))
        .and(query_param_is_missing("pageToken"))
        .respond_with(first)
        .mount(&server)
        .await;
    for (token, response) in later {
        Mock::given(method("GET"))
            .and(path(format!("{QUERIES}/job")))
            .and(query_param("pageToken", token))
            .respond_with(response)
            .mount(&server)
            .await;
    }
    server
}

async fn buffered(server: &MockServer, limit: Option<u32>) -> QueryResult {
    provider(server)
        .await
        .execute_query("SELECT n FROM t", limit, None, false, None)
        .await
        .unwrap()
}

async fn streamed(server: &MockServer) -> (u64, bool) {
    let mut stream = provider(server)
        .await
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

async fn assert_reads_two_rows(server: &MockServer) {
    let result = buffered(server, None).await;
    assert_eq!(result.status, QueryStatus::Success, "{:?}", result.error);
    assert_eq!(result.record_batch.unwrap().num_rows(), 2);
    assert_eq!(streamed(server).await, (2, false));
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

#[tokio::test]
async fn every_page_is_read() {
    let server = server(page(&["1"], Some("a")), vec![("a", page(&["2"], None))]).await;
    assert_reads_two_rows(&server).await;
}

#[tokio::test]
async fn page_without_rows_but_a_new_token_is_followed() {
    let server = server(
        page(&[], Some("a")),
        vec![("a", page(&[], Some("b"))), ("b", page(&["1", "2"], None))],
    )
    .await;
    assert_reads_two_rows(&server).await;
}

#[tokio::test]
async fn page_without_rows_repeating_its_token_fails() {
    let server = server(page(&["1"], Some("a")), vec![("a", page(&[], Some("a")))]).await;
    assert_query_fails(&server).await;
}

#[tokio::test]
async fn failed_later_page_fails_the_query() {
    let error = ResponseTemplate::new(500).set_body_json(json!({"error": {"message": "boom"}}));
    let server = server(page(&["1"], Some("a")), vec![("a", error)]).await;
    assert_query_fails(&server).await;
}

#[tokio::test]
async fn pages_are_read_only_up_to_the_limit() {
    // The second page has no mock: asking for it would fail the query.
    let server = server(page(&["1"], Some("a")), Vec::new()).await;
    let result = buffered(&server, Some(1)).await;
    assert_eq!(result.status, QueryStatus::Success);
    assert_eq!(result.record_batch.unwrap().num_rows(), 1);
    assert!(result.has_more);
}

/// BigQuery answers a query that matches nothing with a schema and no `rows`.
#[tokio::test]
async fn empty_result_keeps_its_columns() {
    let body = json!({
        "jobComplete": true,
        "schema": {"fields": [{"name": "team", "type": "STRING"}, {"name": "n", "type": "INTEGER"}]},
        "totalRows": "0",
    });
    let server = server(ResponseTemplate::new(200).set_body_json(body), Vec::new()).await;
    crate::providers::empty_result_support::assert_empty_keeps_columns(
        &provider(&server).await,
        "SELECT team, n FROM t WHERE false",
        &["team", "n"],
    )
    .await;
}
