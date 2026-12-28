//! A response that reports an exception is an error, whatever rows it carries.

use super::*;
use futures_util::StreamExt;
use serde_json::json;
use wiremock::matchers::{body_string_contains, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// ClickHouse with `http_write_exception_in_output_format=1` ends a failed
/// query with valid JSON: the rows sent so far and an `exception`.
#[tokio::test]
async fn exception_in_the_response_body_fails() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains("timezone"))
        .respond_with(ResponseTemplate::new(200).set_body_string("UTC"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("FROM system.settings"))
        .and(body_string_contains("http_send_timeout"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("output_format_json_quote_denormals=0=0\n"),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "meta": [{"name": "n", "type": "String"}],
            "data": [["1"]],
            "exception": "Code: 395. DB::Exception: boom",
        })))
        .mount(&server)
        .await;
    let url = reqwest::Url::parse(&server.uri()).unwrap();
    let provider = ClickHouseProvider::new(
        &json!({"host": url.host_str().unwrap(), "port": url.port().unwrap(), "database": "d"}),
        &json!({"username": "u", "password": "p"}),
    )
    .await
    .unwrap();

    let result = provider
        .execute_query("SELECT n FROM t", None, None, false, None)
        .await
        .unwrap();
    assert_eq!(result.status, QueryStatus::Error);

    let mut stream = provider
        .execute_query_stream_arrow("SELECT n FROM t", None, None, false, None)
        .await
        .unwrap();
    let mut failed = false;
    while let Some(event) = stream.next().await {
        if let Err(e) = &event {
            assert!(e.to_string().contains("boom"), "{e}");
        }
        assert!(
            !matches!(
                event,
                Ok(kyomi_connect_protocol::ArrowStreamEvent::Complete { .. })
            ),
            "the stream completed"
        );
        failed |= event.is_err();
    }
    assert!(failed);
}

#[tokio::test]
async fn listing_a_failed_query_is_an_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500).set_body_string("denied"))
        .mount(&server)
        .await;
    let url = reqwest::Url::parse(&server.uri()).unwrap();
    let provider = ClickHouseProvider::new(
        &json!({"host": url.host_str().unwrap(), "port": url.port().unwrap(), "database": "d"}),
        &json!({"username": "u", "password": "p"}),
    )
    .await
    .unwrap();
    let listing = provider.list_databases().await;
    assert!(listing.error.is_some_and(|e| e.contains("denied")));
}

/// ClickHouse answers a query that matches nothing with `meta` and no data.
#[tokio::test]
async fn empty_result_keeps_its_columns() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains("timezone"))
        .respond_with(ResponseTemplate::new(200).set_body_string("UTC"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("http_send_timeout"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("output_format_json_quote_denormals=0=0\n"),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("system.settings"))
        .respond_with(ResponseTemplate::new(200).set_body_string("0"))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        // As text: ClickHouse writes `meta` before the rows, and `json!` would
        // sort the two the other way.
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"meta": [{"name": "team", "type": "String"}, {"name": "n", "type": "UInt64"}],
                "data": [], "rows": 0}"#,
        ))
        .mount(&server)
        .await;
    let url = reqwest::Url::parse(&server.uri()).unwrap();
    let provider = ClickHouseProvider::new(
        &json!({"host": url.host_str().unwrap(), "port": url.port().unwrap(), "database": "d"}),
        &json!({"username": "u", "password": "p"}),
    )
    .await
    .unwrap();
    crate::providers::empty_result_support::assert_empty_keeps_columns(
        &provider,
        "SELECT team, n FROM t WHERE 0",
        &["team", "n"],
    )
    .await;
}
