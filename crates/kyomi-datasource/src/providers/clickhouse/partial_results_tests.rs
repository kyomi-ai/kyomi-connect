//! A response that reports an exception is an error, whatever rows it carries.

use std::time::Duration;

use super::*;
use futures_util::StreamExt;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

/// The next request on a new connection, to its end.
async fn request(listener: &tokio::net::TcpListener) -> (tokio::net::TcpStream, String) {
    let (mut connection, _) = listener.accept().await.unwrap();
    let mut received = Vec::new();
    loop {
        let mut buffer = [0; 4096];
        let read = connection.read(&mut buffer).await.unwrap();
        assert!(read > 0, "the request broke off");
        received.extend_from_slice(&buffer[..read]);
        let text = String::from_utf8_lossy(&received);
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        let length = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, value)| value.trim().parse().unwrap());
        if body.len() >= length {
            let body = body.to_string();
            return (connection, body);
        }
    }
}

/// A reader that goes before the server has answered takes the request along.
#[tokio::test]
async fn a_dropped_reader_ends_an_unanswered_query() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (asked, was_asked) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        for answer in ["UTC", "output_format_json_quote_denormals=0=0\n"] {
            let (mut connection, _) = request(&listener).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{answer}",
                answer.len()
            );
            connection.write_all(response.as_bytes()).await.unwrap();
        }
        let (mut connection, body) = request(&listener).await;
        assert_eq!(body, "SELECT quiet");
        asked.send(()).unwrap();
        // Returns once the client has closed.
        connection.read(&mut [0; 1]).await.unwrap_or(0)
    });
    let provider = ClickHouseProvider::new(
        &json!({"host": "127.0.0.1", "port": port, "database": "d"}),
        &json!({"username": "u", "password": "p"}),
    )
    .await
    .unwrap();

    let stream = provider
        .execute_query_stream_arrow("SELECT quiet", None, None, false, None)
        .await
        .unwrap();
    was_asked.await.unwrap();
    drop(stream);

    let closed = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("the connection stayed open")
        .unwrap();
    assert_eq!(closed, 0);
}
