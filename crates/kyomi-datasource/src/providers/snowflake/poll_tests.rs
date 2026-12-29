//! A statement still running is polled on the account's host and nowhere else.

use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;

const STATEMENTS: &str = "/api/v2/statements";
const RUNNING: &str = "333334";

fn provider(api_base: String) -> SnowflakeProvider {
    SnowflakeProvider {
        client: reqwest::Client::new(),
        api_base,
        token: "fixture".into(),
        auth_type: AuthType::SessionOrOAuth,
        warehouse: None,
        database: None,
        schema: None,
        role: None,
    }
}

/// A server whose statements answer as still running, with `running` beside the
/// code, and finish on the first poll.
async fn account(running: Value) -> MockServer {
    let server = MockServer::start().await;
    let mut body = running;
    body["code"] = json!(RUNNING);
    Mock::given(method("POST"))
        .and(path(STATEMENTS))
        .respond_with(ResponseTemplate::new(202).set_body_json(body))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{STATEMENTS}/st")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": [["1"]]})))
        .mount(&server)
        .await;
    server
}

async fn finished(server: &MockServer) -> Value {
    provider(server.uri())
        .submit_statement("SELECT 1")
        .await
        .expect("the statement finishes")
}

#[tokio::test]
async fn a_long_statement_is_polled_by_its_handle() {
    let elsewhere = MockServer::start().await;
    let server = account(json!({
        "statementHandle": "st",
        "statementStatusUrl": format!("{}{STATEMENTS}/st", elsewhere.uri()),
    }))
    .await;

    assert_eq!(finished(&server).await["data"], json!([["1"]]));
    assert!(elsewhere.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_status_path_without_a_handle_is_polled_on_the_account() {
    let server = account(json!({"statementStatusUrl": format!("{STATEMENTS}/st")})).await;
    assert_eq!(finished(&server).await["data"], json!([["1"]]));
}

#[tokio::test]
async fn a_status_url_on_another_host_or_port_gets_no_request() {
    let elsewhere = MockServer::start().await;
    let other_port = elsewhere.uri();
    let other_host = other_port.replace("127.0.0.1", "localhost");
    let protocol_relative = other_port.replace("http:", "");

    for target in [other_port, other_host, protocol_relative] {
        let server = account(json!({
            "statementStatusUrl": format!("{target}{STATEMENTS}/st"),
        }))
        .await;
        let error = provider(server.uri())
            .submit_statement("SELECT 1")
            .await
            .expect_err("another address was followed");
        assert!(
            error.to_string().contains("not on the account's host"),
            "{error}"
        );
    }
    assert!(elsewhere.received_requests().await.unwrap().is_empty());
}

#[test]
fn only_the_accounts_own_https_origin_is_a_status_address() {
    const ACCOUNT: &str = "https://myorg-myaccount.snowflakecomputing.com";
    for accepted in [
        "/api/v2/statements/st",
        "https://myorg-myaccount.snowflakecomputing.com/api/v2/statements/st",
        "https://myorg-myaccount.snowflakecomputing.com:443/api/v2/statements/st",
    ] {
        status_url_on_account(ACCOUNT, accepted).expect(accepted);
    }
    for refused in [
        "http://myorg-myaccount.snowflakecomputing.com/api/v2/statements/st",
        "https://myorg-myaccount.snowflakecomputing.com:8443/api/v2/statements/st",
        "https://other.snowflakecomputing.com/api/v2/statements/st",
        "//example.com/api/v2/statements/st",
        "ftp://myorg-myaccount.snowflakecomputing.com/st",
    ] {
        status_url_on_account(ACCOUNT, refused).expect_err(refused);
    }
}
