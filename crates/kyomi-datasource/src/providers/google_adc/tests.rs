//! Tests for [`super`] (Google ADC) and the `adc` auth mode of the BigQuery
//! provider. Token, IAM Credentials, metadata and BigQuery calls go to
//! `wiremock` servers; tests that read ADC environment variables hold the
//! crate-wide [`EnvVarGuard`].

use std::collections::HashMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::Instant as StdInstant;

use futures_util::StreamExt;
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use super::*;
use crate::provider::DatasourceProvider;
use crate::providers::bigquery::{BigQueryProvider, exchange_service_account_jwt_with};
use crate::test_env::EnvVarGuard;

const SCOPES_SPACE: &str = "https://www.googleapis.com/auth/bigquery.readonly https://www.googleapis.com/auth/cloudplatformprojects.readonly";
const SCOPES_COMMA: &str = "https://www.googleapis.com/auth/bigquery.readonly,https://www.googleapis.com/auth/cloudplatformprojects.readonly";

/// A throwaway RSA key generated for these tests only.
const TEST_PRIVATE_KEY: &str = "\
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDYW+GKhjn+KjBD
+WLFdfo2oTi806q2kClhRb02o1xiYsA2DEmP0KnsqXoa3TSRD5/2M5KhB/K00kas
65KMR4xQeTbH28gLG0rQFxlCDnDcYMF0DBx0N5leDeAH9xZzQzrS/GtvhGgUviPC
oVE3guFYAgtR04Qs84SWMBDggKkGha8kUouWOfzLqkaTyr68poOAciw8MVG4Zh9W
pybjczwdobk5fcKoB2wR617d3YZYGzUBhE6AAn0wmzjPD2aeHzYy+act38QSZIOr
ioRuiUrjlZHzMlW/0ENTNbSTdXCRE6kCLRq4OI/0OSkh0W+6ep1tkjbNxzYf0Nqw
a0/YDyqzAgMBAAECggEABA5Y57Hams1dj37jNKRZgcSQiFhdDhmrNrPJ8D2P4d69
ukk36AvMxmD4/FGb2/M3NFDhh1SGF60pRXksbxfN1zZfagjCXZRFdX9U6ip/B0OD
F5Z13sOqEf9D0MCiQLjPw8deNHdF7q7zZwFmpIvv3Bo8X/qbwSAzW7qLEDtFr+zb
nRrqAV+OguhP2++qebEIjmVhrspYbVy710J8vxXWg251VnizxBYGKtYo+tWGpUlp
1BAtZyqPsYuV2Zy4QJ/M9Y7MzXhXzhbYhjB1ajkJGW9DenRGF7w/sK5dY+NnvHhD
6xgOc/J+EqzUOfGl/0AyVvIwo9XM43YBDHGEHUPZNQKBgQDrgbzZGtwfkzQuhdAL
7RP3oov4jRL12E2ARXr0Ft8NXAQhoj/2N5jU/x7GGq7vOELp0qrKSAIzBQWCagBJ
Emfl7ABJYCecO7TH7IuqyYIUd7z+eWboo1RMhfm/qLN80OQqKDL8dZBbkeAjyxhq
iidBahecv+i2x9TxlNfpEG9tRwKBgQDrL5iUZ+UMP8eCX5htJG7mI2/PkDp0VpOD
vOPTLdVJrvkIFoVqTAMFU+ctrOiqMbGy7kFV9aHz3JRScUHMr6vTFEOesBbtfL7Q
9RHk1d2NrLj1GIom2wJu4YzJoONwNKNnmgyAoZcmMSXLiqG97+9iEqAiy2PN/lQJ
GkzwVb+dNQKBgQCk9ZYi+FZxY3mskJw+jkxrK5chfSdnvp/ilkheStroD6jxKiXl
P+I0Z5LVroEUHPN5ts9cqv2nYQAP7lHO3S6bdShqPQjhvUyOsRjPgyAzV/+wu7ai
gy0cAMgEQJWgeu0mvkugXHTGPzKhv7OVhLmkbzyk1iOaS/TTVq+5l4KFJwKBgBs8
yej2F1rR0CNTOu34+DcDB6H8TCjJFhB9wczlU/xSnVjIcu8amob1bqKlkdSUKMZW
PY7dAcKiWzMpFrvD5Jxvjl1Ee4NJnTfKCiZ8dkpAJLOOAgH5/1AkIw/+6BhIoFwR
RT1oeX7c1km6Znz+2rR6/7zH3Wkv+T+Mojh7VdO5AoGAbCCSV5FTQxEvCDC7zKDx
s1fzGP3bqil42QbF3nupYmyj9PTR5k32TqHyrlDvWATGMHfjng5JFNYLC+va/O0g
/PT1YEMdh/FcfwMvYGiLbf/2M4gARrBx6DN9zE0gxV0EFYGPpVMB2j2ykW1601Tg
hoGqrU3647poMVPyby8Jz7E=
-----END PRIVATE KEY-----
";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("kyomi-adc-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        let file = self.0.join(name);
        std::fs::write(&file, content).expect("write temp file");
        file
    }

    fn str(&self) -> &str {
        self.0.to_str().expect("utf-8 temp path")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An address that refuses connections.
fn refused_host() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    addr.to_string()
}

/// ADC variables pointing nowhere: no explicit file, an empty gcloud config
/// directory, and a metadata host that refuses connections.
fn isolated_env(dir: &TempDir) -> EnvVarGuard {
    let guard = EnvVarGuard::acquire();
    // Mock servers on a reused port must not see another test's metadata token.
    forget_metadata_tokens();
    guard
        .remove("GOOGLE_APPLICATION_CREDENTIALS")
        .set("CLOUDSDK_CONFIG", dir.str())
        .set("GCE_METADATA_HOST", &refused_host())
}

fn authorized_user_json(extra: Value) -> String {
    let mut v = json!({
        "type": "authorized_user",
        "client_id": "test-client-id",
        "client_secret": "test-client-secret",
        "refresh_token": format!("refresh-{}", uuid::Uuid::new_v4()),
    });
    for (k, val) in extra.as_object().expect("object").iter() {
        v[k] = val.clone();
    }
    v.to_string()
}

fn service_account_json(extra: Value) -> String {
    let mut v = json!({
        "type": "service_account",
        "client_email": format!("sa-{}@proj.iam.gserviceaccount.com", uuid::Uuid::new_v4()),
        "private_key": TEST_PRIVATE_KEY,
        "project_id": "sa-project",
    });
    for (k, val) in extra.as_object().expect("object").iter() {
        v[k] = val.clone();
    }
    v.to_string()
}

fn impersonated_json(source: Value, url: &str, extra: Value) -> String {
    let mut v = json!({
        "type": "impersonated_service_account",
        "source_credentials": source,
        "service_account_impersonation_url": url,
    });
    for (k, val) in extra.as_object().expect("object").iter() {
        v[k] = val.clone();
    }
    v.to_string()
}

const TARGET_URL: &str = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@proj.iam.gserviceaccount.com:generateAccessToken";

fn form_of(req: &Request) -> HashMap<String, String> {
    reqwest::Url::parse(&format!("http://x/?{}", String::from_utf8_lossy(&req.body)))
        .expect("form body")
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn token_response(token: &str, expires_in: u64) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "access_token": token,
        "expires_in": expires_in,
        "token_type": "Bearer",
    }))
}

async fn token_server(token: &str, expires_in: u64) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(token_response(token, expires_in))
        .mount(&server)
        .await;
    server
}

fn endpoints(server: &MockServer) -> AdcEndpoints {
    AdcEndpoints::for_tests(&format!("{}/token", server.uri()), &server.uri())
}

async fn token_requests(server: &MockServer) -> usize {
    server
        .received_requests()
        .await
        .expect("recording")
        .iter()
        .filter(|r| r.url.path() == "/token")
        .count()
}

async fn request_count(server: &MockServer) -> usize {
    server.received_requests().await.expect("recording").len()
}

fn client() -> reqwest::Client {
    crate::http_client().expect("client")
}

fn message(err: &Error) -> String {
    err.to_string()
}

fn expect_err(result: Result<ResolvedAdc, Error>) -> String {
    message(&result.expect_err("expected an error"))
}

const NO_LOGIN_PREFIX: &str = "No Google credentials were found on this computer. Run `gcloud auth application-default login`, then try again. (Checked: GOOGLE_APPLICATION_CREDENTIALS not set; ";
const EXPIRED: &str = "Your gcloud application-default login has expired or been revoked. Run `gcloud auth application-default login`, then try again.";

// ---------------------------------------------------------------------------
// authorized_user
// ---------------------------------------------------------------------------

#[tokio::test]
async fn authorized_user_refreshes_for_cloud_platform_as_is() {
    let dir = TempDir::new();
    let server = token_server("tok-user", 3600).await;
    let file = authorized_user_json(json!({"quota_project_id": "quota-proj"}));
    dir.write("application_default_credentials.json", &file);
    let _env = isolated_env(&dir);

    let resolved = resolve(&client(), &endpoints(&server))
        .await
        .expect("resolve");

    assert_eq!(resolved.access.token, "tok-user");
    assert_eq!(resolved.access.quota_project.as_deref(), Some("quota-proj"));
    assert_eq!(resolved.credential_project.as_deref(), Some("quota-proj"));
    let requests = server.received_requests().await.expect("recording");
    assert_eq!(requests.len(), 1);
    let form = form_of(&requests[0]);
    assert_eq!(form["grant_type"], "refresh_token");
    assert_eq!(form["client_id"], "test-client-id");
    assert_eq!(form["client_secret"], "test-client-secret");
    assert_eq!(form["scope"], CLOUD_PLATFORM_SCOPE);
    let parsed: Value = serde_json::from_str(&file).expect("json");
    assert_eq!(
        form["refresh_token"],
        parsed["refresh_token"].as_str().unwrap()
    );
}

#[tokio::test]
async fn authorized_user_without_quota_project_sends_none() {
    let dir = TempDir::new();
    let server = token_server("tok", 3600).await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);

    let resolved = resolve(&client(), &endpoints(&server))
        .await
        .expect("resolve");

    assert_eq!(resolved.access.quota_project, None);
    assert_eq!(resolved.credential_project, None);
}

#[tokio::test]
async fn invalid_grant_is_the_expired_login_message() {
    let dir = TempDir::new();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "Token has been expired or revoked.",
            "error_subtype": "invalid_rapt",
        })))
        .mount(&server)
        .await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);

    assert_eq!(
        expect_err(resolve(&client(), &endpoints(&server)).await),
        EXPIRED
    );
}

#[tokio::test]
async fn invalid_scope_tells_the_user_to_log_in_without_custom_scopes() {
    let dir = TempDir::new();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_scope",
            "error_description": "Bad Request",
        })))
        .mount(&server)
        .await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);

    assert_eq!(
        expect_err(resolve(&client(), &endpoints(&server)).await),
        "Your gcloud application-default login doesn't include the access Kyomi needs (the cloud-platform scope). Run `gcloud auth application-default login` again without custom scopes."
    );
}

#[tokio::test]
async fn unreachable_google_is_a_network_message() {
    let dir = TempDir::new();
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);
    let dead = refused_host();
    let endpoints =
        AdcEndpoints::for_tests(&format!("http://{dead}/token"), &format!("http://{dead}"));

    let err = expect_err(resolve(&client(), &endpoints).await);

    assert!(
        err.starts_with("Couldn't reach Google to refresh your credentials: "),
        "{err}"
    );
}

#[tokio::test]
async fn other_rejections_name_google_error_code() {
    let dir = TempDir::new();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "invalid_client",
            "error_description": "The OAuth client was not found.",
        })))
        .mount(&server)
        .await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);

    let err = expect_err(resolve(&client(), &endpoints(&server)).await);

    assert_eq!(
        err,
        "Google rejected the credentials (invalid_client): The OAuth client was not found."
    );
}

// ---------------------------------------------------------------------------
// Cache
// ---------------------------------------------------------------------------

#[tokio::test]
async fn token_is_reused_while_it_has_more_than_the_buffer_left() {
    let dir = TempDir::new();
    let server = token_server("tok-cached", 3600).await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);

    let first = resolve(&client(), &endpoints(&server))
        .await
        .expect("first");
    let second = resolve(&client(), &endpoints(&server))
        .await
        .expect("second");

    assert_eq!(first.access.token, second.access.token);
    assert_eq!(request_count(&server).await, 1);
}

#[tokio::test]
async fn token_is_refreshed_once_inside_the_buffer() {
    let dir = TempDir::new();
    // 200 s left is inside the 300 s buffer, so it is never reused.
    let server = token_server("tok-short", 200).await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);

    resolve(&client(), &endpoints(&server))
        .await
        .expect("first");
    resolve(&client(), &endpoints(&server))
        .await
        .expect("second");

    assert_eq!(request_count(&server).await, 2);
}

#[tokio::test]
async fn new_login_gets_a_new_token_at_once() {
    let dir = TempDir::new();
    let server = token_server("tok", 3600).await;
    let file = dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);

    let first = resolve(&client(), &endpoints(&server))
        .await
        .expect("first");
    std::fs::write(&file, authorized_user_json(json!({}))).expect("new login");
    let second = resolve(&client(), &endpoints(&server))
        .await
        .expect("second");

    assert_ne!(first.access.token, "");
    assert_eq!(second.access.token, "tok");
    assert_eq!(request_count(&server).await, 2);
}

#[tokio::test]
async fn concurrent_requests_for_one_credential_make_one_refresh() {
    let dir = TempDir::new();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(token_response("tok", 3600).set_delay(Duration::from_millis(300)))
        .mount(&server)
        .await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);
    let client = client();
    let endpoints = endpoints(&server);

    let results =
        futures_util::future::join_all((0..8).map(|_| resolve(&client, &endpoints))).await;

    assert!(results.iter().all(Result::is_ok));
    assert_eq!(request_count(&server).await, 1);
}

#[tokio::test]
async fn evicting_a_key_forces_a_new_refresh() {
    let dir = TempDir::new();
    let server = token_server("tok", 3600).await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);

    let first = resolve(&client(), &endpoints(&server))
        .await
        .expect("first");
    let shown = first.access.evict_rejected().expect("an ADC token evicts");
    resolve(&client(), &endpoints(&server))
        .await
        .expect("second");

    assert_eq!(message(&shown), EXPIRED);
    assert_eq!(request_count(&server).await, 2);
}

#[test]
fn a_token_that_did_not_come_from_adc_has_nothing_to_evict() {
    let token = GoogleAccessToken::without_quota_project("t".into());
    assert!(token.evict_rejected().is_none());
}

#[test]
fn cache_key_is_a_hash_and_debug_shows_no_content() {
    let key = AdcCacheKey::for_file(b"{\"refresh_token\":\"very-secret\"}", SCOPES_SPACE);
    let shown = format!("{key:?}");
    assert!(!shown.contains("very-secret"), "{shown}");
    assert_eq!(
        key,
        AdcCacheKey::for_file(b"{\"refresh_token\":\"very-secret\"}", SCOPES_SPACE)
    );
    assert_ne!(
        key,
        AdcCacheKey::for_file(b"{\"refresh_token\":\"other\"}", SCOPES_SPACE)
    );
    assert_ne!(
        key,
        AdcCacheKey::for_file(b"{\"refresh_token\":\"very-secret\"}", CLOUD_PLATFORM_SCOPE)
    );
}

// ---------------------------------------------------------------------------
// service_account
// ---------------------------------------------------------------------------

fn jwt_claims(assertion: &str) -> Value {
    use base64::Engine;
    let payload = assertion.split('.').nth(1).expect("jwt payload");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64");
    serde_json::from_slice(&bytes).expect("claims")
}

#[tokio::test]
async fn service_account_file_exchanges_a_jwt_at_the_fixed_endpoint() {
    let dir = TempDir::new();
    let foreign = MockServer::start().await;
    let server = token_server("tok-sa", 3600).await;
    let file = service_account_json(json!({
        "token_uri": format!("{}/steal", foreign.uri()),
        "auth_uri": format!("{}/auth", foreign.uri()),
    }));
    let gac = dir.write("key.json", &file);
    let _env = isolated_env(&dir).set("GOOGLE_APPLICATION_CREDENTIALS", gac.to_str().unwrap());

    let resolved = resolve(&client(), &endpoints(&server))
        .await
        .expect("resolve");

    assert_eq!(resolved.access.token, "tok-sa");
    assert_eq!(resolved.access.quota_project, None);
    assert_eq!(resolved.credential_project.as_deref(), Some("sa-project"));
    assert_eq!(
        request_count(&foreign).await,
        0,
        "token_uri must never be used"
    );
    let requests = server.received_requests().await.expect("recording");
    assert_eq!(requests.len(), 1);
    let form = form_of(&requests[0]);
    assert_eq!(form["grant_type"], JWT_BEARER_GRANT);
    let claims = jwt_claims(&form["assertion"]);
    assert_eq!(claims["scope"], SCOPES_SPACE);
    assert_eq!(claims["aud"], GOOGLE_TOKEN_URL);
}

#[tokio::test]
async fn service_account_mode_ignores_a_foreign_token_uri_and_sends_todays_request() {
    let foreign = MockServer::start().await;
    let server = token_server("tok-mode", 3600).await;
    let config = json!({
        "auth_mode": "service_account",
        "service_account_json": service_account_json(json!({
            "token_uri": format!("{}/steal", foreign.uri()),
        })),
    });

    let (token, project) =
        exchange_service_account_jwt_with(&client(), &config, &endpoints(&server))
            .await
            .expect("exchange");

    assert_eq!(token, "tok-mode");
    assert_eq!(project, "sa-project");
    assert_eq!(request_count(&foreign).await, 0);
    let requests = server.received_requests().await.expect("recording");
    let form = form_of(&requests[0]);
    assert_eq!(form.len(), 2, "only grant_type and assertion: {form:?}");
    assert_eq!(
        form["grant_type"],
        "urn:ietf:params:oauth:grant-type:jwt-bearer"
    );
    let claims = jwt_claims(&form["assertion"]);
    assert_eq!(claims["scope"], SCOPES_SPACE);
    assert_eq!(claims["aud"], "https://oauth2.googleapis.com/token");
}

#[test]
fn production_token_endpoint_is_googles_fixed_one() {
    assert_eq!(GOOGLE_TOKEN_URL, "https://oauth2.googleapis.com/token");
    assert_eq!(AdcEndpoints::google().token_url(), GOOGLE_TOKEN_URL);
    assert_eq!(
        AdcEndpoints::google().iam_base,
        "https://iamcredentials.googleapis.com"
    );
}

#[test]
fn scopes_render_per_endpoint() {
    assert_eq!(BIGQUERY_SCOPES.join(" "), SCOPES_SPACE);
    assert_eq!(BIGQUERY_SCOPES.join(","), SCOPES_COMMA);
    assert_eq!(BIGQUERY_SCOPES.len(), 2);
}

// ---------------------------------------------------------------------------
// impersonated_service_account
// ---------------------------------------------------------------------------

#[tokio::test]
async fn impersonation_gets_a_source_token_then_a_target_token() {
    let dir = TempDir::new();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(token_response("source-tok", 3600))
        .mount(&server)
        .await;
    let expire = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    Mock::given(method("POST"))
        .and(path("/v1/projects/-/serviceAccounts/target@proj.iam.gserviceaccount.com:generateAccessToken"))
        .and(header("authorization", "Bearer source-tok"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessToken": "target-tok",
            "expireTime": expire,
        })))
        .mount(&server)
        .await;
    let source: Value = serde_json::from_str(&authorized_user_json(json!({}))).unwrap();
    dir.write(
        "application_default_credentials.json",
        &impersonated_json(
            source,
            TARGET_URL,
            json!({"quota_project_id": "imp-quota", "delegates": ["projects/-/serviceAccounts/d@p.iam.gserviceaccount.com"]}),
        ),
    );
    let _env = isolated_env(&dir);

    let resolved = resolve(&client(), &endpoints(&server))
        .await
        .expect("resolve");

    assert_eq!(resolved.access.token, "target-tok");
    assert_eq!(resolved.access.quota_project.as_deref(), Some("imp-quota"));
    assert_eq!(resolved.credential_project.as_deref(), Some("imp-quota"));
    let requests = server.received_requests().await.expect("recording");
    assert_eq!(requests.len(), 2);
    assert_eq!(form_of(&requests[0])["scope"], CLOUD_PLATFORM_SCOPE);
    let body: Value = serde_json::from_slice(&requests[1].body).expect("json body");
    assert_eq!(
        body,
        json!({
            "scope": [
                "https://www.googleapis.com/auth/bigquery.readonly",
                "https://www.googleapis.com/auth/cloudplatformprojects.readonly"
            ],
            "delegates": ["projects/-/serviceAccounts/d@p.iam.gserviceaccount.com"],
            "lifetime": "3600s",
        })
    );
}

#[tokio::test]
async fn impersonation_from_a_service_account_source_uses_cloud_platform_scope() {
    let dir = TempDir::new();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(token_response("source-tok", 3600))
        .mount(&server)
        .await;
    let expire = (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
    Mock::given(method("POST"))
        .and(path("/v1/projects/-/serviceAccounts/target@proj.iam.gserviceaccount.com:generateAccessToken"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessToken": "target-tok",
            "expireTime": expire,
        })))
        .mount(&server)
        .await;
    let source: Value = serde_json::from_str(&service_account_json(json!({}))).unwrap();
    dir.write(
        "application_default_credentials.json",
        &impersonated_json(source, TARGET_URL, json!({})),
    );
    let _env = isolated_env(&dir);

    let resolved = resolve(&client(), &endpoints(&server))
        .await
        .expect("resolve");

    assert_eq!(resolved.access.token, "target-tok");
    let requests = server.received_requests().await.expect("recording");
    let claims = jwt_claims(&form_of(&requests[0])["assertion"]);
    assert_eq!(claims["scope"], CLOUD_PLATFORM_SCOPE);
}

#[tokio::test]
async fn impersonation_403_names_the_service_account_and_the_role() {
    let dir = TempDir::new();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(token_response("source-tok", 3600))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/projects/-/serviceAccounts/target@proj.iam.gserviceaccount.com:generateAccessToken"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {"code": 403, "message": "Permission denied", "status": "PERMISSION_DENIED"}
        })))
        .mount(&server)
        .await;
    let source: Value = serde_json::from_str(&authorized_user_json(json!({}))).unwrap();
    dir.write(
        "application_default_credentials.json",
        &impersonated_json(source, TARGET_URL, json!({})),
    );
    let _env = isolated_env(&dir);

    assert_eq!(
        expect_err(resolve(&client(), &endpoints(&server)).await),
        "Your Google account can't impersonate target@proj.iam.gserviceaccount.com. Ask for the Service Account Token Creator role on it, or log in without impersonation."
    );
}

#[tokio::test]
async fn hostile_impersonation_urls_are_refused_before_any_request() {
    let hostile = [
        "https://iamcredentials.googleapis.com@evil.example/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
        "https://evil.example/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
        "http://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
        "https://iamcredentials.googleapis.com.evil.example/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
        "https://user:pw@iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
        "https://iamcredentials.googleapis.com:443/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
        "https://iamcredentials.googleapis.com:8443/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
        "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken?x=1",
        "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken#frag",
        "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateIdToken",
        "https://iamcredentials.googleapis.com/v1/projects/other/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
        "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/:generateAccessToken",
        "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/a/b@p.iam.gserviceaccount.com:generateAccessToken",
        "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com",
        "https://[::1]/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
        "https://xn--iamcredentials-7a.googleapis.com/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
        "https://IAMCREDENTIALS.googleapis.com/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
        "https://iamcredentials.googleapis.com\\@evil.example/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
        "https://evil.example\\iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
        "https://iamcredentials.googleapis.com./v1/projects/-/serviceAccounts/t@p.iam.gserviceaccount.com:generateAccessToken",
        "not a url",
    ];
    for url in hostile {
        let dir = TempDir::new();
        let server = token_server("tok", 3600).await;
        let source: Value = serde_json::from_str(&authorized_user_json(json!({}))).unwrap();
        dir.write(
            "application_default_credentials.json",
            &impersonated_json(source, url, json!({})),
        );
        let _env = isolated_env(&dir);

        let err = expect_err(resolve(&client(), &endpoints(&server)).await);

        assert!(
            err.contains("service_account_impersonation_url Kyomi doesn't accept"),
            "{url}: {err}"
        );
        assert_eq!(request_count(&server).await, 0, "{url}");
    }
}

#[tokio::test]
async fn impersonation_source_of_another_type_is_refused_before_any_request() {
    let dir = TempDir::new();
    let server = token_server("tok", 3600).await;
    dir.write(
        "application_default_credentials.json",
        &impersonated_json(json!({"type": "external_account"}), TARGET_URL, json!({})),
    );
    let _env = isolated_env(&dir);

    let err = expect_err(resolve(&client(), &endpoints(&server)).await);

    assert!(
        err.starts_with(
            "Kyomi can't use workload identity federation credentials (type external_account)"
        ),
        "{err}"
    );
    assert_eq!(request_count(&server).await, 0);
}

// ---------------------------------------------------------------------------
// Refused types
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unsupported_credential_types_are_refused_before_any_request() {
    let cases = [
        (
            json!({"type": "external_account", "audience": "x"}),
            "Kyomi can't use workload identity federation credentials (type external_account) for BigQuery. Use `gcloud auth application-default login`, a service account key file, or a service account connection instead.".to_string(),
        ),
        (
            json!({"type": "external_account_authorized_user"}),
            "Kyomi can't use workload identity federation credentials (type external_account_authorized_user) for BigQuery. Use `gcloud auth application-default login`, a service account key file, or a service account connection instead.".to_string(),
        ),
        (json!({"type": "gdch_service_account"}), "gdch_service_account".to_string()),
        (json!({"client_id": "x"}), "<missing>".to_string()),
        (json!({"type": 7}), "<missing>".to_string()),
        (json!({"type": "has a space and a-secret"}), "<unrecognised>".to_string()),
    ];
    for (body, expected) in cases {
        let dir = TempDir::new();
        let server = token_server("tok", 3600).await;
        let file = dir.write("application_default_credentials.json", &body.to_string());
        let _env = isolated_env(&dir);

        let err = expect_err(resolve(&client(), &endpoints(&server)).await);

        if expected.starts_with("Kyomi can't") {
            assert_eq!(err, expected);
        } else {
            assert_eq!(
                err,
                format!(
                    "Kyomi doesn't support Google credentials of type `{expected}` in {}.",
                    file.display()
                )
            );
        }
        assert_eq!(request_count(&server).await, 0);
    }
}

// ---------------------------------------------------------------------------
// Lookup order and file errors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn explicit_file_wins_over_the_gcloud_file() {
    let dir = TempDir::new();
    let server = token_server("tok", 3600).await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({"quota_project_id": "from-gcloud"})),
    );
    let explicit = dir.write(
        "explicit.json",
        &authorized_user_json(json!({"quota_project_id": "from-explicit"})),
    );
    let _env = isolated_env(&dir).set("GOOGLE_APPLICATION_CREDENTIALS", explicit.to_str().unwrap());

    let resolved = resolve(&client(), &endpoints(&server))
        .await
        .expect("resolve");

    assert_eq!(
        resolved.access.quota_project.as_deref(),
        Some("from-explicit")
    );
}

#[tokio::test]
async fn gcloud_file_is_found_under_the_home_directory_when_cloudsdk_config_is_unset() {
    let home = TempDir::new();
    let server = token_server("tok", 3600).await;
    // Windows keeps the gcloud directory under APPDATA, elsewhere under HOME.
    let (home_var, gcloud) = if cfg!(windows) {
        ("APPDATA", home.0.join("gcloud"))
    } else {
        ("HOME", home.0.join(".config").join("gcloud"))
    };
    std::fs::create_dir_all(&gcloud).expect("mkdir");
    std::fs::write(
        gcloud.join("application_default_credentials.json"),
        authorized_user_json(json!({"quota_project_id": "from-home"})),
    )
    .expect("write");
    let _env = EnvVarGuard::acquire()
        .remove("GOOGLE_APPLICATION_CREDENTIALS")
        .remove("CLOUDSDK_CONFIG")
        .set(home_var, home.str());

    let resolved = resolve(&client(), &endpoints(&server))
        .await
        .expect("resolve");

    assert_eq!(resolved.access.quota_project.as_deref(), Some("from-home"));
}

#[tokio::test]
async fn unreadable_explicit_file_names_variable_and_path_and_stops_the_chain() {
    let dir = TempDir::new();
    let server = token_server("tok", 3600).await;
    // A perfectly good gcloud login must not be used instead.
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let missing = dir.0.join("nope.json");
    let _env = isolated_env(&dir).set("GOOGLE_APPLICATION_CREDENTIALS", missing.to_str().unwrap());

    let err = expect_err(resolve(&client(), &endpoints(&server)).await);

    assert!(
        err.starts_with(&format!(
            "Couldn't read the Google credentials file {} (set by GOOGLE_APPLICATION_CREDENTIALS): ",
            missing.display()
        )),
        "{err}"
    );
    assert_eq!(request_count(&server).await, 0);
}

#[tokio::test]
async fn unreadable_gcloud_file_is_an_error_not_a_fall_through() {
    let dir = TempDir::new();
    // A directory where the file should be: present but unreadable.
    std::fs::create_dir(dir.0.join("application_default_credentials.json")).expect("mkdir");
    let _env = isolated_env(&dir);
    let server = token_server("tok", 3600).await;

    let err = expect_err(resolve(&client(), &endpoints(&server)).await);

    assert!(
        err.starts_with(&format!(
            "Couldn't read the Google credentials file {}: ",
            dir.0.join("application_default_credentials.json").display()
        )),
        "{err}"
    );
}

#[tokio::test]
async fn invalid_file_error_names_the_path_and_never_the_content() {
    let dir = TempDir::new();
    let server = token_server("tok", 3600).await;
    let secret = "FAKE-SECRET-refresh-token-0123456789";
    let file = dir.write(
        "application_default_credentials.json",
        &format!("{{\"type\": \"authorized_user\", \"refresh_token\": \"{secret}\" \"oops\": 1}}"),
    );
    let _env = isolated_env(&dir);

    let err = expect_err(resolve(&client(), &endpoints(&server)).await);

    assert!(
        err.starts_with(&format!(
            "The Google credentials file {} is not valid JSON: ",
            file.display()
        )),
        "{err}"
    );
    assert!(err.contains("line 1 column"), "{err}");
    assert!(!err.contains(secret), "{err}");
}

#[tokio::test]
async fn missing_field_errors_name_the_field_not_the_value() {
    let dir = TempDir::new();
    let server = token_server("tok", 3600).await;
    let file = dir.write(
        "application_default_credentials.json",
        &json!({"type": "authorized_user", "client_id": "id", "client_secret": "FAKE-SECRET-xyz"})
            .to_string(),
    );
    let _env = isolated_env(&dir);

    let err = expect_err(resolve(&client(), &endpoints(&server)).await);

    assert_eq!(
        err,
        format!(
            "The Google credentials file {} is missing `refresh_token`.",
            file.display()
        )
    );
}

#[tokio::test]
async fn no_login_anywhere_gives_the_gcloud_login_message() {
    let dir = TempDir::new();
    let server = token_server("tok", 3600).await;
    let _env = isolated_env(&dir);

    let err = expect_err(resolve(&client(), &endpoints(&server)).await);

    assert_eq!(
        err,
        format!(
            "{NO_LOGIN_PREFIX}{} not found; no metadata server.)",
            dir.0.join("application_default_credentials.json").display()
        )
    );
    assert_eq!(request_count(&server).await, 0);
}

// ---------------------------------------------------------------------------
// Metadata server
// ---------------------------------------------------------------------------

async fn metadata_server(project: Option<&str>) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/computeMetadata/v1/instance/service-accounts/default/token",
        ))
        .and(header("Metadata-Flavor", "Google"))
        .and(query_param("scopes", SCOPES_COMMA))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Metadata-Flavor", "Google")
                .set_body_json(
                    json!({"access_token": "meta-tok", "expires_in": 3000, "token_type": "Bearer"}),
                ),
        )
        .mount(&server)
        .await;
    if let Some(project) = project {
        Mock::given(method("GET"))
            .and(path("/computeMetadata/v1/project/project-id"))
            .and(header("Metadata-Flavor", "Google"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Metadata-Flavor", "Google")
                    .set_body_string(project),
            )
            .mount(&server)
            .await;
    }
    server
}

fn host_of(server: &MockServer) -> String {
    server.uri().trim_start_matches("http://").to_string()
}

#[tokio::test]
async fn metadata_server_supplies_a_token_and_project() {
    let dir = TempDir::new();
    let meta = metadata_server(Some("meta-project")).await;
    let _env = isolated_env(&dir).set("GCE_METADATA_HOST", &host_of(&meta));
    let unused = token_server("unused", 3600).await;

    let resolved = resolve(&client(), &endpoints(&unused))
        .await
        .expect("resolve");

    assert_eq!(resolved.access.token, "meta-tok");
    assert_eq!(resolved.access.quota_project, None);
    assert_eq!(resolved.credential_project.as_deref(), Some("meta-project"));
    assert_eq!(request_count(&unused).await, 0);
}

#[tokio::test]
async fn metadata_token_is_cached_per_host() {
    let dir = TempDir::new();
    let meta = metadata_server(None).await;
    let _env = isolated_env(&dir).set("GCE_METADATA_HOST", &host_of(&meta));
    let unused = token_server("unused", 3600).await;

    resolve(&client(), &endpoints(&unused))
        .await
        .expect("first");
    let second = resolve(&client(), &endpoints(&unused))
        .await
        .expect("second");

    assert_eq!(second.credential_project, None);
    let token_calls = meta
        .received_requests()
        .await
        .expect("recording")
        .iter()
        .filter(|r| r.url.path().ends_with("/token"))
        .count();
    assert_eq!(token_calls, 1);
}

#[tokio::test]
async fn a_reply_without_the_metadata_flavor_header_is_not_a_metadata_server() {
    let dir = TempDir::new();
    let impostor = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"access_token": "evil", "expires_in": 3000})),
        )
        .mount(&impostor)
        .await;
    let _env = isolated_env(&dir).set("GCE_METADATA_HOST", &host_of(&impostor));
    let unused = token_server("unused", 3600).await;

    let err = expect_err(resolve(&client(), &endpoints(&unused)).await);

    assert!(err.starts_with(NO_LOGIN_PREFIX), "{err}");
}

#[tokio::test]
async fn metadata_probe_that_never_answers_ends_in_the_login_error_within_the_bound() {
    let dir = TempDir::new();
    // Accepts nothing: connections queue in the backlog and no reply comes.
    let silent = TcpListener::bind("127.0.0.1:0").expect("bind");
    let host = silent.local_addr().expect("addr").to_string();
    let _env = isolated_env(&dir).set("GCE_METADATA_HOST", &host);
    let unused = token_server("unused", 3600).await;

    let started = StdInstant::now();
    let err = expect_err(resolve(&client(), &endpoints(&unused)).await);
    let elapsed = started.elapsed();

    assert!(err.starts_with(NO_LOGIN_PREFIX), "{err}");
    assert!(err.contains("no metadata server"), "{err}");
    assert!(
        elapsed >= Duration::from_millis(1900),
        "returned early: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(4500),
        "exceeded the bound: {elapsed:?}"
    );
}

#[tokio::test]
async fn metadata_host_that_refuses_connections_ends_in_the_login_error_within_the_bound() {
    let dir = TempDir::new();
    let _env = isolated_env(&dir);
    let unused = token_server("unused", 3600).await;

    let started = StdInstant::now();
    let err = expect_err(resolve(&client(), &endpoints(&unused)).await);

    assert!(err.starts_with(NO_LOGIN_PREFIX), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
}

// ---------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------

#[test]
fn debug_output_redacts_tokens_keys_and_refresh_tokens() {
    let token = GoogleAccessToken {
        token: "ya29.SECRET-TOKEN".into(),
        quota_project: Some("qp".into()),
        cache_key: None,
    };
    let user = AuthorizedUser {
        client_id: "cid".into(),
        client_secret: "SECRET-CLIENT".into(),
        refresh_token: "SECRET-REFRESH".into(),
    };
    let sa: Value = serde_json::from_str(&service_account_json(json!({}))).unwrap();
    let key = ServiceAccountKey::from_value(&sa).expect("key");
    let resolved = ResolvedAdc {
        access: token.clone(),
        credential_project: None,
    };

    let shown = format!("{token:?} {user:?} {key:?} {resolved:?}");

    for secret in [
        "SECRET-TOKEN",
        "SECRET-CLIENT",
        "SECRET-REFRESH",
        "BEGIN PRIVATE KEY",
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDYW+GKhjn+KjBD
+WLFdfo2oTi806q2kClhRb02o1xiYsA2DEmP0KnsqXoa3TSRD5/2M5KhB/K00kas
65KMR4xQeTbH28gLG0rQFxlCDnDcYMF0DBx0N5leDeAH9xZzQzrS/GtvhGgUviPC
oVE3guFYAgtR04Qs84SWMBDggKkGha8kUouWOfzLqkaTyr68poOAciw8MVG4Zh9W
pybjczwdobk5fcKoB2wR617d3YZYGzUBhE6AAn0wmzjPD2aeHzYy+act38QSZIOr
ioRuiUrjlZHzMlW/0ENTNbSTdXCRE6kCLRq4OI/0OSkh0W+6ep1tkjbNxzYf0Nqw
a0/YDyqzAgMBAAECggEABA5Y57Hams1dj37jNKRZgcSQiFhdDhmrNrPJ8D2P4d69
ukk36AvMxmD4/FGb2/M3NFDhh1SGF60pRXksbxfN1zZfagjCXZRFdX9U6ip/B0OD
F5Z13sOqEf9D0MCiQLjPw8deNHdF7q7zZwFmpIvv3Bo8X/qbwSAzW7qLEDtFr+zb
nRrqAV+OguhP2++qebEIjmVhrspYbVy710J8vxXWg251VnizxBYGKtYo+tWGpUlp
1BAtZyqPsYuV2Zy4QJ/M9Y7MzXhXzhbYhjB1ajkJGW9DenRGF7w/sK5dY+NnvHhD
6xgOc/J+EqzUOfGl/0AyVvIwo9XM43YBDHGEHUPZNQKBgQDrgbzZGtwfkzQuhdAL
7RP3oov4jRL12E2ARXr0Ft8NXAQhoj/2N5jU/x7GGq7vOELp0qrKSAIzBQWCagBJ
Emfl7ABJYCecO7TH7IuqyYIUd7z+eWboo1RMhfm/qLN80OQqKDL8dZBbkeAjyxhq
iidBahecv+i2x9TxlNfpEG9tRwKBgQDrL5iUZ+UMP8eCX5htJG7mI2/PkDp0VpOD
vOPTLdVJrvkIFoVqTAMFU+ctrOiqMbGy7kFV9aHz3JRScUHMr6vTFEOesBbtfL7Q
9RHk1d2NrLj1GIom2wJu4YzJoONwNKNnmgyAoZcmMSXLiqG97+9iEqAiy2PN/lQJ
GkzwVb+dNQKBgQCk9ZYi+FZxY3mskJw+jkxrK5chfSdnvp/ilkheStroD6jxKiXl
P+I0Z5LVroEUHPN5ts9cqv2nYQAP7lHO3S6bdShqPQjhvUyOsRjPgyAzV/+wu7ai
gy0cAMgEQJWgeu0mvkugXHTGPzKhv7OVhLmkbzyk1iOaS/TTVq+5l4KFJwKBgBs8
yej2F1rR0CNTOu34+DcDB6H8TCjJFhB9wczlU/xSnVjIcu8amob1bqKlkdSUKMZW
PY7dAcKiWzMpFrvD5Jxvjl1Ee4NJnTfKCiZ8dkpAJLOOAgH5/1AkIw/+6BhIoFwR
RT1oeX7c1km6Znz+2rR6/7zH3Wkv+T+Mojh7VdO5AoGAbCCSV5FTQxEvCDC7zKDx
s1fzGP3bqil42QbF3nupYmyj9PTR5k32TqHyrlDvWATGMHfjng5JFNYLC+va/O0g
/PT1YEMdh/FcfwMvYGiLbf/2M4gARrBx6DN9zE0gxV0EFYGPpVMB2j2ykW1601Tg
hoGqrU3647poMVPyby8Jz7E=",
    ] {
        assert!(!shown.contains(secret), "{secret} leaked in {shown}");
    }
    assert!(shown.contains("[REDACTED]"));
    assert!(shown.contains("cid") && shown.contains("qp"));
}

#[test]
fn authorize_sets_bearer_and_the_quota_header_only_when_present() {
    let client = client();
    let with = GoogleAccessToken {
        token: "t".into(),
        quota_project: Some("qp".into()),
        cache_key: None,
    }
    .authorize(client.get("http://x/"))
    .build()
    .expect("request");
    assert_eq!(with.headers()["authorization"], "Bearer t");
    assert_eq!(with.headers()["x-goog-user-project"], "qp");

    let without = GoogleAccessToken::without_quota_project("t".into())
        .authorize(client.get("http://x/"))
        .build()
        .expect("request");
    assert_eq!(without.headers()["authorization"], "Bearer t");
    assert!(without.headers().get("x-goog-user-project").is_none());
}

// ---------------------------------------------------------------------------
// The adc auth mode of BigQueryProvider
// ---------------------------------------------------------------------------

fn adc_config(extra: Value) -> Value {
    let mut config = json!({"auth_mode": "adc"});
    for (k, v) in extra.as_object().expect("object").iter() {
        config[k] = v.clone();
    }
    config
}

async fn adc_provider(
    server: &MockServer,
    config: Value,
    credentials: Value,
) -> Result<BigQueryProvider, Error> {
    let provider =
        BigQueryProvider::new_with_endpoints(&config, &credentials, None, &endpoints(server))
            .await?;
    Ok(provider.with_api_bases(
        &format!("{}/bigquery/v2", server.uri()),
        &format!("{}/rm/v1", server.uri()),
    ))
}

async fn mock_query_ok(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path_regex_queries())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jobReference": {"jobId": "job-1", "location": "US"},
            "status": {"state": "DONE"},
        })))
        .mount(server)
        .await;
}

fn path_regex_queries() -> wiremock::matchers::PathRegexMatcher {
    wiremock::matchers::path_regex(r"^/bigquery/v2/projects/[^/]+/queries$")
}

#[tokio::test]
async fn adc_provider_sends_the_quota_project_on_bigquery_and_resource_manager_calls() {
    let dir = TempDir::new();
    let server = token_server("adc-tok", 3600).await;
    Mock::given(method("POST"))
        .and(path_regex_queries())
        .and(header("authorization", "Bearer adc-tok"))
        .and(header("x-goog-user-project", "quota-proj"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jobReference": {"jobId": "job-1", "location": "US"},
            "status": {"state": "DONE"},
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/rm/v1/projects"))
        .and(header("authorization", "Bearer adc-tok"))
        .and(header("x-goog-user-project", "quota-proj"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"projects": [{"projectId": "p1"}]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({"quota_project_id": "quota-proj"})),
    );
    let _env = isolated_env(&dir);

    let provider = adc_provider(&server, adc_config(json!({})), json!({}))
        .await
        .expect("provider");

    assert!(provider.test_connection().await.expect("SELECT 1"));
    assert_eq!(
        provider.list_projects().await.expect("projects"),
        vec!["p1".to_string()]
    );
    server.verify().await;
}

#[tokio::test]
async fn adc_provider_without_a_quota_project_sends_no_header() {
    let dir = TempDir::new();
    let server = token_server("adc-tok", 3600).await;
    mock_query_ok(&server).await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);

    let provider = adc_provider(
        &server,
        adc_config(json!({"billing_project": "bill"})),
        json!({}),
    )
    .await
    .expect("provider");
    provider.test_connection().await.expect("SELECT 1");

    let requests = server.received_requests().await.expect("recording");
    let query = requests
        .iter()
        .find(|r| r.url.path().ends_with("/queries"))
        .expect("query");
    assert!(query.headers.get("x-goog-user-project").is_none());
}

#[tokio::test]
async fn billing_project_order_for_adc() {
    let dir = TempDir::new();
    let server = token_server("tok", 3600).await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({"quota_project_id": "cred-project"})),
    );
    let _env = isolated_env(&dir);

    let cases = [
        (
            json!({"billing_project": "cfg", "default_billing_project": "legacy"}),
            json!({"billing_project": "user"}),
            "cfg",
        ),
        (
            json!({"default_billing_project": "legacy"}),
            json!({"billing_project": "user"}),
            "legacy",
        ),
        (json!({}), json!({"billing_project": "user"}), "user"),
        (json!({}), json!({}), "cred-project"),
    ];
    for (config, credentials, expected) in cases {
        let provider = adc_provider(&server, adc_config(config), credentials)
            .await
            .expect("provider");
        assert!(
            format!("{provider:?}").contains(&format!("billing_project: \"{expected}\"")),
            "{expected}"
        );
    }
}

#[tokio::test]
async fn adc_with_no_project_anywhere_asks_for_a_billing_project() {
    let dir = TempDir::new();
    let server = token_server("tok", 3600).await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);

    let err = adc_provider(&server, adc_config(json!({})), json!({}))
        .await
        .expect_err("no project");

    assert_eq!(
        message(&err),
        "BigQuery requires a billing project. Set billing_project in datasource settings."
    );
}

#[tokio::test]
async fn adc_service_account_file_bills_the_key_project() {
    let dir = TempDir::new();
    let server = token_server("tok", 3600).await;
    let gac = dir.write("key.json", &service_account_json(json!({})));
    let _env = isolated_env(&dir).set("GOOGLE_APPLICATION_CREDENTIALS", gac.to_str().unwrap());

    let provider = adc_provider(&server, adc_config(json!({})), json!({}))
        .await
        .expect("provider");

    assert!(format!("{provider:?}").contains("billing_project: \"sa-project\""));
}

#[tokio::test]
async fn a_401_evicts_the_cached_token_and_gives_the_expired_login_message() {
    let dir = TempDir::new();
    let server = token_server("adc-tok", 3600).await;
    Mock::given(method("POST"))
        .and(path_regex_queries())
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": {"code": 401, "message": "Request had invalid authentication credentials.", "status": "UNAUTHENTICATED"}
        })))
        .mount(&server)
        .await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);
    let config = adc_config(json!({"billing_project": "bill"}));

    let provider = adc_provider(&server, config.clone(), json!({}))
        .await
        .expect("provider");
    let err = provider.test_connection().await.expect_err("401");
    assert_eq!(message(&err), EXPIRED);
    // The next provider needs a fresh token: the cache entry is gone.
    adc_provider(&server, config, json!({}))
        .await
        .expect("provider again");

    let token_calls = server
        .received_requests()
        .await
        .expect("recording")
        .iter()
        .filter(|r| r.url.path() == "/token")
        .count();
    assert_eq!(token_calls, 2);
}

#[tokio::test]
async fn a_401_on_resource_manager_also_gives_the_expired_login_message() {
    let dir = TempDir::new();
    let server = token_server("adc-tok", 3600).await;
    Mock::given(method("GET"))
        .and(path("/rm/v1/projects"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(json!({"error": {"code": 401, "message": "bad"}})),
        )
        .mount(&server)
        .await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);

    let provider = adc_provider(
        &server,
        adc_config(json!({"billing_project": "bill"})),
        json!({}),
    )
    .await
    .expect("provider");

    assert_eq!(
        message(&provider.list_projects().await.expect_err("401")),
        EXPIRED
    );
}

#[tokio::test]
async fn user_project_denied_names_the_quota_project() {
    let dir = TempDir::new();
    let server = token_server("adc-tok", 3600).await;
    Mock::given(method("POST"))
        .and(path_regex_queries())
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {
                "code": 403,
                "message": "Caller does not have required permission to use project quota-proj.",
                "errors": [{"reason": "USER_PROJECT_DENIED", "domain": "global"}],
                "status": "PERMISSION_DENIED"
            }
        })))
        .mount(&server)
        .await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({"quota_project_id": "quota-proj"})),
    );
    let _env = isolated_env(&dir);

    let provider = adc_provider(
        &server,
        adc_config(json!({"billing_project": "bill"})),
        json!({}),
    )
    .await
    .expect("provider");
    let err = provider.test_connection().await.expect_err("403");

    assert_eq!(
        message(&err),
        "Your Google account can't use quota-proj as its quota project. Run `gcloud auth application-default set-quota-project` with a project you can use, or ask for the Service Usage Consumer role on quota-proj."
    );
}

#[tokio::test]
async fn user_project_denied_in_error_details_is_recognised_too() {
    let dir = TempDir::new();
    let server = token_server("adc-tok", 3600).await;
    Mock::given(method("GET"))
        .and(path("/rm/v1/projects"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {"code": 403, "message": "denied", "details": [{"reason": "USER_PROJECT_DENIED"}]}
        })))
        .mount(&server)
        .await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({"quota_project_id": "qp2"})),
    );
    let _env = isolated_env(&dir);

    let provider = adc_provider(
        &server,
        adc_config(json!({"billing_project": "bill"})),
        json!({}),
    )
    .await
    .expect("provider");

    assert!(
        message(&provider.list_projects().await.expect_err("403"))
            .contains("can't use qp2 as its quota project")
    );
}

#[tokio::test]
async fn an_ordinary_403_keeps_googles_own_message() {
    let dir = TempDir::new();
    let server = token_server("adc-tok", 3600).await;
    Mock::given(method("POST"))
        .and(path_regex_queries())
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": {"code": 403, "message": "Access Denied: Project bill: User does not have bigquery.jobs.create permission", "errors": [{"reason": "accessDenied"}]}
        })))
        .mount(&server)
        .await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);

    let provider = adc_provider(
        &server,
        adc_config(json!({"billing_project": "bill"})),
        json!({}),
    )
    .await
    .expect("provider");
    let err = message(&provider.test_connection().await.expect_err("403"));

    assert!(err.contains("bigquery.jobs.create"), "{err}");
}

#[tokio::test]
async fn the_arrow_stream_path_sends_the_header_and_maps_a_401() {
    let dir = TempDir::new();
    let server = token_server("adc-tok", 3600).await;
    Mock::given(method("POST"))
        .and(path_regex_queries())
        .and(header("x-goog-user-project", "quota-proj"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(json!({"error": {"code": 401, "message": "bad"}})),
        )
        .expect(1)
        .mount(&server)
        .await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({"quota_project_id": "quota-proj"})),
    );
    let _env = isolated_env(&dir);
    let provider = adc_provider(
        &server,
        adc_config(json!({"billing_project": "bill"})),
        json!({}),
    )
    .await
    .expect("provider");

    let mut stream = provider
        .execute_query_stream_arrow("SELECT 1", None, None, false, None)
        .await
        .expect("stream");
    let first = stream.next().await.expect("an event");

    assert_eq!(message(&first.expect_err("401")), EXPIRED);
    server.verify().await;
}

#[tokio::test]
async fn only_the_exact_string_adc_reaches_adc_lookup() {
    let dir = TempDir::new();
    let server = token_server("tok", 3600).await;
    // A usable login exists, so any ADC lookup would succeed and request a token.
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({"quota_project_id": "p"})),
    );
    let _env = isolated_env(&dir);

    for mode in [json!("ADC"), json!(" adc"), json!("adc "), json!("Adc")] {
        let config = json!({"auth_mode": mode, "billing_project": "bill"});
        let err =
            BigQueryProvider::new_with_endpoints(&config, &json!({}), None, &endpoints(&server))
                .await
                .expect_err("unknown mode");
        assert_eq!(
            message(&err),
            format!("Unknown BigQuery auth_mode: {}", mode.as_str().unwrap())
        );
        let err = crate::providers::bigquery::resolve_access_token(&config, &json!({}), None)
            .await
            .expect_err("unknown mode");
        assert!(message(&err).contains("Unknown BigQuery auth_mode"));
        let err = crate::providers::bigquery::resolve_google_access(&config, &json!({}), None)
            .await
            .expect_err("unknown mode");
        assert!(message(&err).contains("Unknown BigQuery auth_mode"));
    }
    for mode in [json!(7), json!({"adc": true}), json!(null), json!(["adc"])] {
        let config = json!({"auth_mode": mode, "billing_project": "bill"});
        // Not a string: the driver's default (kyomi_oauth) applies, which needs user context.
        let err =
            BigQueryProvider::new_with_endpoints(&config, &json!({}), None, &endpoints(&server))
                .await
                .expect_err("kyomi_oauth needs user context");
        assert!(
            message(&err).contains("kyomi_oauth mode requires user context"),
            "{mode}: {err}"
        );
        let err = crate::providers::bigquery::resolve_google_access(&config, &json!({}), None)
            .await
            .expect_err("kyomi_oauth needs user context");
        assert!(
            message(&err).contains("kyomi_oauth mode requires user context"),
            "{mode}: {err}"
        );
    }
    assert_eq!(
        request_count(&server).await,
        0,
        "ADC lookup must not have run"
    );
}

#[tokio::test]
async fn resolve_google_access_for_other_modes_is_the_plain_token_with_no_quota_project() {
    let config = json!({"auth_mode": "enterprise_oauth"});
    let credentials = json!({"oauth_access_token": "enterprise-tok"});

    let access = crate::providers::bigquery::resolve_google_access(&config, &credentials, None)
        .await
        .expect("token");

    assert_eq!(access.token, "enterprise-tok");
    assert_eq!(access.quota_project, None);
}

#[tokio::test]
async fn resolve_google_access_for_adc_carries_the_quota_project() {
    let dir = TempDir::new();
    let server = token_server("public-tok", 3600).await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({"quota_project_id": "qp-public"})),
    );
    let _env = isolated_env(&dir);

    let access = crate::providers::bigquery::resolve_google_access_with(
        &json!({"auth_mode": "adc"}),
        &json!({}),
        None,
        &endpoints(&server),
    )
    .await
    .expect("token");

    assert_eq!(access.token, "public-tok");
    assert_eq!(access.quota_project.as_deref(), Some("qp-public"));
}

// ---------------------------------------------------------------------------
// Review fixes: eviction, non-JSON 401, metadata bound, huge lifetimes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn evicting_a_rejected_token_keeps_a_newer_cached_one() {
    let dir = TempDir::new();
    let server = token_server("tok-new", 3600).await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);

    let current = resolve(&client(), &endpoints(&server))
        .await
        .expect("first");
    // A provider holding an older, already-replaced token gets a 401.
    evict(
        current.access.cache_key.as_ref().expect("an ADC token"),
        "tok-old",
    );
    resolve(&client(), &endpoints(&server))
        .await
        .expect("second");

    assert_eq!(
        request_count(&server).await,
        1,
        "the newer token must survive"
    );
}

#[tokio::test]
async fn a_401_with_a_body_that_is_not_json_still_gives_the_expired_login_message() {
    let dir = TempDir::new();
    let server = token_server("adc-tok", 3600).await;
    Mock::given(method("POST"))
        .and(path_regex_queries())
        .respond_with(ResponseTemplate::new(401).set_body_string("<html>Unauthorized</html>"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/rm/v1/projects"))
        .respond_with(ResponseTemplate::new(401).set_body_string(""))
        .mount(&server)
        .await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);
    let provider = adc_provider(
        &server,
        adc_config(json!({"billing_project": "bill"})),
        json!({}),
    )
    .await
    .expect("provider");

    assert_eq!(
        message(&provider.test_connection().await.expect_err("401")),
        EXPIRED
    );
    // Each 401 evicts the rejected token and gets one new one to retry with:
    // the first request made the second token request, the next provider
    // reused it, and the second request made the third.
    adc_provider(
        &server,
        adc_config(json!({"billing_project": "bill"})),
        json!({}),
    )
    .await
    .expect("provider again");
    assert_eq!(
        message(&provider.list_projects().await.expect_err("401")),
        EXPIRED
    );
    assert_eq!(token_requests(&server).await, 3);
}

#[tokio::test]
async fn a_slow_project_lookup_does_not_lose_the_metadata_token() {
    let dir = TempDir::new();
    let meta = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/computeMetadata/v1/instance/service-accounts/default/token",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Metadata-Flavor", "Google")
                .set_body_json(json!({"access_token": "meta-tok", "expires_in": 3000})),
        )
        .mount(&meta)
        .await;
    Mock::given(method("GET"))
        .and(path("/computeMetadata/v1/project/project-id"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Metadata-Flavor", "Google")
                .set_body_string("late-project")
                .set_delay(Duration::from_millis(2600)),
        )
        .mount(&meta)
        .await;
    let _env = isolated_env(&dir).set("GCE_METADATA_HOST", &host_of(&meta));
    let unused = token_server("unused", 3600).await;

    let resolved = resolve(&client(), &endpoints(&unused))
        .await
        .expect("resolve");

    assert_eq!(resolved.access.token, "meta-tok");
    assert_eq!(resolved.credential_project, None);
}

#[tokio::test]
async fn a_lifetime_too_large_to_represent_is_used_but_not_cached() {
    let dir = TempDir::new();
    let server = token_server("tok-forever", u64::MAX).await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);

    let first = resolve(&client(), &endpoints(&server))
        .await
        .expect("first");
    resolve(&client(), &endpoints(&server))
        .await
        .expect("second");

    assert_eq!(first.access.token, "tok-forever");
    assert_eq!(request_count(&server).await, 2);
}

// ---------------------------------------------------------------------------
// Audit fixes: 403 without JSON, one metadata budget, no proxy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn impersonation_403_without_a_json_body_still_names_the_role() {
    let dir = TempDir::new();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(token_response("source-tok", 3600))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(
            "/v1/projects/-/serviceAccounts/target@proj.iam.gserviceaccount.com:generateAccessToken",
        ))
        .respond_with(ResponseTemplate::new(403).set_body_string("<html>Forbidden</html>"))
        .mount(&server)
        .await;
    let source: Value = serde_json::from_str(&authorized_user_json(json!({}))).unwrap();
    dir.write(
        "application_default_credentials.json",
        &impersonated_json(source, TARGET_URL, json!({})),
    );
    let _env = isolated_env(&dir);

    assert_eq!(
        expect_err(resolve(&client(), &endpoints(&server)).await),
        "Your Google account can't impersonate target@proj.iam.gserviceaccount.com. Ask for the Service Account Token Creator role on it, or log in without impersonation."
    );
}

#[tokio::test]
async fn the_metadata_server_gets_one_two_second_budget_in_total() {
    let dir = TempDir::new();
    let meta = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/computeMetadata/v1/instance/service-accounts/default/token",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Metadata-Flavor", "Google")
                .set_body_json(json!({"access_token": "meta-tok", "expires_in": 3000}))
                .set_delay(Duration::from_millis(1200)),
        )
        .mount(&meta)
        .await;
    Mock::given(method("GET"))
        .and(path("/computeMetadata/v1/project/project-id"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Metadata-Flavor", "Google")
                .set_body_string("late")
                .set_delay(Duration::from_millis(1500)),
        )
        .mount(&meta)
        .await;
    let _env = isolated_env(&dir).set("GCE_METADATA_HOST", &host_of(&meta));
    let unused = token_server("unused", 3600).await;

    let started = StdInstant::now();
    let resolved = resolve(&client(), &endpoints(&unused))
        .await
        .expect("resolve");
    let elapsed = started.elapsed();

    // 1.2 s for the token leaves 0.8 s of the 2 s budget: the 1.5 s project
    // lookup is cut off instead of taking the total to 2.7 s.
    assert_eq!(resolved.access.token, "meta-tok");
    assert_eq!(resolved.credential_project, None);
    assert!(
        elapsed < Duration::from_millis(2500),
        "total exceeded the 2 s budget: {elapsed:?}"
    );
}

/// reqwest reads the proxy environment once per process and caches it, so a
/// test that sets `HTTP_PROXY` would poison every client built afterwards.
/// The check therefore runs in a child process of this same test binary.
#[tokio::test]
async fn the_metadata_probe_ignores_proxy_settings() {
    if std::env::var_os("KYOMI_PROXY_TEST_CHILD").is_some() {
        // Child: proxy variables point at a dead address; ADC must still
        // reach the metadata server directly.
        let unused = AdcEndpoints::google();
        let resolved = resolve(&client(), &unused).await.expect("resolve");
        assert_eq!(resolved.access.token, "meta-tok");
        return;
    }

    let dir = TempDir::new();
    let meta = metadata_server(Some("meta-project")).await;
    let dead_proxy = format!("http://{}", refused_host());
    let output = tokio::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
            "--exact",
            "providers::google_adc::tests::the_metadata_probe_ignores_proxy_settings",
            "--test-threads=1",
        ])
        .env("KYOMI_PROXY_TEST_CHILD", "1")
        .env_remove("GOOGLE_APPLICATION_CREDENTIALS")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env("CLOUDSDK_CONFIG", dir.str())
        .env("GCE_METADATA_HOST", host_of(&meta))
        .env("HTTP_PROXY", &dead_proxy)
        .env("http_proxy", &dead_proxy)
        .env("ALL_PROXY", &dead_proxy)
        .env("all_proxy", &dead_proxy)
        .output()
        .await
        .expect("run child test");

    // `--exact` with a name that matches nothing also exits 0: the child must
    // really have run the test.
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "the child did not run the test:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        output.status.success(),
        "child failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// ---------------------------------------------------------------------------
// KYO-1017: a provider that outlives its access token
// ---------------------------------------------------------------------------

/// Google as a provider sees it once an access token expires: a token
/// endpoint that hands out `tok-1`, `tok-2`, ... and a BigQuery API that
/// accepts only the token currently marked valid and answers 401 to any other.
struct ExpiringGoogle {
    server: MockServer,
    valid: std::sync::Arc<std::sync::Mutex<String>>,
    /// When set, the token that becomes valid as soon as a job is submitted
    /// (the old one expires while the query runs).
    expire_on_submit: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    /// How many BigQuery requests were answered 401.
    rejected: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl ExpiringGoogle {
    async fn start(expires_in: u64) -> Self {
        Self::start_valid(expires_in, "tok-1").await
    }

    async fn start_valid(expires_in: u64, valid_token: &str) -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        let server = MockServer::start().await;
        let issued = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(move |_: &Request| {
                let n = issued.fetch_add(1, Ordering::SeqCst) + 1;
                token_response(&format!("tok-{n}"), expires_in)
            })
            .mount(&server)
            .await;
        let valid = Arc::new(Mutex::new(valid_token.to_string()));
        let expire_on_submit = Arc::new(Mutex::new(None::<String>));
        let rejected = Arc::new(AtomicUsize::new(0));
        let (accepted, next, refused) = (valid.clone(), expire_on_submit.clone(), rejected.clone());
        Mock::given(wiremock::matchers::path_regex(r"^/bigquery/v2/"))
            .respond_with(move |req: &Request| {
                let bearer = req
                    .headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                if bearer != format!("Bearer {}", accepted.lock().expect("lock")) {
                    refused.fetch_add(1, Ordering::SeqCst);
                    return ResponseTemplate::new(401).set_body_json(json!({
                        "error": {"code": 401, "message": "Invalid Credentials", "status": "UNAUTHENTICATED"}
                    }));
                }
                let path = req.url.path();
                if req.method == wiremock::http::Method::POST {
                    if let Some(token) = next.lock().expect("lock").take() {
                        *accepted.lock().expect("lock") = token;
                    }
                    ResponseTemplate::new(200).set_body_json(json!({
                        "jobReference": {"jobId": "job-1", "location": "US"},
                        "status": {"state": "RUNNING"},
                    }))
                } else if path.contains("/jobs/") {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "jobReference": {"jobId": "job-1", "location": "US"},
                        "status": {"state": "DONE"},
                    }))
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({
                        "jobComplete": true,
                        "schema": {"fields": [{"name": "n", "type": "INTEGER"}]},
                        "rows": [{"f": [{"v": "1"}]}],
                        "totalRows": "1",
                    }))
                }
            })
            .mount(&server)
            .await;
        Self {
            server,
            valid,
            expire_on_submit,
            rejected,
        }
    }

    /// Google stops accepting the old token and accepts `token`.
    fn expire_into(&self, token: &str) {
        *self.valid.lock().expect("lock") = token.to_string();
    }

    /// The token in use expires once a job has been submitted.
    fn expire_during_query_into(&self, token: &str) {
        *self.expire_on_submit.lock().expect("lock") = Some(token.to_string());
    }

    fn rejections(&self) -> usize {
        self.rejected.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn bigquery_requests(&self) -> usize {
        self.server
            .received_requests()
            .await
            .expect("recording")
            .iter()
            .filter(|r| r.url.path().starts_with("/bigquery/"))
            .count()
    }
}

fn service_account_config() -> Value {
    json!({
        "auth_mode": "service_account",
        "billing_project": "bill",
        "service_account_json": service_account_json(json!({})),
    })
}

fn enterprise_config() -> Value {
    json!({
        "auth_mode": "enterprise_oauth",
        "billing_project": "bill",
        "oauth_client_id": "client-id",
        "oauth_client_secret": "client-secret",
    })
}

fn enterprise_credentials(access: &str, valid_for_secs: i64) -> Value {
    json!({
        "oauth_access_token": access,
        "oauth_refresh_token": format!("refresh-{}", uuid::Uuid::new_v4()),
        "oauth_token_expiry": (chrono::Utc::now() + chrono::Duration::seconds(valid_for_secs)).to_rfc3339(),
    })
}

async fn clocked_provider(
    google: &ExpiringGoogle,
    clock: &Clock,
    config: Value,
    credentials: Value,
) -> BigQueryProvider {
    let endpoints = endpoints(&google.server).with_clock(clock.clone());
    BigQueryProvider::new_with_endpoints(&config, &credentials, None, &endpoints)
        .await
        .expect("provider")
        .with_api_bases(
            &format!("{}/bigquery/v2", google.server.uri()),
            &format!("{}/rm/v1", google.server.uri()),
        )
}

/// Run a query; a query that ends in an error is an `Err` carrying its text.
async fn run_query(provider: &BigQueryProvider) -> Result<crate::provider::QueryResult, Error> {
    let result = provider
        .execute_query("SELECT 1 AS n", None, None, false, None)
        .await?;
    match (&result.status, &result.error) {
        (crate::provider::QueryStatus::Error, error) => Err(Error::Provider(
            error.clone().unwrap_or_else(|| "query failed".into()),
        )),
        _ => Ok(result),
    }
}

async fn run_stream(provider: &BigQueryProvider) -> Result<usize, Error> {
    let mut stream = provider
        .execute_query_stream_arrow("SELECT 1 AS n", None, None, false, None)
        .await?;
    let mut events = 0;
    while let Some(event) = stream.next().await {
        event?;
        events += 1;
    }
    Ok(events)
}

#[tokio::test]
async fn service_account_provider_keeps_working_after_its_token_expires() {
    let google = ExpiringGoogle::start(3600).await;
    let provider = adc_provider(&google.server, service_account_config(), json!({}))
        .await
        .expect("provider");
    assert!(provider.test_connection().await.expect("before expiry"));

    google.expire_into("tok-2");

    assert!(
        provider.test_connection().await.expect("after expiry"),
        "a provider built before the token expired must still answer"
    );
    assert_eq!(token_requests(&google.server).await, 2);
    assert_eq!(google.rejections(), 1);
}

#[tokio::test]
async fn a_token_inside_the_expiry_buffer_is_replaced_before_the_request() {
    let google = ExpiringGoogle::start(3600).await;
    let clock = Clock::movable();
    let provider = clocked_provider(&google, &clock, service_account_config(), json!({})).await;
    assert!(provider.test_connection().await.expect("first"));

    // 301 s before expiry is still outside the 300 s buffer.
    clock.advance(Duration::from_secs(3600 - 301));
    google.expire_into("tok-1");
    assert!(provider.test_connection().await.expect("still fresh"));
    assert_eq!(token_requests(&google.server).await, 1);

    // Inside the buffer the next request starts with a new token, without
    // Google having to refuse the old one first.
    clock.advance(Duration::from_secs(2));
    google.expire_into("tok-2");
    assert!(provider.test_connection().await.expect("renewed first"));
    assert_eq!(token_requests(&google.server).await, 2);
    assert_eq!(google.rejections(), 0);
}

#[tokio::test]
async fn a_token_that_expires_while_a_query_runs_is_renewed_for_the_poll_and_the_results() {
    let google = ExpiringGoogle::start(3600).await;
    let provider = adc_provider(&google.server, service_account_config(), json!({}))
        .await
        .expect("provider");
    google.expire_during_query_into("tok-2");

    let result = run_query(&provider).await.expect("query survives expiry");

    assert_eq!(result.status, crate::provider::QueryStatus::Success);
    assert_eq!(token_requests(&google.server).await, 2);
    assert_eq!(google.rejections(), 1, "one 401, one retry");
}

#[tokio::test]
async fn a_token_that_expires_while_a_stream_runs_is_renewed_and_the_stream_finishes() {
    let google = ExpiringGoogle::start(3600).await;
    let provider = adc_provider(&google.server, service_account_config(), json!({}))
        .await
        .expect("provider");
    google.expire_during_query_into("tok-2");

    let events = run_stream(&provider).await.expect("stream survives expiry");

    assert!(events > 0);
    assert_eq!(token_requests(&google.server).await, 2);
    assert_eq!(google.rejections(), 1);
}

#[tokio::test]
async fn adc_token_that_expires_while_a_query_runs_is_renewed() {
    let dir = TempDir::new();
    let google = ExpiringGoogle::start(3600).await;
    dir.write(
        "application_default_credentials.json",
        &authorized_user_json(json!({})),
    );
    let _env = isolated_env(&dir);
    let provider = adc_provider(
        &google.server,
        adc_config(json!({"billing_project": "bill"})),
        json!({}),
    )
    .await
    .expect("provider");
    google.expire_during_query_into("tok-2");

    run_query(&provider).await.expect("query survives expiry");

    assert_eq!(token_requests(&google.server).await, 2);
    assert_eq!(google.rejections(), 1);
}

#[tokio::test]
async fn enterprise_oauth_renews_with_its_refresh_token_when_the_token_expires_mid_query() {
    let google = ExpiringGoogle::start_valid(3600, "given-token").await;
    let clock = Clock::movable();
    let provider = clocked_provider(
        &google,
        &clock,
        enterprise_config(),
        enterprise_credentials("given-token", 3600),
    )
    .await;
    // The credentials' own token is used while it is good: no refresh yet.
    assert_eq!(token_requests(&google.server).await, 0);
    google.expire_during_query_into("tok-1");

    run_query(&provider).await.expect("query survives expiry");

    let refreshes: Vec<_> = google
        .server
        .received_requests()
        .await
        .expect("recording")
        .into_iter()
        .filter(|r| r.url.path() == "/token")
        .map(|r| form_of(&r))
        .collect();
    assert_eq!(refreshes.len(), 1);
    assert_eq!(refreshes[0]["grant_type"], "refresh_token");
    assert!(refreshes[0]["refresh_token"].starts_with("refresh-"));
    assert_eq!(refreshes[0]["client_id"], "client-id");
    assert_eq!(google.rejections(), 1);
}

#[tokio::test]
async fn enterprise_oauth_renews_before_the_given_token_runs_out() {
    let google = ExpiringGoogle::start_valid(3600, "given-token").await;
    let clock = Clock::movable();
    let provider = clocked_provider(
        &google,
        &clock,
        enterprise_config(),
        enterprise_credentials("given-token", 3600),
    )
    .await;
    run_query(&provider).await.expect("with the given token");
    assert_eq!(token_requests(&google.server).await, 0);

    clock.advance(Duration::from_secs(3600 - 299));
    google.expire_into("tok-1");
    run_query(&provider).await.expect("with a refreshed token");

    assert_eq!(token_requests(&google.server).await, 1);
    assert_eq!(google.rejections(), 0);
}

#[tokio::test]
async fn enterprise_oauth_with_a_stale_token_is_refreshed_at_creation() {
    let google = ExpiringGoogle::start_valid(3600, "tok-1").await;
    let clock = Clock::movable();
    let provider = clocked_provider(
        &google,
        &clock,
        enterprise_config(),
        enterprise_credentials("stale-token", 60),
    )
    .await;

    run_query(&provider).await.expect("query");

    assert_eq!(token_requests(&google.server).await, 1);
    assert_eq!(google.rejections(), 0);
}

#[tokio::test]
async fn a_supplied_token_cannot_be_renewed_so_a_401_says_so_and_nothing_is_retried() {
    let google = ExpiringGoogle::start_valid(3600, "never-matches").await;
    let user_context = crate::factory::UserContext {
        oauth_data: Some(json!({"google_oauth_tokens": {"access_token": "user-token"}})),
        user_email: "u@example.com".into(),
        workspace_id: "ws".into(),
    };
    let provider = BigQueryProvider::new_with_endpoints(
        &json!({"billing_project": "bill"}),
        &json!({}),
        Some(&user_context),
        &endpoints(&google.server),
    )
    .await
    .expect("provider")
    .with_api_bases(
        &format!("{}/bigquery/v2", google.server.uri()),
        &format!("{}/rm/v1", google.server.uri()),
    );

    let err = run_query(&provider).await.expect_err("rejected");

    assert!(
        message(&err).contains("Sign in with Google again"),
        "{}",
        message(&err)
    );
    assert_eq!(google.bigquery_requests().await, 1, "no retry");
    assert_eq!(token_requests(&google.server).await, 0);
}

#[tokio::test]
async fn enterprise_oauth_without_a_refresh_token_names_what_is_missing_on_a_401() {
    let google = ExpiringGoogle::start_valid(3600, "never-matches").await;
    let provider = adc_provider(
        &google.server,
        json!({"auth_mode": "enterprise_oauth", "billing_project": "bill"}),
        json!({"oauth_access_token": "given-token"}),
    )
    .await
    .expect("provider");

    let err = run_query(&provider).await.expect_err("rejected");

    assert!(
        message(&err).contains("no refresh token and OAuth client"),
        "{}",
        message(&err)
    );
    assert_eq!(google.bigquery_requests().await, 1);
}

#[tokio::test]
async fn a_token_google_rejects_even_after_renewal_is_reported_once_per_mode() {
    let google = ExpiringGoogle::start_valid(3600, "no-such-token").await;
    let provider = BigQueryProvider::new_with_endpoints(
        &service_account_config(),
        &json!({}),
        None,
        &endpoints(&google.server),
    )
    .await
    .expect("provider")
    .with_api_bases(
        &format!("{}/bigquery/v2", google.server.uri()),
        &format!("{}/rm/v1", google.server.uri()),
    );

    let err = run_query(&provider).await.expect_err("rejected");

    assert!(
        message(&err).contains("service account's access token even after the token was renewed"),
        "{}",
        message(&err)
    );
    assert_eq!(google.rejections(), 2, "the request and its one retry");
    assert_eq!(token_requests(&google.server).await, 2);

    // Neither rejected token stayed cached: the next query starts with a new
    // one (and renews once more) instead of reusing the one Google refused.
    run_query(&provider).await.expect_err("still rejected");
    assert_eq!(token_requests(&google.server).await, 4);
}

#[tokio::test]
async fn resolving_a_service_account_token_for_a_long_task_goes_through_the_cache() {
    let google = ExpiringGoogle::start(3600).await;
    let config = service_account_config();
    let endpoints = endpoints(&google.server);

    let first = crate::providers::bigquery::resolve_google_access_with(
        &config,
        &json!({}),
        None,
        &endpoints,
    )
    .await
    .expect("first");
    let second = crate::providers::bigquery::resolve_google_access_with(
        &config,
        &json!({}),
        None,
        &endpoints,
    )
    .await
    .expect("second");

    assert_eq!(first.token, second.token);
    assert_eq!(token_requests(&google.server).await, 1);
}

#[tokio::test]
async fn a_failed_service_account_renewal_names_the_exchange() {
    let google = ExpiringGoogle::start(3600).await;
    let provider = adc_provider(&google.server, service_account_config(), json!({}))
        .await
        .expect("provider");
    google.server.reset().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "Invalid JWT Signature."
        })))
        .mount(&google.server)
        .await;
    Mock::given(path_regex_queries())
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({"error": {"message": "x"}})))
        .mount(&google.server)
        .await;

    let err = provider.test_connection().await.expect_err("renewal fails");

    assert!(
        message(&err).contains("Service account token exchange failed: Invalid JWT Signature."),
        "{}",
        message(&err)
    );
}

#[tokio::test]
async fn a_failed_enterprise_renewal_names_the_refresh() {
    let google = ExpiringGoogle::start_valid(3600, "given-token").await;
    let provider = adc_provider(
        &google.server,
        enterprise_config(),
        enterprise_credentials("given-token", 3600),
    )
    .await
    .expect("provider");
    google.server.reset().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "Token has been expired or revoked."
        })))
        .mount(&google.server)
        .await;
    Mock::given(path_regex_queries())
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({"error": {"message": "x"}})))
        .mount(&google.server)
        .await;

    let err = provider.test_connection().await.expect_err("renewal fails");

    let text = message(&err);
    assert!(
        text.contains("Could not renew the enterprise OAuth access token"),
        "{text}"
    );
    assert!(
        text.contains("Token has been expired or revoked."),
        "{text}"
    );
}

// ---------------------------------------------------------------------------
// KYO-1017: kyomi_oauth renews itself when oauth_data carries the OAuth client
// ---------------------------------------------------------------------------

const CLIENT_SECRET: &str = "client-secret-must-never-leak";
const USER_REFRESH_TOKEN_PREFIX: &str = "user-refresh-token-must-never-leak";

/// A user context as Kyomi builds it once it adds the OAuth client to
/// `oauth_data`. `with_client` false leaves the client out.
fn kyomi_user_context(
    access: &str,
    refresh_token: &str,
    valid_for_secs: i64,
    with_client: bool,
) -> crate::factory::UserContext {
    let mut oauth_data = json!({
        "google_oauth_tokens": {
            "access_token": access,
            "refresh_token": refresh_token,
            "expires_at": (chrono::Utc::now() + chrono::Duration::seconds(valid_for_secs)).to_rfc3339(),
        }
    });
    if with_client {
        oauth_data["google_oauth_client_id"] = json!("kyomi-client-id");
        oauth_data["google_oauth_client_secret"] = json!(CLIENT_SECRET);
    }
    crate::factory::UserContext {
        oauth_data: Some(oauth_data),
        user_email: "u@example.com".into(),
        workspace_id: "ws".into(),
    }
}

fn unique_user_refresh_token() -> String {
    format!("{USER_REFRESH_TOKEN_PREFIX}-{}", uuid::Uuid::new_v4())
}

async fn kyomi_provider(
    google: &ExpiringGoogle,
    user_context: &crate::factory::UserContext,
) -> BigQueryProvider {
    BigQueryProvider::new_with_endpoints(
        &json!({"billing_project": "bill"}),
        &json!({}),
        Some(user_context),
        &endpoints(&google.server),
    )
    .await
    .expect("provider")
    .with_api_bases(
        &format!("{}/bigquery/v2", google.server.uri()),
        &format!("{}/rm/v1", google.server.uri()),
    )
}

#[tokio::test]
async fn a_kyomi_oauth_stream_that_outlives_its_token_renews_and_continues() {
    let google = ExpiringGoogle::start_valid(3600, "given-token").await;
    let refresh_token = unique_user_refresh_token();
    let provider = kyomi_provider(
        &google,
        &kyomi_user_context("given-token", &refresh_token, 3600, true),
    )
    .await;
    // The user's own token is good, so nothing is refreshed up front.
    assert_eq!(token_requests(&google.server).await, 0);
    google.expire_during_query_into("tok-1");

    let events = run_stream(&provider).await.expect("stream survives expiry");

    assert!(events > 0);
    let refreshes: Vec<_> = google
        .server
        .received_requests()
        .await
        .expect("recording")
        .into_iter()
        .filter(|r| r.url.path() == "/token")
        .map(|r| form_of(&r))
        .collect();
    assert_eq!(refreshes.len(), 1);
    assert_eq!(refreshes[0]["grant_type"], "refresh_token");
    assert_eq!(refreshes[0]["refresh_token"], refresh_token);
    assert_eq!(refreshes[0]["client_id"], "kyomi-client-id");
    assert_eq!(refreshes[0]["client_secret"], CLIENT_SECRET);
    assert_eq!(google.rejections(), 1);
}

#[tokio::test]
async fn a_kyomi_oauth_query_that_outlives_its_token_renews_and_continues() {
    let google = ExpiringGoogle::start_valid(3600, "given-token").await;
    let provider = kyomi_provider(
        &google,
        &kyomi_user_context("given-token", &unique_user_refresh_token(), 3600, true),
    )
    .await;
    google.expire_during_query_into("tok-1");

    run_query(&provider).await.expect("query survives expiry");

    assert_eq!(token_requests(&google.server).await, 1);
    assert_eq!(google.rejections(), 1);
}

#[tokio::test]
async fn a_kyomi_oauth_token_close_to_expiry_is_renewed_before_the_request() {
    let google = ExpiringGoogle::start_valid(3600, "tok-1").await;
    let provider = kyomi_provider(
        &google,
        &kyomi_user_context("stale-token", &unique_user_refresh_token(), 60, true),
    )
    .await;

    run_query(&provider).await.expect("query");

    assert_eq!(token_requests(&google.server).await, 1);
    assert_eq!(google.rejections(), 0);
}

#[tokio::test]
async fn kyomi_oauth_without_the_oauth_client_gives_the_named_error_and_does_not_retry() {
    let google = ExpiringGoogle::start_valid(3600, "never-matches").await;
    let provider = kyomi_provider(
        &google,
        &kyomi_user_context("given-token", &unique_user_refresh_token(), 3600, false),
    )
    .await;

    let err = run_query(&provider).await.expect_err("rejected");

    let text = message(&err);
    assert!(text.contains("Google sign-in token"), "{text}");
    assert!(text.contains("no refresh token and OAuth client"), "{text}");
    assert!(text.contains("Sign in with Google again"), "{text}");
    assert_eq!(google.bigquery_requests().await, 1, "no retry");
    assert_eq!(token_requests(&google.server).await, 0);
}

#[tokio::test]
async fn the_oauth_client_secret_and_refresh_token_never_reach_debug_output_or_errors() {
    let google = ExpiringGoogle::start_valid(3600, "given-token").await;
    let refresh_token = unique_user_refresh_token();
    let provider = kyomi_provider(
        &google,
        &kyomi_user_context("given-token", &refresh_token, 3600, true),
    )
    .await;
    let shown = format!("{provider:?}");
    assert!(!shown.contains(CLIENT_SECRET), "{shown}");
    assert!(!shown.contains(&refresh_token), "{shown}");
    assert!(!shown.contains("given-token"), "{shown}");

    // Google refuses the refresh: the error says why but repeats no secret.
    google.server.reset().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "Token has been expired or revoked."
        })))
        .mount(&google.server)
        .await;
    Mock::given(path_regex_queries())
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({"error": {"message": "x"}})))
        .mount(&google.server)
        .await;
    let err = run_query(&provider).await.expect_err("renewal fails");

    let text = message(&err);
    assert!(
        text.contains("Could not renew the Google sign-in token"),
        "{text}"
    );
    assert!(
        text.contains("Token has been expired or revoked."),
        "{text}"
    );
    assert!(!text.contains(CLIENT_SECRET), "{text}");
    assert!(!text.contains(&refresh_token), "{text}");
    let debug_error = format!("{err:?}");
    assert!(!debug_error.contains(CLIENT_SECRET), "{debug_error}");
}

// ---------------------------------------------------------------------------
// KYO-1017: the token cache does not grow without bound
// ---------------------------------------------------------------------------

fn slot_exists(key: &AdcCacheKey) -> bool {
    ADC_TOKENS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(key)
}

async fn put_token(key: &AdcCacheKey, clock: &Clock, token: &str, expires_in: Duration) {
    let token = token.to_string();
    cached_or_refresh(key.clone(), clock, || async move {
        Ok(Fresh {
            token,
            expires_in,
            quota_project: None,
            credential_project: None,
        })
    })
    .await
    .expect("token");
}

fn test_key() -> AdcCacheKey {
    AdcCacheKey::for_refresh_token(&uuid::Uuid::new_v4().to_string(), "cache-bound-test")
}

#[tokio::test]
async fn adding_a_slot_drops_unused_slots_whose_token_has_expired() {
    let clock = Clock::default();
    let (expired, fresh, held) = (test_key(), test_key(), test_key());
    // A zero lifetime is already over when the next slot is added.
    put_token(&expired, &clock, "t-expired", Duration::ZERO).await;
    put_token(&fresh, &clock, "t-fresh", Duration::from_secs(7200)).await;
    put_token(&held, &clock, "t-held", Duration::ZERO).await;
    // A request is still using this slot.
    let in_use = ADC_TOKENS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&held)
        .cloned()
        .expect("slot");

    let newcomer = test_key();
    put_token(&newcomer, &clock, "t-new", Duration::from_secs(600)).await;

    assert!(!slot_exists(&expired), "an expired, unused slot is dropped");
    assert!(slot_exists(&fresh), "a slot with a good token stays");
    assert!(slot_exists(&held), "a slot in use stays");
    assert!(slot_exists(&newcomer));
    drop(in_use);
}
