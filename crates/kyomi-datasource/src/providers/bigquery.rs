//! BigQuery datasource provider using the REST API.
//!
//! Implements query execution for Google BigQuery using the BigQuery REST API
//! v2 (`bigquery.googleapis.com/bigquery/v2`). Supports four authentication
//! modes.
//!
//! ## Auth Modes
//!
//! | Mode | Description |
//! |------|-------------|
//! | `kyomi_oauth` | Kyomi's own Google OAuth — access token from `UserContext.oauth_data`; renewed in memory when `oauth_data` also carries the OAuth client ([`OAUTH_DATA_CLIENT_ID`], [`OAUTH_DATA_CLIENT_SECRET`]) |
//! | `enterprise_oauth` | Per-datasource enterprise OAuth — token from `credentials["oauth_access_token"]` |
//! | `service_account` | GCP service account key — JWT signed and exchanged for access token |
//! | `adc` | Google Application Default Credentials of the machine running Kyomi (see [`super::google_adc`]) |
//!
//! ## Token lifetime
//!
//! A provider asks its token source before every request (see
//! [`super::google_token`]), so a provider, query or result stream that
//! outlives an access token keeps working: tokens are renewed through the
//! shared cache before they expire, and a request Google answers 401 is sent
//! once more with a new token. `kyomi_oauth` and `enterprise_oauth` renew only
//! when a refresh token and the OAuth client are present (see the table
//! above); without them a 401 is reported as an expired sign-in or
//! authorization.
//!
//! ## Connection Config
//!
//! | Field | Type | Default | Description |
//! |-------|------|---------|-------------|
//! | `auth_mode` | string | `"kyomi_oauth"` | Authentication method (exactly `"adc"` selects Application Default Credentials; `"ADC"` or `" adc"` is an unknown mode) |
//! | `billing_project` | string | — | Billing project for queries (every mode, including `adc`) |
//! | `default_billing_project` | string | — | Legacy name for `billing_project` |
//! | `service_account_json` | string | — | Service account key JSON (for `service_account` mode) |
//! | `maximum_bytes_billed` | string | — | Optional byte limit for queries |
//! | `oauth_client_id` | string | — | OAuth client ID (for `enterprise_oauth` mode) |
//! | `oauth_client_secret` | string | — | OAuth client secret (for `enterprise_oauth` mode) |
//!
//! ## Credentials
//!
//! | Field | Type | Description |
//! |-------|------|-------------|
//! | `billing_project` | string | Per-user billing project override |
//! | `oauth_access_token` | string | OAuth access token (for `enterprise_oauth` mode) |

use std::sync::{Arc, LazyLock};
use std::time::Instant;

use regex::Regex;
use serde_json::Value;

use super::google_adc::{
    self, AdcEndpoints, GoogleAccessToken, GrantError, JWT_BEARER_GRANT, TokenGrant,
    post_token_form,
};
use super::google_token::TokenSource;
use crate::factory::UserContext;
use crate::provider::{ColumnInfo, DatasourceProvider, DryRunResult, QueryResult, QueryStatus};
use kyomi_connect_protocol::Error;

/// Where `UserContext.oauth_data` carries the Google OAuth client id that
/// issued the user's tokens. With [`OAUTH_DATA_CLIENT_SECRET`] and the user's
/// `google_oauth_tokens.refresh_token` it lets a `kyomi_oauth` provider renew
/// its access token itself.
pub const OAUTH_DATA_CLIENT_ID: &str = "google_oauth_client_id";

/// Where `UserContext.oauth_data` carries that OAuth client's secret. It is
/// never logged, shown by `Debug` or put in an error.
pub const OAUTH_DATA_CLIENT_SECRET: &str = "google_oauth_client_secret";

/// Base URL for the BigQuery REST API v2.
const BIGQUERY_API_BASE: &str = "https://bigquery.googleapis.com/bigquery/v2";

/// Base URL for the Google Cloud Resource Manager API v1.
const GCP_RESOURCE_MANAGER_URL: &str = "https://cloudresourcemanager.googleapis.com/v1";

/// Google OAuth2 token endpoint for service account JWT exchange.
///
/// Every token exchange posts here. A key file's own `token_uri` is never read.
pub(crate) const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

/// Read-only scopes requested for service-account tokens (the `service_account`
/// mode and ADC service-account files) and impersonated targets. A gcloud
/// `authorized_user` login is used as-is and cannot be narrowed to these. Rendered per endpoint: space-separated in the JWT claim
/// and the refresh form, a JSON array for IAM Credentials, comma-separated for
/// the metadata server.
pub(crate) const BIGQUERY_SCOPES: &[&str] = &[
    "https://www.googleapis.com/auth/bigquery.readonly",
    "https://www.googleapis.com/auth/cloudplatformprojects.readonly",
];

/// Resolve billing project with consistent precedence:
/// 1. `connection_config["billing_project"]` (workspace-level)
/// 2. `connection_config["default_billing_project"]` (legacy workspace-level)
/// 3. `credentials["billing_project"]` (per-user fallback)
/// 4. `sa_fallback` (service account project_id)
pub fn resolve_billing_project(
    connection_config: &Value,
    credentials: &Value,
    sa_fallback: Option<&str>,
) -> Option<String> {
    connection_config
        .get("billing_project")
        .or_else(|| connection_config.get("default_billing_project"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            credentials
                .get("billing_project")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .or_else(|| sa_fallback.filter(|s| !s.is_empty()).map(String::from))
}

/// BigQuery datasource provider.
///
/// Uses the BigQuery REST API for stateless query execution. Each provider
/// instance holds a resolved access token and billing project.
pub struct BigQueryProvider {
    /// HTTP client for making requests.
    client: reqwest::Client,
    /// Resolved access token, quota project and, for `adc`, the cache entry.
    auth: RequestAuth,
    /// BigQuery REST API base (Google's, unless a test points it elsewhere).
    api_base: String,
    /// Resource Manager API base (Google's, unless a test points it elsewhere).
    resource_manager_base: String,
    /// GCP project to bill queries against.
    billing_project: String,
    /// Optional maximum bytes billed per query.
    maximum_bytes_billed: Option<String>,
}

impl std::fmt::Debug for BigQueryProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BigQueryProvider")
            .field("billing_project", &self.billing_project)
            .field("maximum_bytes_billed", &self.maximum_bytes_billed)
            .field("auth", &self.auth)
            .finish()
    }
}

/// How a request gets its token and what a Google error means for the
/// credential. Cloned into the Arrow stream task.
#[derive(Clone, Debug)]
struct RequestAuth {
    source: Arc<TokenSource>,
}

/// Why a request could not be sent.
enum SendFailure {
    /// No access token could be got for it.
    Token(Error),
    /// The HTTP request failed.
    Http(reqwest::Error),
}

impl SendFailure {
    /// A token error as it is; an HTTP failure as `describe` words it.
    fn into_error(self, describe: impl FnOnce(reqwest::Error) -> Error) -> Error {
        match self {
            Self::Token(e) => e,
            Self::Http(e) => describe(e),
        }
    }
}

/// A response to a request sent with [`RequestAuth::send`].
struct AuthedResponse {
    response: reqwest::Response,
    /// The quota project sent with the token the request used.
    quota_project: Option<String>,
    source: Arc<TokenSource>,
}

impl RequestAuth {
    /// Send the request `build` makes with the source's current token. When
    /// Google answers 401 the token is replaced and the request is sent once
    /// more, so a token that expired mid-query (or mid-stream) is not the end
    /// of it. `build` runs once per attempt.
    async fn send(
        &self,
        build: impl Fn(&GoogleAccessToken) -> reqwest::RequestBuilder,
    ) -> Result<AuthedResponse, SendFailure> {
        let access = self
            .source
            .access()
            .await
            .map_err(SendFailure::Token)?
            .access;
        let mut sent_with = access;
        let mut response = build(&sent_with).send().await.map_err(SendFailure::Http)?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED
            && let Some(renewed) = self
                .source
                .renewed_after_rejection(&sent_with)
                .await
                .map_err(SendFailure::Token)?
        {
            response = build(&renewed).send().await.map_err(SendFailure::Http)?;
            if response.status() == reqwest::StatusCode::UNAUTHORIZED {
                // Not worth keeping: the next request should get a new one.
                renewed.evict_cached();
            }
            sent_with = renewed;
        }
        Ok(AuthedResponse {
            response,
            quota_project: sent_with.quota_project,
            source: self.source.clone(),
        })
    }
}

impl AuthedResponse {
    /// Read the JSON body. A response that says the credential or its quota
    /// project is the problem becomes that error (also when the body is not
    /// JSON); `parse_error` words any other unreadable body.
    ///
    /// - 401: Google rejected the token even after it was replaced.
    /// - 403 `USER_PROJECT_DENIED`: the quota project is not usable.
    async fn read_json(
        self,
        parse_error: impl FnOnce(reqwest::Error) -> Error,
    ) -> Result<(reqwest::StatusCode, Value), Error> {
        let status = self.response.status();
        let body = match self.response.json::<Value>().await {
            Ok(body) => body,
            Err(e) => {
                return Err(Self::rejection(
                    &self.source,
                    &self.quota_project,
                    status,
                    &Value::Null,
                )
                .unwrap_or_else(|| parse_error(e)));
            }
        };
        match Self::rejection(&self.source, &self.quota_project, status, &body) {
            Some(e) => Err(e),
            None => Ok((status, body)),
        }
    }

    fn rejection(
        source: &TokenSource,
        quota_project: &Option<String>,
        status: reqwest::StatusCode,
        body: &Value,
    ) -> Option<Error> {
        if status == reqwest::StatusCode::UNAUTHORIZED {
            return Some(source.rejected_error());
        }
        if status == reqwest::StatusCode::FORBIDDEN && is_user_project_denied(body) {
            let project = quota_project.as_deref()?;
            return Some(google_adc::quota_project_denied_error(project));
        }
        None
    }
}

/// True when a Google error body carries the `USER_PROJECT_DENIED` reason.
fn is_user_project_denied(body: &Value) -> bool {
    let error = &body["error"];
    let in_errors = error["errors"]
        .as_array()
        .is_some_and(|errs| errs.iter().any(|e| e["reason"] == "USER_PROJECT_DENIED"));
    let in_details = error["details"]
        .as_array()
        .is_some_and(|ds| ds.iter().any(|d| d["reason"] == "USER_PROJECT_DENIED"));
    in_errors || in_details
}

impl BigQueryProvider {
    /// Create a new BigQuery provider from connection config and credentials.
    ///
    /// Resolves the access token based on the configured auth mode and
    /// determines the billing project.
    ///
    /// # Arguments
    /// * `connection_config` - Datasource-level configuration.
    /// * `credentials` - Decrypted user-level credentials.
    /// * `user_context` - Optional user context (required for `kyomi_oauth` mode).
    ///
    /// # Errors
    ///
    /// Returns an error if the auth mode is invalid, credentials are missing,
    /// or service account JWT exchange fails.
    pub async fn new(
        connection_config: &Value,
        credentials: &Value,
        user_context: Option<&UserContext>,
    ) -> kyomi_connect_protocol::Result<Self> {
        Self::new_with_endpoints(
            connection_config,
            credentials,
            user_context,
            &AdcEndpoints::google(),
        )
        .await
    }

    /// [`Self::new`] with the ADC token endpoints given, so tests can point
    /// them at a mock server. Production always passes Google's.
    pub(crate) async fn new_with_endpoints(
        connection_config: &Value,
        credentials: &Value,
        user_context: Option<&UserContext>,
        endpoints: &AdcEndpoints,
    ) -> kyomi_connect_protocol::Result<Self> {
        let auth_mode = connection_config
            .get("auth_mode")
            .and_then(|v| v.as_str())
            .unwrap_or("kyomi_oauth");

        let maximum_bytes_billed = connection_config
            .get("maximum_bytes_billed")
            .and_then(|v| v.as_str())
            .map(String::from);

        let client = crate::http_client()?;

        let source = TokenSource::for_connection(
            client.clone(),
            endpoints.clone(),
            connection_config,
            credentials,
            user_context,
        )?;
        // Get the first token now so a bad credential fails at creation, and
        // to learn the credential's own project.
        let sa_project_id = source.access().await?.credential_project;

        let billing_project =
            resolve_billing_project(connection_config, credentials, sa_project_id.as_deref())
                .ok_or_else(|| {
                    Error::Provider(
            "BigQuery requires a billing project. Set billing_project in datasource settings."
                .into(),
        )
                })?;

        tracing::info!(
            auth_mode = auth_mode,
            billing_project = billing_project,
            "BigQuery provider created"
        );

        Ok(Self {
            client,
            auth: RequestAuth {
                source: Arc::new(source),
            },
            api_base: BIGQUERY_API_BASE.to_string(),
            resource_manager_base: GCP_RESOURCE_MANAGER_URL.to_string(),
            billing_project,
            maximum_bytes_billed,
        })
    }

    /// Point the BigQuery and Resource Manager calls at test servers.
    #[cfg(test)]
    pub(crate) fn with_api_bases(mut self, api_base: &str, resource_manager_base: &str) -> Self {
        self.api_base = api_base.to_string();
        self.resource_manager_base = resource_manager_base.to_string();
        self
    }

    /// List all active GCP projects accessible by the authenticated user.
    ///
    /// Calls the Google Cloud Resource Manager API v1 to enumerate projects,
    /// filtering for `lifecycleState:ACTIVE`. Handles pagination via
    /// `nextPageToken`.
    ///
    /// Returns a sorted, deduplicated list of project IDs.
    async fn list_active_projects(&self) -> Result<Vec<String>, Error> {
        let mut project_ids = Vec::new();
        let mut page_token: Option<String> = None;

        loop {
            let mut url = format!(
                "{}/projects?filter=lifecycleState:ACTIVE",
                self.resource_manager_base
            );
            if let Some(ref token) = page_token {
                url.push_str(&format!("&pageToken={token}"));
            }

            let response = tokio::time::timeout(
                crate::DATASOURCE_TIMEOUT_CONNECT,
                self.auth.send(|t| t.authorize(self.client.get(&url))),
            )
            .await
            .map_err(|_| Error::Internal("GCP Resource Manager API request timed out".into()))?
            .map_err(|e| {
                e.into_error(|e| {
                    Error::Internal(format!("GCP Resource Manager API request failed: {e}"))
                })
            })?;

            let (status_code, body) = response
                .read_json(|e| {
                    Error::Internal(format!("Failed to parse Resource Manager response: {e}"))
                })
                .await?;
            if status_code.is_client_error() || status_code.is_server_error() {
                let msg = body
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(|m| m.as_str())
                    .unwrap_or("Failed to list GCP projects");
                return Err(Error::Internal(format!(
                    "GCP Resource Manager API error: {msg}"
                )));
            }

            // Extract project IDs from the response
            if let Some(projects) = body.get("projects").and_then(|p| p.as_array()) {
                for project in projects {
                    if let Some(project_id) = project.get("projectId").and_then(|v| v.as_str()) {
                        project_ids.push(project_id.to_string());
                    }
                }
            }

            // Check for next page
            match body.get("nextPageToken").and_then(|t| t.as_str()) {
                Some(token) if !token.is_empty() => {
                    page_token = Some(token.to_string());
                }
                _ => break,
            }
        }

        // Sort and deduplicate
        project_ids.sort();
        project_ids.dedup();

        tracing::info!(
            count = project_ids.len(),
            "BigQuery: Listed active GCP projects"
        );

        Ok(project_ids)
    }

    /// Submit a BigQuery job and wait for it to complete.
    ///
    /// Returns a tuple of `(job_id, location, job_body)` where `job_body` is the
    /// completed job response containing statistics. For dry-run requests, returns
    /// the immediate response (no polling).
    ///
    /// This is the shared foundation for both `run_query` (buffered) and
    /// `execute_query` and `execute_query_stream_arrow`.
    async fn submit_query_job(
        &self,
        sql: &str,
        dry_run: bool,
    ) -> Result<(String, String, Value), Error> {
        // Use the jobs.query endpoint (POST /queries) instead of jobs.insert
        // (POST /jobs). jobs.query accepts the bigquery.readonly OAuth scope,
        // whereas jobs.insert requires the full bigquery scope.
        let mut body = serde_json::json!({
            "query": sql,
            "useLegacySql": false,
        });

        if let Some(max_bytes) = &self.maximum_bytes_billed {
            body["maximumBytesBilled"] = Value::String(max_bytes.clone());
        }

        if dry_run {
            body["dryRun"] = Value::Bool(true);
        }

        let url = format!(
            "{}/projects/{}/queries",
            self.api_base, self.billing_project
        );

        let response = tokio::time::timeout(
            if dry_run {
                crate::DATASOURCE_TIMEOUT_DRY_RUN
            } else {
                crate::DATASOURCE_TIMEOUT_QUERY
            },
            self.auth.send(|t| {
                t.authorize(self.client.post(&url))
                    .header("Content-Type", "application/json")
                    .json(&body)
            }),
        )
        .await
        .map_err(|_| {
            Error::Internal(format!(
                "BigQuery job submission timed out after {}s",
                crate::DATASOURCE_TIMEOUT_QUERY.as_secs()
            ))
        })?
        .map_err(|e| {
            e.into_error(|e| Error::Internal(format!("BigQuery HTTP request failed: {e}")))
        })?;

        let (status_code, response_body) = response
            .read_json(|e| Error::Internal(format!("Failed to parse BigQuery response: {e}")))
            .await?;
        if status_code.is_client_error() || status_code.is_server_error() {
            let msg = extract_bigquery_error(&response_body);
            return Err(Error::Internal(msg));
        }

        // Extract job ID and location for polling (owned values to avoid
        // borrowing response_body beyond the move below).
        let job_id = response_body
            .get("jobReference")
            .and_then(|r| r.get("jobId"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let location = response_body
            .get("jobReference")
            .and_then(|r| r.get("location"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        // For dry run, return immediately with the job statistics
        if dry_run {
            return Ok((job_id, location, response_body));
        }

        // Non-dry-run responses must have a job ID for polling/results
        if job_id.is_empty() {
            return Err(Error::Internal("BigQuery response missing jobId".into()));
        }

        // Check if the job is already complete
        let job_status = response_body
            .get("status")
            .and_then(|s| s.get("state"))
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();

        let job_body = if job_status == "DONE" {
            // Check for errors in the completed job
            if let Some(err) = response_body
                .get("status")
                .and_then(|s| s.get("errorResult"))
            {
                let msg = err
                    .get("message")
                    .and_then(|m| m.as_str())
                    .unwrap_or("BigQuery job failed");
                return Err(Error::Internal(msg.to_string()));
            }
            response_body
        } else {
            // Poll until complete
            self.poll_job(&job_id, &location).await?
        };

        Ok((job_id, location, job_body))
    }

    /// Submit a query job to BigQuery and wait for results.
    ///
    /// Uses the Jobs API to submit, poll, and retrieve results.
    async fn run_query(
        &self,
        sql: &str,
        limit: Option<u32>,
        offset: Option<u32>,
        dry_run: bool,
    ) -> Result<Value, Error> {
        let (job_id, location, job_body) = self.submit_query_job(sql, dry_run).await?;

        // For dry run, return the job body directly (contains statistics)
        if dry_run {
            return Ok(job_body);
        }

        // Fetch results using the query results endpoint
        self.get_query_results(&job_id, &location, limit, offset, &job_body)
            .await
    }

    /// Poll a BigQuery job until it reaches DONE state.
    async fn poll_job(&self, job_id: &str, location: &str) -> Result<Value, Error> {
        let deadline = Instant::now() + crate::DATASOURCE_TIMEOUT_QUERY;

        loop {
            if Instant::now() > deadline {
                return Err(Error::Internal("BigQuery job polling timed out".into()));
            }

            tokio::time::sleep(std::time::Duration::from_millis(500)).await;

            let mut url = format!(
                "{}/projects/{}/jobs/{job_id}",
                self.api_base, self.billing_project
            );
            if !location.is_empty() {
                url.push_str(&format!("?location={location}"));
            }

            let response = self
                .auth
                .send(|t| t.authorize(self.client.get(&url)))
                .await
                .map_err(|e| {
                    e.into_error(|e| Error::Internal(format!("BigQuery poll failed: {e}")))
                })?;

            let (_status_code, body) = response
                .read_json(|e| {
                    Error::Internal(format!("Failed to parse BigQuery poll response: {e}"))
                })
                .await?;

            let state = body
                .get("status")
                .and_then(|s| s.get("state"))
                .and_then(|s| s.as_str())
                .unwrap_or("");

            if state == "DONE" {
                // Check for errors
                if let Some(err) = body.get("status").and_then(|s| s.get("errorResult")) {
                    let msg = err
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("BigQuery job failed");
                    return Err(Error::Internal(msg.to_string()));
                }
                return Ok(body);
            }
        }
    }

    /// Fetch query results from a completed job: every page, up to the row
    /// limit. A page is limited by size too, so one request can return fewer
    /// rows than were asked for, with a token for the rest.
    async fn get_query_results(
        &self,
        job_id: &str,
        location: &str,
        limit: Option<u32>,
        offset: Option<u32>,
        job_body: &Value,
    ) -> Result<Value, Error> {
        let effective_limit = limit.unwrap_or(1000) as usize;
        let effective_offset = offset.unwrap_or(0);

        let url = format!(
            "{}/projects/{}/queries/{job_id}",
            self.api_base, self.billing_project
        );
        let mut request = ResultsPageRequest {
            url,
            location: location.to_string(),
            max_results: effective_limit as u64,
            start: PageStart::Index(u64::from(effective_offset)),
        };

        let mut results_body = fetch_results_page(&self.client, &self.auth, &request).await?;
        let mut rows = take_rows(&mut results_body);
        let mut token = page_token(&results_body);

        while let Some(next) = token {
            if rows.len() >= effective_limit {
                break;
            }
            request.max_results = (effective_limit - rows.len()) as u64;
            request.start = PageStart::Token(next);
            let mut page = fetch_results_page(&self.client, &self.auth, &request).await?;
            let page_rows = take_rows(&mut page);
            token = next_page_token(&page, &request, page_rows.len())?;
            rows.extend(page_rows);
        }

        results_body["rows"] = Value::Array(rows);

        // Merge statistics from the job body into the results
        if let Some(stats) = job_body.get("statistics") {
            results_body["statistics"] = stats.clone();
        }

        Ok(results_body)
    }
}

/// Where a page of results starts.
enum PageStart {
    /// The first request: a row offset.
    Index(u64),
    /// Every later one: the token the previous page returned.
    Token(String),
}

struct ResultsPageRequest {
    url: String,
    location: String,
    max_results: u64,
    start: PageStart,
}

/// Fetch one page of results, within the query timeout.
async fn fetch_results_page(
    client: &reqwest::Client,
    auth: &RequestAuth,
    request: &ResultsPageRequest,
) -> Result<Value, Error> {
    let mut query = vec![("maxResults", request.max_results.to_string())];
    match &request.start {
        PageStart::Index(index) => query.push(("startIndex", index.to_string())),
        PageStart::Token(token) => query.push(("pageToken", token.clone())),
    }
    if !request.location.is_empty() {
        query.push(("location", request.location.clone()));
    }

    tokio::time::timeout(crate::DATASOURCE_TIMEOUT_QUERY, async {
        let response = auth
            .send(|t| t.authorize(client.get(&request.url).query(&query)))
            .await
            .map_err(|e| {
                e.into_error(|e| Error::Internal(format!("BigQuery get results failed: {e}")))
            })?;
        let (status_code, body) = response
            .read_json(|e| {
                Error::Internal(format!("Failed to parse BigQuery results response: {e}"))
            })
            .await?;
        if status_code.is_client_error() || status_code.is_server_error() {
            return Err(Error::Internal(extract_bigquery_error(&body)));
        }
        Ok(body)
    })
    .await
    .map_err(|_| {
        Error::Internal(format!(
            "BigQuery results fetch timed out after {}s",
            crate::DATASOURCE_TIMEOUT_QUERY.as_secs()
        ))
    })?
}

fn take_rows(page: &mut Value) -> Vec<Value> {
    match page.get_mut("rows").map(Value::take) {
        Some(Value::Array(rows)) => rows,
        _ => Vec::new(),
    }
}

fn page_token(page: &Value) -> Option<String> {
    page.get("pageToken")
        .and_then(|t| t.as_str())
        .filter(|t| !t.is_empty())
        .map(String::from)
}

/// The token for the page after `page`, fetched by `request`. A page with no
/// rows that returns the token it was asked with cannot make progress.
fn next_page_token(
    page: &Value,
    request: &ResultsPageRequest,
    rows: usize,
) -> Result<Option<String>, Error> {
    let next = page_token(page);
    match (&request.start, &next) {
        (PageStart::Token(sent), Some(next)) if rows == 0 && sent == next => Err(Error::Internal(
            "BigQuery returned an empty result page that does not advance".into(),
        )),
        _ => Ok(next),
    }
}

#[async_trait::async_trait]
impl DatasourceProvider for BigQueryProvider {
    async fn test_connection(&self) -> kyomi_connect_protocol::Result<bool> {
        let url = format!(
            "{}/projects/{}/queries",
            self.api_base, self.billing_project
        );

        let body = serde_json::json!({
            "query": "SELECT 1",
            "useLegacySql": false,
            "maxResults": 1,
        });

        let response = tokio::time::timeout(
            crate::DATASOURCE_TIMEOUT_CONNECT,
            self.auth.send(|t| {
                t.authorize(self.client.post(&url))
                    .header("Content-Type", "application/json")
                    .json(&body)
            }),
        )
        .await
        .map_err(|_| {
            Error::Internal(format!(
                "BigQuery test connection timed out after {}s",
                crate::DATASOURCE_TIMEOUT_CONNECT.as_secs()
            ))
        })?
        .map_err(|e| {
            e.into_error(|e| Error::Internal(format!("BigQuery test connection failed: {e}")))
        })?;

        let (status_code, response_body) = response
            .read_json(|e| {
                Error::Internal(format!(
                    "Failed to parse BigQuery test connection response: {e}"
                ))
            })
            .await?;
        if status_code.is_client_error() || status_code.is_server_error() {
            let msg = extract_bigquery_error(&response_body);
            return Err(Error::Internal(format!(
                "BigQuery test connection failed: {msg}"
            )));
        }

        Ok(true)
    }

    async fn execute_query(
        &self,
        sql: &str,
        limit: Option<u32>,
        offset: Option<u32>,
        include_total: bool,
        job_id: Option<&str>,
    ) -> kyomi_connect_protocol::Result<QueryResult> {
        let start = Instant::now();

        tracing::debug!(
            sql = %sql.chars().take(200).collect::<String>(),
            job_id = job_id,
            "Executing BigQuery query"
        );

        // When job_id is provided, skip job submission and fetch results directly
        // using the cached job.  When absent, submit a new job to get a fresh
        // job_id.  Either way we end up with (actual_job_id, result_value).
        let (actual_job_id, result) = if let Some(id) = job_id {
            tracing::debug!(job_id = id, "BigQuery: resuming from cached job_id");
            // No job_body available when resuming — pass empty Value so the
            // statistics merge in get_query_results is a no-op.  The
            // totalBytesProcessed fallback path in execute_query handles stats.
            let empty_body = serde_json::Value::Object(serde_json::Map::new());
            match self
                .get_query_results(id, "", limit, offset, &empty_body)
                .await
            {
                Ok(r) => (id.to_string(), r),
                Err(e) => {
                    tracing::error!(error = %e, job_id = id, "BigQuery cached-job fetch error");
                    return Ok(QueryResult {
                        status: QueryStatus::Error,
                        columns: None,
                        total_rows: None,
                        has_more: false,
                        bytes_processed: None,
                        execution_time_ms: Some(start.elapsed().as_millis() as i64),
                        error: Some(e.to_string()),
                        record_batch: None,
                        job_id: None,
                    });
                }
            }
        } else {
            // Submit a new job and wait for it to complete.
            match self.submit_query_job(sql, false).await {
                Ok((new_job_id, location, job_body)) => {
                    match self
                        .get_query_results(&new_job_id, &location, limit, offset, &job_body)
                        .await
                    {
                        Ok(r) => (new_job_id, r),
                        Err(e) => {
                            tracing::error!(error = %e, "BigQuery query error");
                            return Ok(QueryResult {
                                status: QueryStatus::Error,
                                columns: None,
                                total_rows: None,
                                has_more: false,
                                bytes_processed: None,
                                execution_time_ms: Some(start.elapsed().as_millis() as i64),
                                error: Some(e.to_string()),
                                record_batch: None,
                                job_id: None,
                            });
                        }
                    }
                }
                Err(e) => {
                    tracing::error!(error = %e, "BigQuery job submission error");
                    return Ok(QueryResult {
                        status: QueryStatus::Error,
                        columns: None,
                        total_rows: None,
                        has_more: false,
                        bytes_processed: None,
                        execution_time_ms: Some(start.elapsed().as_millis() as i64),
                        error: Some(e.to_string()),
                        record_batch: None,
                        job_id: None,
                    });
                }
            }
        };

        // Extract column metadata from schema.fields
        let fields = schema_fields(&result);
        let columns: Vec<ColumnInfo> = fields.iter().map(bigquery_column).collect();

        // Build Arrow RecordBatch (the sole data path — JSON rows are not populated).
        // We iterate result["rows"] directly so bigquery_row_to_arrow can access
        // the native f[].v cell structure it expects.
        let mut arrow_builder = if !columns.is_empty() {
            Some(crate::arrow_builder::ArrowResultBuilder::new(&columns))
        } else {
            None
        };

        if let Some(ref mut builder) = arrow_builder
            && let Some(raw_rows) = result.get("rows").and_then(|r| r.as_array())
        {
            for bq_row in raw_rows {
                bigquery_row_to_arrow(bq_row, &columns, fields, builder);
            }
        }

        let record_batch = match crate::arrow_builder::finish_query_batch(arrow_builder, "BigQuery")
        {
            Ok(batch) => batch,
            Err(e) => return Ok(QueryResult::error(e)),
        };

        // Extract total rows from the query response (available at zero cost
        // from the BigQuery API — only conditionally populated based on caller).
        let total_rows = if include_total {
            result.get("totalRows").and_then(|v| {
                v.as_str()
                    .and_then(|s| s.parse::<i64>().ok())
                    .or_else(|| v.as_i64())
            })
        } else {
            None
        };

        // Extract bytes processed from job statistics
        let bytes_processed = result
            .get("statistics")
            .and_then(|s| s.get("query"))
            .and_then(|q| q.get("totalBytesProcessed"))
            .and_then(|v| {
                v.as_str()
                    .and_then(|s| s.parse::<i64>().ok())
                    .or_else(|| v.as_i64())
            })
            .or_else(|| {
                // Also check top-level totalBytesProcessed
                result.get("totalBytesProcessed").and_then(|v| {
                    v.as_str()
                        .and_then(|s| s.parse::<i64>().ok())
                        .or_else(|| v.as_i64())
                })
            });

        let effective_limit = limit.unwrap_or(1000);
        let row_count = record_batch.as_ref().map_or(0, |b| b.num_rows());
        let has_more = row_count == effective_limit as usize;
        let execution_time_ms = start.elapsed().as_millis() as i64;

        Ok(QueryResult {
            status: QueryStatus::Success,
            columns: Some(columns),
            total_rows,
            has_more,
            bytes_processed,
            execution_time_ms: Some(execution_time_ms),
            error: None,
            record_batch,
            job_id: Some(actual_job_id),
        })
    }

    async fn execute_query_stream_arrow(
        &self,
        sql: &str,
        _limit: Option<u32>,
        _offset: Option<u32>,
        _include_total: bool,
        chunk_size: Option<u32>,
    ) -> kyomi_connect_protocol::Result<kyomi_connect_protocol::ArrowStream> {
        use std::time::Instant;

        use crate::arrow_builder::ArrowResultBuilder;
        use kyomi_connect_protocol::ArrowStreamEvent;

        let start = Instant::now();
        let page_size = chunk_size.unwrap_or(10000);

        // Clone the fields needed by the spawned task — &self cannot cross spawn.
        let client = self.client.clone();
        let auth = self.auth.clone();
        let api_base = self.api_base.clone();
        let billing_project = self.billing_project.clone();
        let sql = sql.to_string();

        tracing::debug!(
            sql = %sql.chars().take(200).collect::<String>(),
            "BigQuery: starting Arrow stream"
        );

        let (tx, stream) = super::sqlx_common::make_arrow_stream_channel();

        tokio::spawn(async move {
            // Submit the BigQuery job and wait for it to complete.
            let (job_id, location, job_body) = {
                let body = serde_json::json!({
                    "query": sql,
                    "useLegacySql": false,
                });

                let url = format!("{api_base}/projects/{billing_project}/queries");

                let resp = match tokio::time::timeout(
                    crate::DATASOURCE_TIMEOUT_QUERY,
                    auth.send(|t| {
                        t.authorize(client.post(&url))
                            .header("Content-Type", "application/json")
                            .json(&body)
                    }),
                )
                .await
                {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => {
                        let _ = tx
                            .send(Err(e.into_error(|e| {
                                Error::Internal(format!("BigQuery job submission failed: {e}"))
                            })))
                            .await;
                        return;
                    }
                    Err(_) => {
                        let _ = tx
                            .send(Err(Error::Internal(format!(
                                "BigQuery job submission timed out after {}s",
                                crate::DATASOURCE_TIMEOUT_QUERY.as_secs()
                            ))))
                            .await;
                        return;
                    }
                };

                let (status_code, response_body) = match resp
                    .read_json(|e| {
                        Error::Internal(format!("Failed to parse BigQuery submit response: {e}"))
                    })
                    .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                };
                if status_code.is_client_error() || status_code.is_server_error() {
                    let msg = extract_bigquery_error(&response_body);
                    let _ = tx.send(Err(Error::Internal(msg))).await;
                    return;
                }

                let job_id = response_body
                    .get("jobReference")
                    .and_then(|r| r.get("jobId"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let location = response_body
                    .get("jobReference")
                    .and_then(|r| r.get("location"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();

                if job_id.is_empty() {
                    let _ = tx
                        .send(Err(Error::Internal(
                            "BigQuery response missing jobId".into(),
                        )))
                        .await;
                    return;
                }

                // Poll until DONE if not already complete.
                let job_state = response_body
                    .get("status")
                    .and_then(|s| s.get("state"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();

                let completed_body = if job_state == "DONE" {
                    if let Some(err) = response_body
                        .get("status")
                        .and_then(|s| s.get("errorResult"))
                    {
                        let msg = err
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("BigQuery job failed")
                            .to_string();
                        let _ = tx.send(Err(Error::Internal(msg))).await;
                        return;
                    }
                    response_body
                } else {
                    // Inline polling loop (avoids &self borrow).
                    let deadline = Instant::now() + crate::DATASOURCE_TIMEOUT_QUERY;
                    loop {
                        if Instant::now() > deadline {
                            let _ = tx
                                .send(Err(Error::Internal(
                                    "BigQuery job polling timed out".into(),
                                )))
                                .await;
                            return;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

                        let mut poll_url =
                            format!("{api_base}/projects/{billing_project}/jobs/{job_id}");
                        if !location.is_empty() {
                            poll_url.push_str(&format!("?location={location}"));
                        }

                        let poll_resp =
                            match auth.send(|t| t.authorize(client.get(&poll_url))).await {
                                Ok(r) => r,
                                Err(e) => {
                                    let _ = tx
                                        .send(Err(e.into_error(|e| {
                                            Error::Internal(format!("BigQuery poll failed: {e}"))
                                        })))
                                        .await;
                                    return;
                                }
                            };

                        let (_poll_status, poll_body) = match poll_resp
                            .read_json(|e| {
                                Error::Internal(format!(
                                    "Failed to parse BigQuery poll response: {e}"
                                ))
                            })
                            .await
                        {
                            Ok(v) => v,
                            Err(e) => {
                                let _ = tx.send(Err(e)).await;
                                return;
                            }
                        };

                        let state = poll_body
                            .get("status")
                            .and_then(|s| s.get("state"))
                            .and_then(|s| s.as_str())
                            .unwrap_or("");

                        if state == "DONE" {
                            if let Some(err) =
                                poll_body.get("status").and_then(|s| s.get("errorResult"))
                            {
                                let msg = err
                                    .get("message")
                                    .and_then(|m| m.as_str())
                                    .unwrap_or("BigQuery job failed")
                                    .to_string();
                                let _ = tx.send(Err(Error::Internal(msg))).await;
                                return;
                            }
                            break poll_body;
                        }
                    }
                };

                // Extract bytes_processed from job statistics.
                let bytes_processed = completed_body
                    .get("statistics")
                    .and_then(|s| s.get("query"))
                    .and_then(|q| q.get("totalBytesProcessed"))
                    .and_then(|v| {
                        v.as_str()
                            .and_then(|s| s.parse::<i64>().ok())
                            .or_else(|| v.as_i64())
                    });

                (job_id, location, (completed_body, bytes_processed))
            };

            let (job_body, bytes_processed) = job_body;

            // Page through the results: the first request by row index, each
            // later one by the token the previous page returned.
            let mut columns: Vec<crate::provider::ColumnInfo> = Vec::new();
            let mut schema_sent = false;
            let mut chunk_index: u32 = 0;
            let mut total_rows_returned: u64 = 0;
            let mut request = ResultsPageRequest {
                url: format!("{api_base}/projects/{billing_project}/queries/{job_id}"),
                location: location.clone(),
                max_results: u64::from(page_size),
                start: PageStart::Index(0),
            };

            loop {
                let mut page = match fetch_results_page(&client, &auth, &request).await {
                    Ok(page) => page,
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                };

                // Merge statistics on first page.
                if !schema_sent && let Some(stats) = job_body.get("statistics") {
                    page["statistics"] = stats.clone();
                }

                // Extract/validate schema from this page.
                let fields = schema_fields(&page);
                let page_columns: Vec<crate::provider::ColumnInfo> =
                    fields.iter().map(bigquery_column).collect();

                let raw_rows = page
                    .get("rows")
                    .and_then(|r| r.as_array())
                    .cloned()
                    .unwrap_or_default();

                if !schema_sent {
                    // First page — establish schema and send Schema event.
                    columns = page_columns;
                    let builder = ArrowResultBuilder::new(&columns);
                    let schema_ipc = match super::sqlx_common::schema_to_ipc_bytes(builder.schema())
                    {
                        Ok(bytes) => bytes,
                        Err(e) => {
                            let _ = tx
                                .send(Err(Error::Internal(format!(
                                    "Arrow schema serialization error: {e}"
                                ))))
                                .await;
                            return;
                        }
                    };

                    if tx
                        .send(Ok(ArrowStreamEvent::Schema {
                            schema_ipc,
                            columns: columns.clone(),
                            total_rows: None,
                        }))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    schema_sent = true;
                } else if page_columns.len() != columns.len() {
                    // Schema changed between pages — this should never happen for BQ.
                    let _ = tx
                        .send(Err(Error::Internal(
                            "BigQuery schema changed between result pages".into(),
                        )))
                        .await;
                    return;
                }

                let rows_in_page = raw_rows.len();

                if rows_in_page > 0 {
                    let mut builder = ArrowResultBuilder::new(&columns);
                    for bq_row in &raw_rows {
                        bigquery_row_to_arrow(bq_row, &columns, fields, &mut builder);
                    }
                    match builder.finish_to_ipc() {
                        Ok(ipc_bytes) => {
                            if tx
                                .send(Ok(ArrowStreamEvent::Batch {
                                    ipc_bytes,
                                    chunk_index,
                                }))
                                .await
                                .is_err()
                            {
                                return;
                            }
                            chunk_index += 1;
                        }
                        Err(e) => {
                            let _ = tx
                                .send(Err(Error::Internal(format!(
                                    "Arrow IPC serialization error: {e}"
                                ))))
                                .await;
                            return;
                        }
                    }
                    total_rows_returned += rows_in_page as u64;
                }

                match next_page_token(&page, &request, rows_in_page) {
                    Ok(Some(token)) => request.start = PageStart::Token(token),
                    Ok(None) => break,
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                }
            }

            // If schema was never sent (zero rows), send an empty schema.
            if !schema_sent {
                let empty_builder = ArrowResultBuilder::new(&[]);
                let schema_ipc =
                    match super::sqlx_common::schema_to_ipc_bytes(empty_builder.schema()) {
                        Ok(bytes) => bytes,
                        Err(e) => {
                            let _ = tx
                                .send(Err(Error::Internal(format!(
                                    "Arrow schema serialization error: {e}"
                                ))))
                                .await;
                            return;
                        }
                    };
                let _ = tx
                    .send(Ok(ArrowStreamEvent::Schema {
                        schema_ipc,
                        columns: Vec::new(),
                        total_rows: None,
                    }))
                    .await;
            }

            let execution_time_ms = start.elapsed().as_millis() as i64;
            let _ = tx
                .send(Ok(ArrowStreamEvent::Complete {
                    execution_time_ms: Some(execution_time_ms),
                    bytes_processed,
                    total_chunks: chunk_index,
                    total_rows_returned,
                }))
                .await;
        });

        Ok(stream)
    }

    async fn dry_run(&self, sql: &str) -> kyomi_connect_protocol::Result<DryRunResult> {
        match self.run_query(sql, None, None, true).await {
            Ok(result) => {
                // Extract bytes processed from dry-run result
                let bytes_processed = result
                    .get("statistics")
                    .and_then(|s| s.get("query"))
                    .and_then(|q| q.get("totalBytesProcessed"))
                    .and_then(|v| {
                        v.as_str()
                            .and_then(|s| s.parse::<i64>().ok())
                            .or_else(|| v.as_i64())
                    })
                    .or_else(|| {
                        result.get("totalBytesProcessed").and_then(|v| {
                            v.as_str()
                                .and_then(|s| s.parse::<i64>().ok())
                                .or_else(|| v.as_i64())
                        })
                    })
                    .unwrap_or(0);

                let message = format!(
                    "Query valid. Estimated {} bytes processed.",
                    format_bytes(bytes_processed)
                );
                Ok(DryRunResult::success(message))
            }
            Err(e) => {
                let error_msg = e.to_string();
                let (line, column) = parse_bigquery_error_location(&error_msg);
                Ok(DryRunResult::failure(error_msg, line, column))
            }
        }
    }

    async fn list_projects(&self) -> kyomi_connect_protocol::Result<Vec<String>> {
        self.list_active_projects().await
    }

    async fn close(&self) {
        // Stateless REST API -- no persistent connection to close.
        tracing::debug!("BigQuery provider closed (stateless REST)");
    }
}

// ---------------------------------------------------------------------------
// Auth helpers
// ---------------------------------------------------------------------------

/// Extract the Google OAuth access token from the user context.
///
/// The token lives at `oauth_data.google_oauth_tokens.access_token`.
pub(crate) fn resolve_kyomi_oauth_token(
    user_context: Option<&UserContext>,
) -> Result<String, Error> {
    let ctx = user_context.ok_or_else(|| {
        Error::Provider("BigQuery kyomi_oauth mode requires user context with OAuth data".into())
    })?;

    let oauth_data = ctx.oauth_data.as_ref().ok_or_else(|| {
        Error::Provider(
            "BigQuery kyomi_oauth mode requires Google OAuth data in user context".into(),
        )
    })?;

    oauth_data
        .get("google_oauth_tokens")
        .and_then(|t| t.get("access_token"))
        .and_then(|t| t.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .ok_or_else(|| {
            Error::Provider(
                "BigQuery kyomi_oauth: missing access_token in google_oauth_tokens".into(),
            )
        })
}

/// Resolve a BigQuery access token based on the configured auth mode.
///
/// This is the single entry point for any code that needs a GCP access token
/// (catalog refresh, query execution, project discovery, etc.).
/// It handles every auth mode: kyomi_oauth, enterprise_oauth, service_account
/// and adc.
///
/// The token comes from the shared cache and can have as little as five
/// minutes left, where it used to be a fresh one with about an hour. A task
/// that runs longer must call this again instead of holding the token.
pub async fn resolve_access_token(
    connection_config: &Value,
    credentials: &Value,
    user_context: Option<&UserContext>,
) -> Result<String, Error> {
    Ok(
        resolve_google_access(connection_config, credentials, user_context)
            .await?
            .token,
    )
}

/// Resolve a BigQuery access token together with the quota project to send
/// with it, for code that calls Google's APIs without building a provider
/// (Kyomi's BigQuery catalog indexer).
///
/// For `adc` the token comes from Application Default Credentials and carries
/// the credential's `quota_project_id`. For every other mode it is exactly the
/// token [`resolve_access_token`] returns, with no quota project.
///
/// The token comes from the shared cache and can have as little as five
/// minutes left. A task that runs longer must call this again instead of
/// holding the token.
pub async fn resolve_google_access(
    connection_config: &Value,
    credentials: &Value,
    user_context: Option<&UserContext>,
) -> Result<GoogleAccessToken, Error> {
    resolve_google_access_with(
        connection_config,
        credentials,
        user_context,
        &AdcEndpoints::google(),
    )
    .await
}

/// [`resolve_google_access`] with the ADC endpoints given (tests only pass
/// anything but Google's).
pub(crate) async fn resolve_google_access_with(
    connection_config: &Value,
    credentials: &Value,
    user_context: Option<&UserContext>,
    endpoints: &AdcEndpoints,
) -> Result<GoogleAccessToken, Error> {
    let source = TokenSource::for_connection(
        crate::http_client()?,
        endpoints.clone(),
        connection_config,
        credentials,
        user_context,
    )?;
    Ok(source.access().await?.access)
}

/// A parsed GCP service account key. Only the fields Kyomi uses are read; in
/// particular `token_uri` (and any other URL in the file) is ignored.
pub(crate) struct ServiceAccountKey {
    client_email: String,
    private_key: String,
    project_id: Option<String>,
}

impl std::fmt::Debug for ServiceAccountKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceAccountKey")
            .field("client_email", &self.client_email)
            .field("private_key", &"[REDACTED]")
            .field("project_id", &self.project_id)
            .finish()
    }
}

impl ServiceAccountKey {
    /// Read the key fields from a parsed key file.
    pub(crate) fn from_value(sa_json: &Value) -> Result<Self, Error> {
        let client_email = sa_json
            .get("client_email")
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::Provider("Service account JSON missing client_email".into()))?;

        let private_key = sa_json
            .get("private_key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::Provider("Service account JSON missing private_key".into()))?;

        let project_id = sa_json
            .get("project_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        Ok(Self {
            client_email: client_email.to_string(),
            private_key: private_key.to_string(),
            project_id: Some(project_id).filter(|p| !p.is_empty()),
        })
    }

    /// Read the key from a connection's `service_account_json`.
    pub(crate) fn from_connection_config(connection_config: &Value) -> Result<Self, Error> {
        let sa_json_str = connection_config
            .get("service_account_json")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                Error::Provider(
                    "BigQuery service_account mode requires service_account_json in connection config"
                        .into(),
                )
            })?;

        let sa_json: Value = serde_json::from_str(sa_json_str)
            .map_err(|e| Error::Provider(format!("Invalid service_account_json: {e}")))?;

        Self::from_value(&sa_json)
    }

    /// The token cache entry for this key's access tokens: a hash of the key
    /// and the scopes, never the key itself.
    pub(crate) fn cache_key(&self, scopes: &str) -> google_adc::AdcCacheKey {
        google_adc::AdcCacheKey::for_service_account(&self.client_email, &self.private_key, scopes)
    }

    /// The key's `project_id`, when it has one.
    pub(crate) fn project_id(&self) -> Option<&str> {
        self.project_id.as_deref()
    }
}

/// Sign the RS256 JWT that is exchanged for an access token. `scope` is the
/// space-separated scope claim; the audience is always [`GOOGLE_TOKEN_URL`].
pub(crate) fn sign_service_account_jwt(
    key: &ServiceAccountKey,
    scope: &str,
) -> Result<String, Error> {
    let now = chrono::Utc::now().timestamp();
    let claims = serde_json::json!({
        "iss": key.client_email,
        "scope": scope,
        "aud": GOOGLE_TOKEN_URL,
        "iat": now,
        "exp": now + 3600,
    });

    let encoding_key = jsonwebtoken::EncodingKey::from_rsa_pem(key.private_key.as_bytes())
        .map_err(|e| {
            Error::Internal(format!("Failed to parse service account private key: {e}"))
        })?;

    let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    jsonwebtoken::encode(&header, &claims, &encoding_key)
        .map_err(|e| Error::Internal(format!("Failed to sign service account JWT: {e}")))
}

/// Parse a GCP service account JSON and exchange a signed JWT for an access
/// token.
///
/// Returns `(access_token, project_id)`.
///
/// This is `pub` so the BigQuery access token endpoint can reuse it.
pub async fn exchange_service_account_jwt(
    client: &reqwest::Client,
    connection_config: &Value,
) -> Result<(String, String), Error> {
    exchange_service_account_jwt_with(client, connection_config, &AdcEndpoints::google()).await
}

/// [`exchange_service_account_jwt`] with the token endpoint given. Production
/// always passes Google's; only tests build [`AdcEndpoints`] for a mock server.
pub(crate) async fn exchange_service_account_jwt_with(
    client: &reqwest::Client,
    connection_config: &Value,
    endpoints: &AdcEndpoints,
) -> Result<(String, String), Error> {
    let key = ServiceAccountKey::from_connection_config(connection_config)?;
    let project_id = key.project_id().unwrap_or("").to_string();

    let grant = exchange_service_account_grant(client, &key, endpoints).await?;
    Ok((grant.access_token, project_id))
}

/// Exchange a service account key for an access token (with its lifetime).
pub(crate) async fn exchange_service_account_grant(
    client: &reqwest::Client,
    key: &ServiceAccountKey,
    endpoints: &AdcEndpoints,
) -> Result<TokenGrant, Error> {
    let jwt = sign_service_account_jwt(key, &BIGQUERY_SCOPES.join(" "))?;

    post_token_form(
        client,
        endpoints.token_url(),
        &[("grant_type", JWT_BEARER_GRANT), ("assertion", &jwt)],
    )
    .await
    .map_err(service_account_exchange_error)
}

/// The `service_account` mode's error texts for a failed exchange.
fn service_account_exchange_error(error: GrantError) -> Error {
    match error {
        GrantError::Timeout => Error::Internal("Service account token exchange timed out".into()),
        GrantError::Network(e) => {
            Error::Internal(format!("Service account token exchange HTTP failed: {e}"))
        }
        GrantError::Unreadable(e) => {
            Error::Internal(format!("Failed to parse token exchange response: {e}"))
        }
        GrantError::Rejected { description, .. } => Error::Internal(format!(
            "Service account token exchange failed: {}",
            description.as_deref().unwrap_or("Token exchange failed")
        )),
        GrantError::MissingToken => {
            Error::Internal("Token exchange response missing access_token".into())
        }
    }
}

/// The field descriptions of a response's `schema.fields`.
fn schema_fields(response: &Value) -> &[Value] {
    response
        .get("schema")
        .and_then(|s| s.get("fields"))
        .and_then(|f| f.as_array())
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// The column a schema field describes. An array column is shown as text,
/// whatever its element type.
fn bigquery_column(field: &Value) -> crate::provider::ColumnInfo {
    let name = field.get("name").and_then(|n| n.as_str()).unwrap_or("?");
    let type_name = field.get("type").and_then(|t| t.as_str()).unwrap_or("");
    crate::provider::ColumnInfo {
        name: name.to_string(),
        col_type: if is_repeated(field) {
            crate::provider::SimpleType::String
        } else {
            crate::type_mapping::map_bigquery_type(type_name)
        },
    }
}

fn is_repeated(field: &Value) -> bool {
    field.get("mode").and_then(|m| m.as_str()) == Some("REPEATED")
}

fn is_record(field: &Value) -> bool {
    matches!(
        field.get("type").and_then(|t| t.as_str()),
        Some("RECORD" | "STRUCT")
    )
}

/// Convert a BigQuery JSON row (from the `rows[].f[].v` structure) directly
/// to Arrow column builders.
///
/// Each `bq_row` is expected to be a JSON object with an `"f"` array whose
/// elements have a `"v"` field containing the cell value. Uses [`SimpleType`]
/// from `columns` to guide type-aware conversion via the shared
/// [`crate::arrow_builder::json_value_to_arrow`]. Arrays and records arrive in
/// that same `f`/`v` wrapping, so `fields` is used to write them as plain JSON.
pub(crate) fn bigquery_row_to_arrow(
    bq_row: &Value,
    columns: &[crate::provider::ColumnInfo],
    fields: &[Value],
    builder: &mut crate::arrow_builder::ArrowResultBuilder,
) {
    let cells = bq_row.get("f").and_then(|f| f.as_array());

    for (idx, col) in columns.iter().enumerate() {
        let value = cells
            .and_then(|c| c.get(idx))
            .and_then(|cell| cell.get("v"))
            .unwrap_or(&Value::Null);

        match fields.get(idx) {
            Some(field) if !value.is_null() && (is_repeated(field) || is_record(field)) => {
                let plain = plain_json(value, field, is_repeated(field));
                crate::arrow_builder::json_value_to_arrow(&plain, col.col_type, builder, idx);
            }
            _ => crate::arrow_builder::json_value_to_arrow(value, col.col_type, builder, idx),
        }
    }
    builder.finish_row();
}

/// One value inside an array or record, unwrapped from BigQuery's `f`/`v` form.
fn plain_json(value: &Value, field: &Value, repeated: bool) -> Value {
    if value.is_null() {
        return Value::Null;
    }
    if repeated {
        return match value.as_array() {
            Some(items) => items
                .iter()
                .map(|item| plain_json(item.get("v").unwrap_or(&Value::Null), field, false))
                .collect(),
            None => value.clone(),
        };
    }
    if is_record(field) {
        let names = field.get("fields").and_then(|f| f.as_array());
        let cells = value.get("f").and_then(|f| f.as_array());
        return match (names, cells) {
            (Some(names), Some(cells)) => Value::Object(
                names
                    .iter()
                    .zip(cells)
                    .map(|(inner, cell)| {
                        let name = inner.get("name").and_then(|n| n.as_str()).unwrap_or("?");
                        let value = cell.get("v").unwrap_or(&Value::Null);
                        (
                            name.to_string(),
                            plain_json(value, inner, is_repeated(inner)),
                        )
                    })
                    .collect(),
            ),
            _ => value.clone(),
        };
    }
    let Some(text) = value.as_str() else {
        return value.clone();
    };
    let typed = match field.get("type").and_then(|t| t.as_str()) {
        Some("INTEGER" | "INT64") => text.parse::<i64>().ok().map(Value::from),
        Some("FLOAT" | "FLOAT64") => text
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number),
        Some("BOOLEAN" | "BOOL") => text.parse::<bool>().ok().map(Value::Bool),
        Some("TIMESTAMP") => text
            .parse::<f64>()
            .ok()
            .and_then(|seconds| {
                chrono::DateTime::from_timestamp_micros((seconds * 1_000_000.0).round() as i64)
            })
            .map(|t| Value::String(t.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))),
        _ => None,
    };
    typed.unwrap_or_else(|| value.clone())
}

// ---------------------------------------------------------------------------
// Error parsing helpers
// ---------------------------------------------------------------------------

/// Extract a human-readable error message from a BigQuery API error response.
fn extract_bigquery_error(response: &Value) -> String {
    // Try error.message first (standard Jobs API error format)
    if let Some(msg) = response
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(|m| m.as_str())
    {
        return msg.to_string();
    }

    // Try error.errors[0].message (alternative format)
    if let Some(msg) = response
        .get("error")
        .and_then(|e| e.get("errors"))
        .and_then(|e| e.as_array())
        .and_then(|arr| arr.first())
        .and_then(|e| e.get("message"))
        .and_then(|m| m.as_str())
    {
        return msg.to_string();
    }

    // Fall back to status.errorResult.message (job-level error)
    if let Some(msg) = response
        .get("status")
        .and_then(|s| s.get("errorResult"))
        .and_then(|e| e.get("message"))
        .and_then(|m| m.as_str())
    {
        return msg.to_string();
    }

    "Unknown BigQuery error".to_string()
}

/// Regex for BigQuery error location pattern `[line:column]`, compiled once.
static BIGQUERY_LOCATION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[(\d+):(\d+)\]").expect("BigQuery location regex"));

/// Parse BigQuery error message for line and column location.
///
/// BigQuery format: `"Syntax error at [3:15]"`
fn parse_bigquery_error_location(error_msg: &str) -> (Option<u32>, Option<u32>) {
    BIGQUERY_LOCATION_RE
        .captures(error_msg)
        .map(|caps| {
            let line = caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok());
            let col = caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok());
            (line, col)
        })
        .unwrap_or((None, None))
}

/// Format a byte count for display in dry-run messages.
fn format_bytes(bytes: i64) -> String {
    if bytes < 1_000 {
        format!("{bytes}")
    } else if bytes < 1_000_000 {
        format!("{:.1} KB", bytes as f64 / 1_000.0)
    } else if bytes < 1_000_000_000 {
        format!("{:.1} MB", bytes as f64 / 1_000_000.0)
    } else {
        format!("{:.2} GB", bytes as f64 / 1_000_000_000.0)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod partial_results_tests;

#[cfg(test)]
mod tests {
    use super::*;

    // --- Error location parsing ---

    #[test]
    fn parse_error_location_standard() {
        let msg = "Syntax error in SQL query: Unexpected \"FORM\" at [3:15]";
        let (line, col) = parse_bigquery_error_location(msg);
        assert_eq!(line, Some(3));
        assert_eq!(col, Some(15));
    }

    #[test]
    fn parse_error_location_at_beginning() {
        let msg = "[1:1] Syntax error: Expected end of input";
        let (line, col) = parse_bigquery_error_location(msg);
        assert_eq!(line, Some(1));
        assert_eq!(col, Some(1));
    }

    #[test]
    fn parse_error_location_no_match() {
        let msg = "Table not found: project.dataset.table";
        let (line, col) = parse_bigquery_error_location(msg);
        assert_eq!(line, None);
        assert_eq!(col, None);
    }

    #[test]
    fn parse_error_location_large_numbers() {
        let msg = "Error at [100:250]";
        let (line, col) = parse_bigquery_error_location(msg);
        assert_eq!(line, Some(100));
        assert_eq!(col, Some(250));
    }

    // --- extract_bigquery_error ---

    #[test]
    fn extract_error_standard_format() {
        let response = serde_json::json!({
            "error": {
                "code": 400,
                "message": "Syntax error at [1:5]",
                "errors": [{
                    "message": "Syntax error at [1:5]",
                    "domain": "global",
                    "reason": "invalidQuery"
                }]
            }
        });
        assert_eq!(extract_bigquery_error(&response), "Syntax error at [1:5]");
    }

    #[test]
    fn extract_error_job_level_format() {
        let response = serde_json::json!({
            "status": {
                "state": "DONE",
                "errorResult": {
                    "message": "Job failed: table not found",
                    "reason": "notFound"
                }
            }
        });
        assert_eq!(
            extract_bigquery_error(&response),
            "Job failed: table not found"
        );
    }

    #[test]
    fn extract_error_unknown_format() {
        let response = serde_json::json!({"someField": "someValue"});
        assert_eq!(extract_bigquery_error(&response), "Unknown BigQuery error");
    }

    // --- format_bytes ---

    #[test]
    fn format_bytes_small() {
        assert_eq!(format_bytes(500), "500");
    }

    #[test]
    fn format_bytes_kilobytes() {
        assert_eq!(format_bytes(1_500), "1.5 KB");
    }

    #[test]
    fn format_bytes_megabytes() {
        assert_eq!(format_bytes(5_000_000), "5.0 MB");
    }

    #[test]
    fn format_bytes_gigabytes() {
        assert_eq!(format_bytes(2_500_000_000), "2.50 GB");
    }

    #[test]
    fn format_bytes_zero() {
        assert_eq!(format_bytes(0), "0");
    }

    // --- dry_run bytes extraction ---

    /// Verify that `totalBytesProcessed` at the top level of the QueryResponse
    /// is extracted correctly.  The `jobs.query` API returns it there; the
    /// `statistics.query` path is only populated for the Jobs API.
    #[test]
    fn dry_run_extracts_top_level_bytes_processed() {
        // 1_000_000_000 bytes = exactly 1.00 GB under format_bytes' SI rounding.
        let response = serde_json::json!({
            "kind": "bigquery#queryResponse",
            "schema": {},
            "rows": [],
            "totalBytesProcessed": "1000000000"
        });

        let bytes_processed = response
            .get("statistics")
            .and_then(|s| s.get("query"))
            .and_then(|q| q.get("totalBytesProcessed"))
            .and_then(|v| {
                v.as_str()
                    .and_then(|s| s.parse::<i64>().ok())
                    .or_else(|| v.as_i64())
            })
            .or_else(|| {
                response.get("totalBytesProcessed").and_then(|v| {
                    v.as_str()
                        .and_then(|s| s.parse::<i64>().ok())
                        .or_else(|| v.as_i64())
                })
            })
            .unwrap_or(0);

        assert_eq!(bytes_processed, 1_000_000_000_i64);
        assert_eq!(format_bytes(bytes_processed), "1.00 GB");

        let message = format!(
            "Query valid. Estimated {} bytes processed.",
            format_bytes(bytes_processed)
        );
        assert!(
            message.contains("1.00 GB"),
            "Expected GB in message, got: {message}"
        );
    }

    /// Verify that when only the statistics path is present, it is still used.
    #[test]
    fn dry_run_extracts_statistics_path_bytes_processed() {
        let response = serde_json::json!({
            "statistics": {
                "query": {
                    "totalBytesProcessed": "5000000"
                }
            }
        });

        let bytes_processed = response
            .get("statistics")
            .and_then(|s| s.get("query"))
            .and_then(|q| q.get("totalBytesProcessed"))
            .and_then(|v| {
                v.as_str()
                    .and_then(|s| s.parse::<i64>().ok())
                    .or_else(|| v.as_i64())
            })
            .or_else(|| {
                response.get("totalBytesProcessed").and_then(|v| {
                    v.as_str()
                        .and_then(|s| s.parse::<i64>().ok())
                        .or_else(|| v.as_i64())
                })
            })
            .unwrap_or(0);

        assert_eq!(bytes_processed, 5_000_000_i64);
        assert_eq!(format_bytes(bytes_processed), "5.0 MB");
    }

    /// Verify that when neither path is present, bytes_processed falls back to 0.
    #[test]
    fn dry_run_bytes_processed_defaults_to_zero() {
        let response = serde_json::json!({
            "kind": "bigquery#queryResponse",
            "rows": []
        });

        let bytes_processed = response
            .get("statistics")
            .and_then(|s| s.get("query"))
            .and_then(|q| q.get("totalBytesProcessed"))
            .and_then(|v| {
                v.as_str()
                    .and_then(|s| s.parse::<i64>().ok())
                    .or_else(|| v.as_i64())
            })
            .or_else(|| {
                response.get("totalBytesProcessed").and_then(|v| {
                    v.as_str()
                        .and_then(|s| s.parse::<i64>().ok())
                        .or_else(|| v.as_i64())
                })
            })
            .unwrap_or(0);

        assert_eq!(bytes_processed, 0_i64);
    }

    /// The `f`/`v` wrapping of arrays and records, as the `TableRow` reference
    /// of the BigQuery REST API gives it.
    #[test]
    fn arrays_and_records_are_shown_as_plain_json() {
        let response = serde_json::json!({"schema": {"fields": [
            {"name": "tags", "type": "INTEGER", "mode": "REPEATED"},
            {"name": "who", "type": "RECORD", "mode": "NULLABLE", "fields": [
                {"name": "name", "type": "STRING"},
                {"name": "at", "type": "TIMESTAMP"},
                {"name": "flags", "type": "BOOLEAN", "mode": "REPEATED"},
            ]},
            {"name": "rows", "type": "RECORD", "mode": "REPEATED", "fields": [
                {"name": "ratio", "type": "FLOAT"},
            ]},
            {"name": "none", "type": "STRING", "mode": "REPEATED"},
        ]}});
        let row = serde_json::json!({"f": [
            {"v": [{"v": "1"}, {"v": "2"}]},
            {"v": {"f": [{"v": "Ann"}, {"v": "1.7040672E9"}, {"v": [{"v": "true"}]}]}},
            {"v": [{"v": {"f": [{"v": "0.5"}]}}, {"v": {"f": [{"v": null}]}}]},
            {"v": []},
        ]});
        let fields = schema_fields(&response);
        let columns: Vec<ColumnInfo> = fields.iter().map(bigquery_column).collect();
        let mut builder = ArrowResultBuilder::new(&columns);

        bigquery_row_to_arrow(&row, &columns, fields, &mut builder);

        let batch = builder.finish().unwrap();
        let cell =
            |i: usize| arrow::util::display::array_value_to_string(batch.column(i), 0).unwrap();
        assert_eq!(cell(0), "[1,2]");
        assert_eq!(
            cell(1),
            r#"{"at":"2024-01-01T00:00:00Z","flags":[true],"name":"Ann"}"#
        );
        assert_eq!(cell(2), r#"[{"ratio":0.5},{"ratio":null}]"#);
        assert_eq!(cell(3), "[]");
    }

    // --- bigquery_row_to_arrow ---

    use crate::arrow_builder::ArrowResultBuilder;
    use crate::provider::{ColumnInfo, SimpleType};
    use arrow::array::{Array, Date32Array, Float64Array, StringArray, TimestampMicrosecondArray};

    fn make_col(name: &str, col_type: SimpleType) -> ColumnInfo {
        ColumnInfo {
            name: name.to_string(),
            col_type,
        }
    }

    /// Build a BigQuery-format row value: `{"f": [{"v": ...}, ...]}`
    fn bq_row(values: &[serde_json::Value]) -> serde_json::Value {
        let cells: Vec<serde_json::Value> =
            values.iter().map(|v| serde_json::json!({"v": v})).collect();
        serde_json::json!({"f": cells})
    }

    #[test]
    fn bq_timestamp_as_string_not_null() {
        // BigQuery DATETIME columns arrive as "YYYY-MM-DD HH:MM:SS" strings
        let columns = vec![make_col("ts", SimpleType::Timestamp)];
        let mut builder = ArrowResultBuilder::new(&columns);
        let row = bq_row(&[serde_json::json!("2026-01-15 14:30:00")]);
        bigquery_row_to_arrow(&row, &columns, &[], &mut builder);
        let batch = builder.finish().unwrap();
        assert!(
            !batch.column(0).is_null(0),
            "BigQuery DATETIME string must not be null"
        );
        let arr = batch
            .column(0)
            .as_any()
            .downcast_ref::<TimestampMicrosecondArray>()
            .unwrap();
        let expected = chrono::NaiveDate::from_ymd_opt(2026, 1, 15)
            .unwrap()
            .and_hms_opt(14, 30, 0)
            .unwrap()
            .and_utc()
            .timestamp_micros();
        assert_eq!(arr.value(0), expected);
    }

    #[test]
    fn bq_number_as_string_not_null() {
        let columns = vec![make_col("n", SimpleType::Number)];
        let mut builder = ArrowResultBuilder::new(&columns);
        let row = bq_row(&[serde_json::json!("42")]);
        bigquery_row_to_arrow(&row, &columns, &[], &mut builder);
        let batch = builder.finish().unwrap();
        assert!(
            !batch.column(0).is_null(0),
            "BigQuery number-as-string must not be null"
        );
        let arr = batch
            .column(0)
            .as_any()
            .downcast_ref::<Float64Array>()
            .unwrap();
        assert!((arr.value(0) - 42.0).abs() < f64::EPSILON);
    }

    #[test]
    fn bq_null_value_is_null() {
        let columns = vec![make_col("s", SimpleType::String)];
        let mut builder = ArrowResultBuilder::new(&columns);
        let row = bq_row(&[serde_json::Value::Null]);
        bigquery_row_to_arrow(&row, &columns, &[], &mut builder);
        let batch = builder.finish().unwrap();
        assert!(batch.column(0).is_null(0));
    }

    #[test]
    fn bq_string_value_not_null() {
        let columns = vec![make_col("s", SimpleType::String)];
        let mut builder = ArrowResultBuilder::new(&columns);
        let row = bq_row(&[serde_json::json!("hello")]);
        bigquery_row_to_arrow(&row, &columns, &[], &mut builder);
        let batch = builder.finish().unwrap();
        assert!(!batch.column(0).is_null(0));
        let arr = batch
            .column(0)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        assert_eq!(arr.value(0), "hello");
    }

    #[test]
    fn bq_multi_column_row() {
        // BigQuery DATETIME (Timestamp), INT64 (Number), STRING (String)
        let columns = vec![
            make_col("ts", SimpleType::Timestamp),
            make_col("n", SimpleType::Number),
            make_col("s", SimpleType::String),
        ];
        let mut builder = ArrowResultBuilder::new(&columns);
        let row = bq_row(&[
            serde_json::json!("2026-01-15 14:30:00"),
            serde_json::json!("42"),
            serde_json::Value::Null,
        ]);
        bigquery_row_to_arrow(&row, &columns, &[], &mut builder);
        let batch = builder.finish().unwrap();

        assert!(!batch.column(0).is_null(0), "ts must not be null");
        assert!(!batch.column(1).is_null(0), "n must not be null");
        assert!(batch.column(2).is_null(0), "s (null) must be null");

        let arr_n = batch
            .column(1)
            .as_any()
            .downcast_ref::<Float64Array>()
            .unwrap();
        assert!((arr_n.value(0) - 42.0).abs() < f64::EPSILON);
    }

    #[test]
    fn bq_date_value_not_null() {
        let columns = vec![make_col("d", SimpleType::Date)];
        let mut builder = ArrowResultBuilder::new(&columns);
        let row = bq_row(&[serde_json::json!("2026-01-15")]);
        bigquery_row_to_arrow(&row, &columns, &[], &mut builder);
        let batch = builder.finish().unwrap();
        assert!(
            !batch.column(0).is_null(0),
            "BigQuery Date must not be null"
        );
        let arr = batch
            .column(0)
            .as_any()
            .downcast_ref::<Date32Array>()
            .unwrap();
        let epoch = chrono::NaiveDate::from_ymd_opt(1970, 1, 1).unwrap();
        let expected = chrono::NaiveDate::from_ymd_opt(2026, 1, 15)
            .unwrap()
            .signed_duration_since(epoch)
            .num_days() as i32;
        assert_eq!(arr.value(0), expected);
    }

    // --- resolve_kyomi_oauth_token ---

    #[test]
    fn kyomi_oauth_missing_user_context() {
        let result = resolve_kyomi_oauth_token(None);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("user context"), "Error: {err}");
    }

    #[test]
    fn kyomi_oauth_missing_oauth_data() {
        let ctx = UserContext {
            oauth_data: None,
            user_email: "test@example.com".into(),
            workspace_id: "ws-1".into(),
        };
        let result = resolve_kyomi_oauth_token(Some(&ctx));
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("Google OAuth data"), "Error: {err}");
    }

    #[test]
    fn kyomi_oauth_missing_access_token() {
        let ctx = UserContext {
            oauth_data: Some(serde_json::json!({
                "google_oauth_tokens": {}
            })),
            user_email: "test@example.com".into(),
            workspace_id: "ws-1".into(),
        };
        let result = resolve_kyomi_oauth_token(Some(&ctx));
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("missing access_token"), "Error: {err}");
    }

    #[test]
    fn kyomi_oauth_success() {
        let ctx = UserContext {
            oauth_data: Some(serde_json::json!({
                "google_oauth_tokens": {
                    "access_token": "ya29.test-token"
                }
            })),
            user_email: "test@example.com".into(),
            workspace_id: "ws-1".into(),
        };
        let result = resolve_kyomi_oauth_token(Some(&ctx)).expect("should succeed");
        assert_eq!(result, "ya29.test-token");
    }

    // --- Billing project resolution ---

    #[tokio::test]
    async fn billing_project_workspace_config_wins_over_credentials() {
        // Workspace config (connection_config) takes priority over user credentials
        let creds = serde_json::json!({
            "billing_project": "creds-project",
            "oauth_access_token": "test-token",
        });
        let config = serde_json::json!({
            "auth_mode": "enterprise_oauth",
            "billing_project": "workspace-project",
        });

        let provider = BigQueryProvider::new(&config, &creds, None)
            .await
            .expect("should succeed");
        assert_eq!(provider.billing_project, "workspace-project");
    }

    #[tokio::test]
    async fn billing_project_falls_back_to_credentials() {
        // When workspace config has no billing_project, fall back to user credentials
        let creds = serde_json::json!({
            "billing_project": "creds-project",
            "oauth_access_token": "test-token",
        });
        let config = serde_json::json!({
            "auth_mode": "enterprise_oauth",
        });

        let provider = BigQueryProvider::new(&config, &creds, None)
            .await
            .expect("should succeed");
        assert_eq!(provider.billing_project, "creds-project");
    }

    #[tokio::test]
    async fn billing_project_from_connection_config() {
        let creds = serde_json::json!({
            "oauth_access_token": "test-token",
        });
        let config = serde_json::json!({
            "auth_mode": "enterprise_oauth",
            "default_billing_project": "config-project",
        });

        let provider = BigQueryProvider::new(&config, &creds, None)
            .await
            .expect("should succeed");
        assert_eq!(provider.billing_project, "config-project");
    }

    #[tokio::test]
    async fn billing_project_missing_returns_error() {
        let creds = serde_json::json!({
            "oauth_access_token": "test-token",
        });
        let config = serde_json::json!({
            "auth_mode": "enterprise_oauth",
        });

        let result = BigQueryProvider::new(&config, &creds, None).await;
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("billing project"), "Error: {err}");
    }

    #[tokio::test]
    async fn unknown_auth_mode_returns_error() {
        let creds = serde_json::json!({});
        let config = serde_json::json!({
            "auth_mode": "magic_tokens",
            "default_billing_project": "project",
        });

        let result = BigQueryProvider::new(&config, &creds, None).await;
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("magic_tokens"), "Error: {err}");
    }

    #[tokio::test]
    async fn enterprise_oauth_missing_token_returns_error() {
        let creds = serde_json::json!({});
        let config = serde_json::json!({
            "auth_mode": "enterprise_oauth",
            "default_billing_project": "project",
        });

        let result = BigQueryProvider::new(&config, &creds, None).await;
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("oauth_access_token"), "Error: {err}");
    }
}
