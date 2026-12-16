//! Google Application Default Credentials (ADC) for BigQuery (`auth_mode: "adc"`).
//!
//! Resolves an access token from the credentials of the machine running the
//! process, in Google's documented order and nothing else:
//!
//! 1. the file named by `GOOGLE_APPLICATION_CREDENTIALS`;
//! 2. the gcloud well-known file (`$CLOUDSDK_CONFIG/application_default_credentials.json`,
//!    else `~/.config/gcloud/...`, or `%APPDATA%\gcloud\...` on Windows);
//! 3. the GCE/GKE metadata server (`GCE_METADATA_HOST`, bounded by
//!    [`ADC_METADATA_TIMEOUT`]).
//!
//! ## Credential types
//!
//! | `type` in the file | Handling |
//! |--------------------|----------|
//! | `authorized_user` | refresh-token grant for `cloud-platform`, used as-is like the `bq` CLI (Google does not narrow a gcloud login to the BigQuery read-only scopes) |
//! | `service_account` | signed JWT, posted to the fixed Google token endpoint |
//! | `impersonated_service_account` | source token, then IAM Credentials `generateAccessToken` |
//! | metadata server | `computeMetadata/v1/.../token` |
//! | `external_account`, `external_account_authorized_user`, anything else | refused before any request |
//!
//! No URL from a credential file is ever requested: a service-account key's
//! `token_uri` is not parsed, and an impersonation URL is accepted only when
//! it is exactly a Google IAM Credentials `generateAccessToken` URL, after
//! which the request is built from the fixed Google origin.
//!
//! Tokens are cached per credential (SHA-256 of the file bytes plus the
//! scopes, or the metadata host) and reused until they have less than
//! [`TOKEN_EXPIRY_BUFFER_SECS`] left. No token, key or file content is
//! logged, stored in an error or shown by `Debug`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::bigquery::{
    BIGQUERY_SCOPES, GOOGLE_TOKEN_URL, ServiceAccountKey, sign_service_account_jwt,
};
use crate::oauth_refresh::TOKEN_EXPIRY_BUFFER_SECS;
use kyomi_connect_protocol::Error;

/// Total time allowed for the metadata server probe (DNS, connect, response).
pub(crate) const ADC_METADATA_TIMEOUT: Duration = Duration::from_secs(2);

/// `grant_type` of the service-account JWT exchange.
pub(crate) const JWT_BEARER_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

const IAM_CREDENTIALS_BASE: &str = "https://iamcredentials.googleapis.com";
const IAM_CREDENTIALS_HOST: &str = "iamcredentials.googleapis.com";
const IAM_PATH_PREFIX: &str = "/v1/projects/-/serviceAccounts/";
const IAM_PATH_SUFFIX: &str = ":generateAccessToken";
/// Scope the IAM Credentials API requires of the source token.
const CLOUD_PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const DEFAULT_METADATA_HOST: &str = "metadata.google.internal";
const WELL_KNOWN_FILE: &str = "application_default_credentials.json";
const LOGIN_COMMAND: &str = "gcloud auth application-default login";

// ---------------------------------------------------------------------------
// Endpoints (test seam)
// ---------------------------------------------------------------------------

/// The Google endpoints ADC talks to. Production always uses
/// [`AdcEndpoints::google`]; nothing reads these from configuration or from a
/// credential file. The constructor taking other URLs exists only in tests.
#[derive(Debug, Clone)]
pub(crate) struct AdcEndpoints {
    token_url: String,
    iam_base: String,
    clock: Clock,
}

/// The time the token cache judges expiry against. Production reads the
/// system clock; tests can move it forward to expire a token without waiting.
#[derive(Debug, Clone, Default)]
pub(crate) struct Clock {
    #[cfg(test)]
    skew: Option<Arc<Mutex<Duration>>>,
}

impl Clock {
    pub(crate) fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(skew) = &self.skew {
            return Instant::now() + *skew.lock().unwrap_or_else(|e| e.into_inner());
        }
        Instant::now()
    }

    /// A clock tests can move forward with [`Clock::advance`].
    #[cfg(test)]
    pub(crate) fn movable() -> Self {
        Self {
            skew: Some(Arc::new(Mutex::new(Duration::ZERO))),
        }
    }

    #[cfg(test)]
    pub(crate) fn advance(&self, by: Duration) {
        if let Some(skew) = &self.skew {
            *skew.lock().unwrap_or_else(|e| e.into_inner()) += by;
        }
    }
}

impl AdcEndpoints {
    /// Google's fixed endpoints.
    pub(crate) fn google() -> Self {
        Self {
            token_url: GOOGLE_TOKEN_URL.to_string(),
            iam_base: IAM_CREDENTIALS_BASE.to_string(),
            clock: Clock::default(),
        }
    }

    /// Point the token and IAM Credentials calls at test servers.
    #[cfg(test)]
    pub(crate) fn for_tests(token_url: &str, iam_base: &str) -> Self {
        Self {
            token_url: token_url.to_string(),
            iam_base: iam_base.to_string(),
            clock: Clock::default(),
        }
    }

    /// The same endpoints judging expiry against `clock`.
    #[cfg(test)]
    pub(crate) fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    pub(crate) fn token_url(&self) -> &str {
        &self.token_url
    }

    pub(crate) fn clock(&self) -> &Clock {
        &self.clock
    }
}

// ---------------------------------------------------------------------------
// Public token type
// ---------------------------------------------------------------------------

/// A Google access token and the quota project to send with it.
#[derive(Clone)]
pub struct GoogleAccessToken {
    /// The OAuth2 access token.
    pub token: String,
    /// Project sent as `x-goog-user-project` (from the credential's
    /// `quota_project_id`), or `None` for no header.
    pub quota_project: Option<String>,
    /// For a token from ADC: the cache entry it came from, so a 401 can evict it.
    cache_key: Option<AdcCacheKey>,
}

impl std::fmt::Debug for GoogleAccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoogleAccessToken")
            .field("token", &"[REDACTED]")
            .field("quota_project", &self.quota_project)
            .finish()
    }
}

impl GoogleAccessToken {
    /// A token with no quota project (every non-ADC auth mode).
    pub fn without_quota_project(token: String) -> Self {
        Self {
            token,
            quota_project: None,
            cache_key: None,
        }
    }

    /// Call when Google answers 401 for this token. For a token from ADC this
    /// drops it from the cache (a newer cached token is kept) and returns the
    /// "login expired or revoked" error to show; for any other token there is
    /// no cache entry and the result is `None`.
    pub fn evict_rejected(&self) -> Option<Error> {
        if !self.cache_key.as_ref().is_some_and(AdcCacheKey::is_adc) {
            return None;
        }
        self.evict_cached();
        Some(login_expired_error())
    }

    /// Drop this token from the cache because Google rejected it (a newer
    /// cached token is kept). False when it has no cache entry (a token the
    /// caller supplied).
    pub(crate) fn evict_cached(&self) -> bool {
        match &self.cache_key {
            Some(key) => {
                evict(key, &self.token);
                true
            }
            None => false,
        }
    }

    /// Set the bearer token and, when there is a quota project, the
    /// `x-goog-user-project` header on `req`.
    pub fn authorize(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let req = req.bearer_auth(&self.token);
        match &self.quota_project {
            Some(project) => req.header("x-goog-user-project", project),
            None => req,
        }
    }
}

/// A token resolved through ADC, with what the BigQuery provider needs besides
/// the token itself.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedAdc {
    pub(crate) access: GoogleAccessToken,
    /// The credential's own project, the last step of billing-project
    /// resolution.
    pub(crate) credential_project: Option<String>,
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

fn no_credentials_error(checked: &str) -> Error {
    Error::Provider(format!(
        "No Google credentials were found on this computer. Run `{LOGIN_COMMAND}`, then try again. (Checked: {checked}.)"
    ))
}

/// The expired, revoked or rejected login message (refresh `invalid_grant`, or
/// Google answering 401 for a cached token).
pub(crate) fn login_expired_error() -> Error {
    Error::Provider(format!(
        "Your gcloud application-default login has expired or been revoked. Run `{LOGIN_COMMAND}`, then try again."
    ))
}

fn invalid_scope_error() -> Error {
    Error::Provider(format!(
        "Your gcloud application-default login doesn't include the access Kyomi needs (the cloud-platform scope). Run `{LOGIN_COMMAND}` again without custom scopes."
    ))
}

/// The quota project was refused (403 `USER_PROJECT_DENIED`).
pub(crate) fn quota_project_denied_error(project: &str) -> Error {
    Error::Provider(format!(
        "Your Google account can't use {project} as its quota project. Run `gcloud auth application-default set-quota-project` with a project you can use, or ask for the Service Usage Consumer role on {project}."
    ))
}

fn impersonation_denied_error(service_account: &str) -> Error {
    Error::Provider(format!(
        "Your Google account can't impersonate {service_account}. Ask for the Service Account Token Creator role on it, or log in without impersonation."
    ))
}

fn unreachable_error(detail: &str) -> Error {
    Error::Provider(format!(
        "Couldn't reach Google to refresh your credentials: {detail}"
    ))
}

/// Only a short, plain identifier is echoed from a credential file.
fn printable_type(value: Option<&str>) -> String {
    match value {
        Some(t)
            if !t.is_empty()
                && t.len() <= 64
                && t.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) =>
        {
            t.to_string()
        }
        Some(_) => "<unrecognised>".to_string(),
        None => "<missing>".to_string(),
    }
}

/// The refusal for a credential `type` Kyomi does not use. Never a request.
fn refused_type_error(credential_type: Option<&str>, path: &Path) -> Error {
    match credential_type {
        Some(t @ ("external_account" | "external_account_authorized_user")) => {
            Error::Provider(format!(
                "Kyomi can't use workload identity federation credentials (type {t}) for BigQuery. Use `{LOGIN_COMMAND}`, a service account key file, or a service account connection instead."
            ))
        }
        other => Error::Provider(format!(
            "Kyomi doesn't support Google credentials of type `{}` in {}.",
            printable_type(other),
            path.display()
        )),
    }
}

// ---------------------------------------------------------------------------
// Token grants
// ---------------------------------------------------------------------------

/// A successful grant from Google's token endpoint.
pub(crate) struct TokenGrant {
    pub(crate) access_token: String,
    /// `None` when Google's response did not say; ADC requires it, the
    /// `service_account` mode never looked at it.
    pub(crate) expires_in: Option<Duration>,
}

/// Why a token request did not produce a grant.
pub(crate) enum GrantError {
    Timeout,
    Network(String),
    Unreadable(String),
    Rejected {
        error: Option<String>,
        description: Option<String>,
    },
    MissingToken,
}

/// POST a form to a token endpoint and read the grant. Shared by the
/// `service_account` auth mode and ADC so both send the same request.
pub(crate) async fn post_token_form(
    client: &reqwest::Client,
    url: &str,
    form: &[(&str, &str)],
) -> Result<TokenGrant, GrantError> {
    let response = tokio::time::timeout(
        crate::OAUTH_REFRESH_TIMEOUT,
        client.post(url).form(form).send(),
    )
    .await
    .map_err(|_| GrantError::Timeout)?
    .map_err(|e| GrantError::Network(e.to_string()))?;

    let status = response.status();
    let body: Value = response
        .json()
        .await
        .map_err(|e| GrantError::Unreadable(e.to_string()))?;

    if !status.is_success() {
        return Err(GrantError::Rejected {
            error: body.get("error").and_then(Value::as_str).map(String::from),
            description: body
                .get("error_description")
                .and_then(Value::as_str)
                .map(String::from),
        });
    }

    let access_token = body
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or(GrantError::MissingToken)?
        .to_string();
    let expires_in = body
        .get("expires_in")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .map(Duration::from_secs);

    Ok(TokenGrant {
        access_token,
        expires_in,
    })
}

/// Map a failed grant to the user-facing error. `login` is true for a
/// refresh-token grant, where `invalid_grant` means the login expired.
fn grant_error(error: GrantError, login: bool) -> Error {
    match error {
        GrantError::Timeout => unreachable_error("the request timed out"),
        GrantError::Network(e) => unreachable_error(&e),
        GrantError::Unreadable(e) => Error::Provider(format!(
            "Google returned a token response Kyomi couldn't read: {e}"
        )),
        GrantError::MissingToken => {
            Error::Provider("Google's token response had no access_token.".to_string())
        }
        GrantError::Rejected { error, description } => match error.as_deref() {
            Some("invalid_grant") if login => login_expired_error(),
            Some("invalid_scope") if login => invalid_scope_error(),
            other => Error::Provider(format!(
                "Google rejected the credentials ({}){}",
                other.unwrap_or("no error code"),
                description.map(|d| format!(": {d}")).unwrap_or_default()
            )),
        },
    }
}

async fn refresh_authorized_user(
    client: &reqwest::Client,
    endpoints: &AdcEndpoints,
    user: &AuthorizedUser,
    scope: &str,
) -> Result<TokenGrant, Error> {
    post_token_form(
        client,
        endpoints.token_url(),
        &[
            ("grant_type", "refresh_token"),
            ("client_id", &user.client_id),
            ("client_secret", &user.client_secret),
            ("refresh_token", &user.refresh_token),
            ("scope", scope),
        ],
    )
    .await
    .map_err(|e| grant_error(e, true))
}

async fn service_account_grant(
    client: &reqwest::Client,
    endpoints: &AdcEndpoints,
    key: &ServiceAccountKey,
    scope: &str,
) -> Result<TokenGrant, Error> {
    let jwt = sign_service_account_jwt(key, scope)?;
    post_token_form(
        client,
        endpoints.token_url(),
        &[("grant_type", JWT_BEARER_GRANT), ("assertion", &jwt)],
    )
    .await
    .map_err(|e| grant_error(e, false))
}

// ---------------------------------------------------------------------------
// Credential files
// ---------------------------------------------------------------------------

struct AuthorizedUser {
    client_id: String,
    client_secret: String,
    refresh_token: String,
}

impl std::fmt::Debug for AuthorizedUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorizedUser")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .finish()
    }
}

enum ImpersonationSource {
    AuthorizedUser(AuthorizedUser),
    ServiceAccount(ServiceAccountKey),
}

impl std::fmt::Debug for ImpersonationSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AuthorizedUser(u) => f.debug_tuple("AuthorizedUser").field(u).finish(),
            Self::ServiceAccount(k) => f.debug_tuple("ServiceAccount").field(k).finish(),
        }
    }
}

#[derive(Debug)]
struct Impersonated {
    source: ImpersonationSource,
    /// The target service account's email, from the validated URL.
    target: String,
    delegates: Vec<String>,
}

#[derive(Debug)]
enum Credential {
    AuthorizedUser(AuthorizedUser),
    ServiceAccount(ServiceAccountKey),
    Impersonated(Impersonated),
}

/// A parsed ADC credential file.
#[derive(Debug)]
struct CredentialFile {
    credential: Credential,
    /// Top-level `quota_project_id` (not read for service-account files).
    quota_project: Option<String>,
    /// The credential's own project, for billing-project resolution.
    project: Option<String>,
    cache_key: AdcCacheKey,
}

fn required_string(obj: &Value, field: &str, path: &Path) -> Result<String, Error> {
    obj.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .ok_or_else(|| {
            Error::Provider(format!(
                "The Google credentials file {} is missing `{field}`.",
                path.display()
            ))
        })
}

fn optional_string(obj: &Value, field: &str) -> Option<String> {
    obj.get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn parse_authorized_user(obj: &Value, path: &Path) -> Result<AuthorizedUser, Error> {
    Ok(AuthorizedUser {
        client_id: required_string(obj, "client_id", path)?,
        client_secret: required_string(obj, "client_secret", path)?,
        refresh_token: required_string(obj, "refresh_token", path)?,
    })
}

fn parse_service_account(obj: &Value, path: &Path) -> Result<ServiceAccountKey, Error> {
    ServiceAccountKey::from_value(obj).map_err(|e| {
        Error::Provider(format!(
            "The Google credentials file {} is not a usable service account key: {e}",
            path.display()
        ))
    })
}

/// Validate a `service_account_impersonation_url` and return the target
/// service account's email. Parsed, not prefix-matched: scheme `https`, host
/// exactly `iamcredentials.googleapis.com`, no userinfo, no port, no query or
/// fragment, and path `/v1/projects/-/serviceAccounts/<email>:generateAccessToken`.
fn impersonation_target(url: &str, path: &Path) -> Result<String, Error> {
    let refused = || {
        Error::Provider(format!(
            "The Google credentials file {} has a service_account_impersonation_url Kyomi doesn't accept; it must be a Google IAM Credentials generateAccessToken address.",
            path.display()
        ))
    };
    // The parsed port is `None` for the default port, so the raw authority is
    // checked too: it must be exactly the host, with no userinfo or port.
    let authority = url
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next());
    if authority != Some(IAM_CREDENTIALS_HOST) {
        return Err(refused());
    }
    let parsed = reqwest::Url::parse(url).map_err(|_| refused())?;
    if parsed.scheme() != "https"
        || parsed.host_str() != Some(IAM_CREDENTIALS_HOST)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(refused());
    }
    let email = parsed
        .path()
        .strip_prefix(IAM_PATH_PREFIX)
        .and_then(|rest| rest.strip_suffix(IAM_PATH_SUFFIX))
        .filter(|email| {
            !email.is_empty()
                && email
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
        })
        .ok_or_else(refused)?;
    Ok(email.to_string())
}

fn parse_impersonated(obj: &Value, path: &Path) -> Result<Impersonated, Error> {
    let url = required_string(obj, "service_account_impersonation_url", path)?;
    let target = impersonation_target(&url, path)?;

    let source_obj = obj.get("source_credentials").ok_or_else(|| {
        Error::Provider(format!(
            "The Google credentials file {} is missing `source_credentials`.",
            path.display()
        ))
    })?;
    let source_type = source_obj.get("type").and_then(Value::as_str);
    let source = match source_type {
        Some("authorized_user") => {
            ImpersonationSource::AuthorizedUser(parse_authorized_user(source_obj, path)?)
        }
        Some("service_account") => {
            ImpersonationSource::ServiceAccount(parse_service_account(source_obj, path)?)
        }
        other => return Err(refused_type_error(other, path)),
    };

    let delegates = match obj.get("delegates") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|d| d.as_str().map(String::from))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| {
                Error::Provider(format!(
                    "The Google credentials file {} has `delegates` that are not all strings.",
                    path.display()
                ))
            })?,
        Some(_) => {
            return Err(Error::Provider(format!(
                "The Google credentials file {} has `delegates` that is not a list.",
                path.display()
            )));
        }
    };

    Ok(Impersonated {
        source,
        target,
        delegates,
    })
}

fn parse_credential_file(path: &Path, bytes: &[u8]) -> Result<CredentialFile, Error> {
    // Parsed into a `Value` so no error can quote file content: syntax errors
    // carry only a position and category.
    let obj: Value = serde_json::from_slice(bytes).map_err(|e| {
        Error::Provider(format!(
            "The Google credentials file {} is not valid JSON: {e}",
            path.display()
        ))
    })?;
    let credential_type = obj.get("type").and_then(Value::as_str);

    // The scopes requested for this credential type (part of the cache key).
    let scopes = match credential_type {
        Some("authorized_user") => CLOUD_PLATFORM_SCOPE.to_string(),
        _ => BIGQUERY_SCOPES.join(" "),
    };

    let (credential, quota_project, project) = match credential_type {
        Some("authorized_user") => {
            let quota = optional_string(&obj, "quota_project_id");
            (
                Credential::AuthorizedUser(parse_authorized_user(&obj, path)?),
                quota.clone(),
                quota,
            )
        }
        Some("service_account") => {
            let key = parse_service_account(&obj, path)?;
            let project = key.project_id().map(String::from);
            (Credential::ServiceAccount(key), None, project)
        }
        Some("impersonated_service_account") => {
            let quota = optional_string(&obj, "quota_project_id");
            (
                Credential::Impersonated(parse_impersonated(&obj, path)?),
                quota.clone(),
                quota,
            )
        }
        other => return Err(refused_type_error(other, path)),
    };

    Ok(CredentialFile {
        credential,
        quota_project,
        project,
        cache_key: AdcCacheKey::for_file(bytes, &scopes),
    })
}

enum Located {
    File(CredentialFile),
    /// No file anywhere; the text lists what was checked, for the error.
    Metadata {
        checked: String,
    },
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// The gcloud well-known credentials file, or `None` when the home directory
/// is unknown.
fn well_known_path() -> Option<PathBuf> {
    if let Some(dir) = env_nonempty("CLOUDSDK_CONFIG") {
        return Some(PathBuf::from(dir).join(WELL_KNOWN_FILE));
    }
    if cfg!(windows) {
        env_nonempty("APPDATA").map(|d| PathBuf::from(d).join("gcloud").join(WELL_KNOWN_FILE))
    } else {
        env_nonempty("HOME").map(|h| {
            PathBuf::from(h)
                .join(".config")
                .join("gcloud")
                .join(WELL_KNOWN_FILE)
        })
    }
}

async fn locate_credentials() -> Result<Located, Error> {
    // Step 1: an explicit file. Unreadable or invalid is an error, and the
    // chain does not continue (same as Google's libraries).
    let mut checked = String::new();
    if let Some(explicit) = env_nonempty("GOOGLE_APPLICATION_CREDENTIALS") {
        let path = PathBuf::from(explicit);
        let bytes = tokio::fs::read(&path).await.map_err(|e| {
            Error::Provider(format!(
                "Couldn't read the Google credentials file {} (set by GOOGLE_APPLICATION_CREDENTIALS): {e}",
                path.display()
            ))
        })?;
        return parse_credential_file(&path, &bytes).map(Located::File);
    }
    checked.push_str("GOOGLE_APPLICATION_CREDENTIALS not set; ");

    // Step 2: the gcloud well-known file. Missing falls through.
    match well_known_path() {
        Some(path) => match tokio::fs::read(&path).await {
            Ok(bytes) => return parse_credential_file(&path, &bytes).map(Located::File),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                checked.push_str(&format!("{} not found; ", path.display()));
            }
            Err(e) => {
                return Err(Error::Provider(format!(
                    "Couldn't read the Google credentials file {}: {e}",
                    path.display()
                )));
            }
        },
        None => checked.push_str(
            "the gcloud credentials file location is unknown because the home directory is not set; ",
        ),
    }

    // Step 3: the metadata server.
    checked.push_str("no metadata server");
    Ok(Located::Metadata { checked })
}

// ---------------------------------------------------------------------------
// Token cache
// ---------------------------------------------------------------------------

/// Identifies one credential in the token cache. Holds a hash or a host name,
/// never credential content.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum AdcCacheKey {
    /// SHA-256 (hex) of the credential file's bytes and the scopes requested
    /// for that credential type.
    File(String),
    /// The metadata server host.
    Metadata(String),
    /// SHA-256 (hex) of a `service_account` key's email and private key, and the scopes.
    ServiceAccount(String),
    /// SHA-256 (hex) of an `enterprise_oauth` refresh token and client id.
    Refresh(String),
}

impl AdcCacheKey {
    fn for_file(bytes: &[u8], scopes: &str) -> Self {
        Self::File(hash_parts(&[bytes, scopes.as_bytes()]))
    }

    /// The cache entry of a `service_account` connection.
    pub(crate) fn for_service_account(client_email: &str, private_key: &str, scopes: &str) -> Self {
        Self::ServiceAccount(hash_parts(&[
            client_email.as_bytes(),
            private_key.as_bytes(),
            scopes.as_bytes(),
        ]))
    }

    /// The cache entry of an `enterprise_oauth` connection's refresh token.
    pub(crate) fn for_refresh_token(refresh_token: &str, client_id: &str) -> Self {
        Self::Refresh(hash_parts(&[
            refresh_token.as_bytes(),
            client_id.as_bytes(),
        ]))
    }

    /// True for a token that came from the ADC chain, whose rejection means
    /// the gcloud login is the problem.
    fn is_adc(&self) -> bool {
        matches!(self, Self::File(_) | Self::Metadata(_))
    }
}

/// SHA-256 (hex) of `parts`, separated so no two splits hash alike.
fn hash_parts(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
        hasher.update([0u8]);
    }
    hex::encode(hasher.finalize())
}

struct CachedToken {
    access: GoogleAccessToken,
    credential_project: Option<String>,
    expires_at: Instant,
}

impl CachedToken {
    fn is_fresh(&self, now: Instant) -> bool {
        self.expires_at > now + Duration::from_secs(TOKEN_EXPIRY_BUFFER_SECS as u64)
    }
}

/// One credential's cached token. `refresh` serializes refreshes; `cached` is
/// only ever held for an instant, so an eviction never waits on (or is skipped
/// because of) a refresh in progress.
#[derive(Default)]
struct TokenSlot {
    refresh: tokio::sync::Mutex<()>,
    cached: Mutex<Option<CachedToken>>,
}

/// One slot per credential. The map lock is held only to find or insert a
/// slot; a refresh runs under that slot's own async lock, so concurrent
/// requests for one credential make one refresh and a slow refresh never
/// blocks another credential.
static ADC_TOKENS: LazyLock<Mutex<HashMap<AdcCacheKey, Arc<TokenSlot>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// The slot for `key`. Adding a slot first drops every slot whose token has
/// expired and that nothing is using, so the cache holds only credentials in
/// use or still good (it holds per-user and service account tokens on a
/// shared server).
fn slot_for(key: &AdcCacheKey, now: Instant) -> Arc<TokenSlot> {
    let mut slots = ADC_TOKENS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(slot) = slots.get(key) {
        return slot.clone();
    }
    slots.retain(|_, slot| {
        // `strong_count` 1: only the map holds it, so no request is waiting
        // on or refreshing it.
        Arc::strong_count(slot) > 1
            || slot
                .cached
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .is_some_and(|cached| cached.expires_at > now)
    });
    slots.entry(key.clone()).or_default().clone()
}

/// Drop a credential's cached token because Google answered 401 for
/// `rejected`. Only that token is dropped: a newer one already cached for the
/// credential is kept.
pub(crate) fn evict(key: &AdcCacheKey, rejected: &str) {
    let slot = ADC_TOKENS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(key)
        .cloned();
    if let Some(slot) = slot {
        let mut cached = slot.cached.lock().unwrap_or_else(|e| e.into_inner());
        if cached.as_ref().is_some_and(|c| c.access.token == rejected) {
            *cached = None;
        }
    }
}

/// Forget every cached metadata-server token (tests reuse ports between mock
/// servers, and the metadata cache key is the host).
#[cfg(test)]
pub(crate) fn forget_metadata_tokens() {
    ADC_TOKENS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|key, _| !matches!(key, AdcCacheKey::Metadata(_)));
}

/// A token just obtained from Google.
pub(crate) struct Fresh {
    pub(crate) token: String,
    pub(crate) expires_in: Duration,
    pub(crate) quota_project: Option<String>,
    pub(crate) credential_project: Option<String>,
}

/// The token cached for `key` while it has more than the expiry buffer left,
/// else the one `fetch` gets (one fetch at a time per credential). Every auth
/// mode's tokens go through here.
pub(crate) async fn cached_or_refresh<F, Fut>(
    key: AdcCacheKey,
    clock: &Clock,
    fetch: F,
) -> Result<ResolvedAdc, Error>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Fresh, Error>>,
{
    let slot = slot_for(&key, clock.now());
    let _refreshing = slot.refresh.lock().await;

    if let Some(cached) = slot
        .cached
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .filter(|c| c.is_fresh(clock.now()))
    {
        return Ok(ResolvedAdc {
            access: cached.access.clone(),
            credential_project: cached.credential_project.clone(),
        });
    }

    let fresh = fetch().await?;
    let access = GoogleAccessToken {
        token: fresh.token,
        quota_project: fresh.quota_project,
        cache_key: Some(key),
    };
    // A lifetime too large to represent is never cached.
    *slot.cached.lock().unwrap_or_else(|e| e.into_inner()) = clock
        .now()
        .checked_add(fresh.expires_in)
        .map(|expires_at| CachedToken {
            access: access.clone(),
            credential_project: fresh.credential_project.clone(),
            expires_at,
        });
    Ok(ResolvedAdc {
        access,
        credential_project: fresh.credential_project,
    })
}

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

/// Resolve an access token through the ADC chain, from the cache when it
/// holds a token with more than the expiry buffer left.
pub(crate) async fn resolve(
    client: &reqwest::Client,
    endpoints: &AdcEndpoints,
) -> Result<ResolvedAdc, Error> {
    match locate_credentials().await? {
        Located::File(file) => {
            let key = file.cache_key.clone();
            cached_or_refresh(key, endpoints.clock(), || {
                refresh_file(client, endpoints, file)
            })
            .await
        }
        Located::Metadata { checked } => {
            let host = env_nonempty("GCE_METADATA_HOST")
                .unwrap_or_else(|| DEFAULT_METADATA_HOST.to_string());
            let key = AdcCacheKey::Metadata(host.clone());
            cached_or_refresh(key, endpoints.clock(), || {
                fetch_metadata_token(host, checked)
            })
            .await
        }
    }
}

async fn refresh_file(
    client: &reqwest::Client,
    endpoints: &AdcEndpoints,
    file: CredentialFile,
) -> Result<Fresh, Error> {
    let grant = match &file.credential {
        // A gcloud login is used as-is. Google only lets a refresh narrow to
        // scopes the login was granted, and a default login is granted
        // `cloud-platform`, not the BigQuery read-only scopes by name.
        Credential::AuthorizedUser(user) => {
            refresh_authorized_user(client, endpoints, user, CLOUD_PLATFORM_SCOPE).await?
        }
        Credential::ServiceAccount(key) => {
            service_account_grant(client, endpoints, key, &BIGQUERY_SCOPES.join(" ")).await?
        }
        Credential::Impersonated(imp) => impersonate(client, endpoints, imp).await?,
    };
    let expires_in = grant.expires_in.ok_or_else(|| {
        grant_error(
            GrantError::Unreadable("response has no expires_in".to_string()),
            false,
        )
    })?;
    Ok(Fresh {
        token: grant.access_token,
        expires_in,
        quota_project: file.quota_project,
        credential_project: file.project,
    })
}

/// Get a token for the impersonation target through the IAM Credentials API.
async fn impersonate(
    client: &reqwest::Client,
    endpoints: &AdcEndpoints,
    imp: &Impersonated,
) -> Result<TokenGrant, Error> {
    let source = match &imp.source {
        ImpersonationSource::AuthorizedUser(user) => {
            refresh_authorized_user(client, endpoints, user, CLOUD_PLATFORM_SCOPE).await?
        }
        ImpersonationSource::ServiceAccount(key) => {
            service_account_grant(client, endpoints, key, CLOUD_PLATFORM_SCOPE).await?
        }
    };

    // Built from the fixed origin and the validated email, never from the
    // file's URL.
    let url = format!(
        "{}{IAM_PATH_PREFIX}{}{IAM_PATH_SUFFIX}",
        endpoints.iam_base, imp.target
    );
    let body = serde_json::json!({
        "scope": BIGQUERY_SCOPES,
        "delegates": imp.delegates,
        "lifetime": "3600s",
    });

    let response = tokio::time::timeout(
        crate::OAUTH_REFRESH_TIMEOUT,
        client
            .post(&url)
            .bearer_auth(&source.access_token)
            .json(&body)
            .send(),
    )
    .await
    .map_err(|_| grant_error(GrantError::Timeout, false))?
    .map_err(|e| grant_error(GrantError::Network(e.to_string()), false))?;

    let status = response.status();
    // Checked before the body is read: a 403 from a proxy or an error page
    // has no JSON, and still means the same thing.
    if status == reqwest::StatusCode::FORBIDDEN {
        return Err(impersonation_denied_error(&imp.target));
    }
    let reply: Value = response
        .json()
        .await
        .map_err(|e| grant_error(GrantError::Unreadable(e.to_string()), false))?;

    if !status.is_success() {
        let message = reply
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("no message");
        return Err(Error::Provider(format!(
            "Google refused to issue a token for {} (HTTP {}): {message}",
            imp.target,
            status.as_u16()
        )));
    }

    let access_token = reply
        .get("accessToken")
        .and_then(Value::as_str)
        .ok_or_else(|| grant_error(GrantError::MissingToken, false))?
        .to_string();
    let expires_at = reply
        .get("expireTime")
        .and_then(Value::as_str)
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .ok_or_else(|| {
            grant_error(
                GrantError::Unreadable("response has no valid expireTime".to_string()),
                false,
            )
        })?;
    let remaining = (expires_at.with_timezone(&chrono::Utc) - chrono::Utc::now())
        .num_seconds()
        .max(0) as u64;

    Ok(TokenGrant {
        access_token,
        expires_in: Some(Duration::from_secs(remaining)),
    })
}

// ---------------------------------------------------------------------------
// Metadata server
// ---------------------------------------------------------------------------

/// Get a token from the metadata server within one [`ADC_METADATA_TIMEOUT`]
/// budget covering DNS, connect, the token and the project lookup.
async fn fetch_metadata_token(host: String, checked: String) -> Result<Fresh, Error> {
    // The metadata server is link-local and must never go through a proxy
    // (HTTP_PROXY / HTTPS_PROXY would make a GCE host look like it has none).
    let client = crate::http_client_builder()
        .no_proxy()
        .build()
        .map_err(|e| Error::Internal(format!("Failed to build metadata client: {e}")))?;
    let deadline = tokio::time::Instant::now() + ADC_METADATA_TIMEOUT;

    // Any failure to reach a metadata server, or a timeout, means there is none.
    let token_url =
        format!("http://{host}/computeMetadata/v1/instance/service-accounts/default/token");
    let probe = client
        .get(&token_url)
        .query(&[("scopes", BIGQUERY_SCOPES.join(","))])
        .header("Metadata-Flavor", "Google")
        .send();
    let response = match tokio::time::timeout_at(deadline, probe).await {
        Ok(Ok(response)) if is_metadata_response(&response) => response,
        Ok(Ok(_)) | Ok(Err(_)) | Err(_) => return Err(no_credentials_error(&checked)),
    };

    // A metadata server answered, so what follows is its token, not a probe:
    // an error here is reported as such, never as "no credentials".
    let (token, expires_in) = tokio::time::timeout_at(deadline, read_metadata_token(response))
        .await
        .map_err(|_| {
            Error::Provider("The Google metadata server took too long to issue a token.".into())
        })??;

    // The project is optional (without it, billing needs billing_project), so
    // a lookup that runs out of the budget never costs the token in hand.
    let credential_project =
        tokio::time::timeout_at(deadline, fetch_metadata_project(&client, &host))
            .await
            .unwrap_or(None);

    Ok(Fresh {
        token,
        expires_in,
        quota_project: None,
        credential_project,
    })
}

async fn read_metadata_token(response: reqwest::Response) -> Result<(String, Duration), Error> {
    if !response.status().is_success() {
        return Err(Error::Provider(format!(
            "The Google metadata server refused to issue a token (HTTP {}).",
            response.status().as_u16()
        )));
    }
    let body: Value = response.json().await.map_err(|e| {
        Error::Provider(format!(
            "The Google metadata server's token response couldn't be read: {e}"
        ))
    })?;
    let token = body
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            Error::Provider("The Google metadata server's response had no access_token.".into())
        })?
        .to_string();
    let expires_in = body
        .get("expires_in")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            Error::Provider("The Google metadata server's response had no expires_in.".into())
        })?;

    Ok((token, Duration::from_secs(expires_in)))
}

async fn fetch_metadata_project(client: &reqwest::Client, host: &str) -> Option<String> {
    let url = format!("http://{host}/computeMetadata/v1/project/project-id");
    let response = client
        .get(&url)
        .header("Metadata-Flavor", "Google")
        .send()
        .await
        .ok()
        .filter(|r| r.status().is_success() && is_metadata_response(r))?;
    response
        .text()
        .await
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

fn is_metadata_response(response: &reqwest::Response) -> bool {
    response
        .headers()
        .get("Metadata-Flavor")
        .and_then(|v| v.to_str().ok())
        == Some("Google")
}

#[cfg(test)]
mod tests;
