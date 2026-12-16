//! Where a BigQuery provider gets the access token for each request.
//!
//! A provider can outlive its first token (Google's last about an hour, and a
//! token from the shared cache can have as little as five minutes left), so it
//! asks its [`TokenSource`] before every request instead of holding one token.
//! Every auth mode that can renew a token does it through the one cache in
//! [`super::google_adc`], so concurrent requests make one refresh:
//!
//! | `auth_mode` | Source |
//! |-------------|--------|
//! | `adc` | the ADC chain and its cache |
//! | `service_account` | a new JWT exchange, cached per key |
//! | `enterprise_oauth` | a refresh-token grant, cached per refresh token; the token in the credentials is used until it is inside the expiry buffer |
//! | `kyomi_oauth` | the same refresh-token grant when `oauth_data` carries the OAuth client ([`OAUTH_DATA_CLIENT_ID`](super::bigquery::OAUTH_DATA_CLIENT_ID), [`OAUTH_DATA_CLIENT_SECRET`](super::bigquery::OAUTH_DATA_CLIENT_SECRET)) beside the user's refresh token; otherwise the token the caller supplied, which cannot be renewed |
//!
//! When Google answers 401 the provider calls [`TokenSource::renewed_after_rejection`]
//! once and retries the request with the token it returns. If there is none
//! (a supplied token, or Google issued the same token again) the 401 becomes
//! [`TokenSource::rejected_error`], which names the cause for that mode.

use std::sync::Mutex;

use serde_json::Value;

use super::bigquery::{
    BIGQUERY_SCOPES, OAUTH_DATA_CLIENT_ID, OAUTH_DATA_CLIENT_SECRET, ServiceAccountKey,
    exchange_service_account_grant, resolve_kyomi_oauth_token,
};
use super::google_adc::{
    self, AdcCacheKey, AdcEndpoints, Fresh, GoogleAccessToken, GrantError, ResolvedAdc,
    cached_or_refresh, post_token_form,
};
use crate::factory::UserContext;
use crate::oauth_refresh::{TOKEN_EXPIRY_BUFFER_SECS, remaining_validity};
use kyomi_connect_protocol::Error;

/// Hands a provider a usable access token for each request.
pub(crate) struct TokenSource {
    client: reqwest::Client,
    endpoints: AdcEndpoints,
    kind: Kind,
}

enum Kind {
    /// A token the caller supplied that this crate cannot renew.
    Supplied {
        access: GoogleAccessToken,
        flavor: Flavor,
    },
    /// The ADC chain.
    Adc,
    /// A service account key exchanged for a token.
    ServiceAccount {
        key: ServiceAccountKey,
        cache_key: AdcCacheKey,
    },
    /// A refresh token and the OAuth client it belongs to.
    Refreshable {
        flavor: Flavor,
        refresh_token: String,
        client_id: String,
        client_secret: String,
        cache_key: AdcCacheKey,
        /// The token the credentials came with, until it is inside the expiry
        /// buffer or Google rejects it.
        initial: Mutex<Option<(GoogleAccessToken, std::time::Instant)>>,
    },
}

/// Which auth mode a refresh token belongs to, for the words of its errors.
#[derive(Clone, Copy)]
enum Flavor {
    EnterpriseOAuth,
    KyomiOAuth,
}

impl Flavor {
    fn token(self) -> &'static str {
        match self {
            Self::EnterpriseOAuth => "enterprise OAuth access token",
            Self::KyomiOAuth => "Google sign-in token",
        }
    }

    fn fix(self) -> &'static str {
        match self {
            Self::EnterpriseOAuth => "Reconnect the datasource's Google authorization",
            Self::KyomiOAuth => "Sign in with Google again",
        }
    }
}

impl std::fmt::Debug for TokenSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match &self.kind {
            Kind::Supplied { .. } => "supplied",
            Kind::Adc => "adc",
            Kind::ServiceAccount { .. } => "service_account",
            Kind::Refreshable { .. } => "refreshable",
        };
        f.debug_struct("TokenSource").field("kind", &kind).finish()
    }
}

impl TokenSource {
    /// The source for the connection's `auth_mode` (`kyomi_oauth` when unset).
    ///
    /// # Errors
    ///
    /// An unknown mode, or the credentials that mode needs are missing or
    /// unreadable.
    pub(crate) fn for_connection(
        client: reqwest::Client,
        endpoints: AdcEndpoints,
        connection_config: &Value,
        credentials: &Value,
        user_context: Option<&UserContext>,
    ) -> Result<Self, Error> {
        let auth_mode = connection_config
            .get("auth_mode")
            .and_then(Value::as_str)
            .unwrap_or("kyomi_oauth");
        let kind = match auth_mode {
            "kyomi_oauth" => {
                let token = resolve_kyomi_oauth_token(user_context)?;
                Self::kyomi_kind(&endpoints, user_context, token)
            }
            "enterprise_oauth" => {
                let token = credentials
                    .get("oauth_access_token")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Error::Provider(
                            "BigQuery enterprise_oauth requires oauth_access_token in credentials"
                                .into(),
                        )
                    })?
                    .to_string();
                Self::enterprise_kind(&endpoints, connection_config, credentials, token)
            }
            "service_account" => {
                let key = ServiceAccountKey::from_connection_config(connection_config)?;
                let cache_key = key.cache_key(&BIGQUERY_SCOPES.join(" "));
                Kind::ServiceAccount { key, cache_key }
            }
            "adc" => Kind::Adc,
            other => {
                return Err(Error::Provider(format!(
                    "Unknown BigQuery auth_mode: {other}"
                )));
            }
        };
        Ok(Self {
            client,
            endpoints,
            kind,
        })
    }

    /// `enterprise_oauth` is renewable when the credentials hold a refresh
    /// token and the connection holds the OAuth client; otherwise the token is
    /// used as given.
    fn enterprise_kind(
        endpoints: &AdcEndpoints,
        connection_config: &Value,
        credentials: &Value,
        token: String,
    ) -> Kind {
        Self::refreshable_or_supplied(
            endpoints,
            Flavor::EnterpriseOAuth,
            token,
            non_empty(credentials, "oauth_refresh_token"),
            non_empty(connection_config, "oauth_client_id"),
            non_empty(connection_config, "oauth_client_secret"),
            credentials.get("oauth_token_expiry"),
        )
    }

    /// `kyomi_oauth` is renewable when `oauth_data` carries the user's refresh
    /// token and the OAuth client that issued it; otherwise the token is used
    /// as given.
    fn kyomi_kind(
        endpoints: &AdcEndpoints,
        user_context: Option<&UserContext>,
        token: String,
    ) -> Kind {
        let oauth_data = user_context.and_then(|ctx| ctx.oauth_data.as_ref());
        let tokens = oauth_data.and_then(|d| d.get("google_oauth_tokens"));
        Self::refreshable_or_supplied(
            endpoints,
            Flavor::KyomiOAuth,
            token,
            tokens.and_then(|t| non_empty(t, "refresh_token")),
            oauth_data.and_then(|d| non_empty(d, OAUTH_DATA_CLIENT_ID)),
            oauth_data.and_then(|d| non_empty(d, OAUTH_DATA_CLIENT_SECRET)),
            tokens.and_then(|t| t.get("expires_at")),
        )
    }

    fn refreshable_or_supplied(
        endpoints: &AdcEndpoints,
        flavor: Flavor,
        token: String,
        refresh_token: Option<String>,
        client_id: Option<String>,
        client_secret: Option<String>,
        expiry: Option<&Value>,
    ) -> Kind {
        let access = GoogleAccessToken::without_quota_project(token);
        let (Some(refresh_token), Some(client_id), Some(client_secret)) =
            (refresh_token, client_id, client_secret)
        else {
            return Kind::Supplied { access, flavor };
        };
        let initial = remaining_validity(expiry, TOKEN_EXPIRY_BUFFER_SECS)
            .map(|left| (access, endpoints.clock().now() + left));
        let cache_key = AdcCacheKey::for_refresh_token(&refresh_token, &client_id);
        Kind::Refreshable {
            flavor,
            refresh_token,
            client_id,
            client_secret,
            cache_key,
            initial: Mutex::new(initial),
        }
    }

    /// The token for the next request: the cached one while it has more than
    /// the expiry buffer left, else a new one.
    pub(crate) async fn access(&self) -> Result<ResolvedAdc, Error> {
        match &self.kind {
            Kind::Supplied { access, .. } => Ok(ResolvedAdc {
                access: access.clone(),
                credential_project: None,
            }),
            Kind::Adc => google_adc::resolve(&self.client, &self.endpoints).await,
            Kind::ServiceAccount { key, cache_key } => {
                cached_or_refresh(cache_key.clone(), self.endpoints.clock(), || async {
                    let grant =
                        exchange_service_account_grant(&self.client, key, &self.endpoints).await?;
                    let expires_in = grant.expires_in.ok_or_else(|| {
                        Error::Internal(
                            "Service account token exchange response has no expires_in".into(),
                        )
                    })?;
                    Ok(Fresh {
                        token: grant.access_token,
                        expires_in,
                        quota_project: None,
                        credential_project: key.project_id().map(String::from),
                    })
                })
                .await
            }
            Kind::Refreshable {
                flavor,
                refresh_token,
                client_id,
                client_secret,
                cache_key,
                initial,
            } => {
                if let Some((access, expires_at)) =
                    initial.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
                    && *expires_at > self.endpoints.clock().now()
                {
                    return Ok(ResolvedAdc {
                        access: access.clone(),
                        credential_project: None,
                    });
                }
                cached_or_refresh(cache_key.clone(), self.endpoints.clock(), || async {
                    let grant = post_token_form(
                        &self.client,
                        self.endpoints.token_url(),
                        &[
                            ("grant_type", "refresh_token"),
                            ("refresh_token", refresh_token),
                            ("client_id", client_id),
                            ("client_secret", client_secret),
                        ],
                    )
                    .await
                    .map_err(|e| renewal_error(*flavor, e))?;
                    let expires_in = grant.expires_in.ok_or_else(|| {
                        Error::Provider(format!(
                            "Google's refresh response for the {} had no expires_in",
                            flavor.token()
                        ))
                    })?;
                    Ok(Fresh {
                        token: grant.access_token,
                        expires_in,
                        quota_project: None,
                        credential_project: None,
                    })
                })
                .await
            }
        }
    }

    /// Google answered 401 for `rejected`: forget it and return a different
    /// token to retry with, or `None` when there is none to try (a supplied
    /// token, or Google issued the rejected token again).
    pub(crate) async fn renewed_after_rejection(
        &self,
        rejected: &GoogleAccessToken,
    ) -> Result<Option<GoogleAccessToken>, Error> {
        match &self.kind {
            Kind::Supplied { .. } => return Ok(None),
            Kind::Refreshable { initial, .. } => {
                let mut initial = initial.lock().unwrap_or_else(|e| e.into_inner());
                if initial
                    .as_ref()
                    .is_some_and(|(access, _)| access.token == rejected.token)
                {
                    *initial = None;
                }
            }
            Kind::Adc | Kind::ServiceAccount { .. } => {}
        }
        rejected.evict_cached();
        let renewed = self.access().await?.access;
        Ok((renewed.token != rejected.token).then_some(renewed))
    }

    /// The error for a 401 that renewing the token did not fix.
    pub(crate) fn rejected_error(&self) -> Error {
        match &self.kind {
            Kind::Supplied { flavor, .. } => Error::Provider(format!(
                "Google rejected the {} (it has expired or been revoked), and there is no refresh token and OAuth client to renew it. {}, then try again.",
                flavor.token(),
                flavor.fix()
            )),
            Kind::Adc => google_adc::login_expired_error(),
            Kind::ServiceAccount { .. } => Error::Provider(
                "Google rejected the service account's access token even after the token was renewed. Check that the service account is enabled and has access to BigQuery."
                    .into(),
            ),
            Kind::Refreshable { flavor, .. } => Error::Provider(format!(
                "Google rejected the {} even after it was renewed. {}.",
                flavor.token(),
                flavor.fix()
            )),
        }
    }
}

/// The error for a failed refresh-token grant, naming what Google said.
fn renewal_error(flavor: Flavor, error: GrantError) -> Error {
    let cause = match error {
        GrantError::Timeout => "the request timed out".to_string(),
        GrantError::Network(e) => format!("Google could not be reached: {e}"),
        GrantError::Unreadable(e) => format!("Google's response could not be read: {e}"),
        GrantError::MissingToken => "Google's response had no access_token".to_string(),
        GrantError::Rejected { error, description } => format!(
            "Google rejected the refresh ({}){}",
            error.as_deref().unwrap_or("no error code"),
            description.map(|d| format!(": {d}")).unwrap_or_default()
        ),
    };
    Error::Provider(format!(
        "Could not renew the {}: {cause}. {} if this keeps happening.",
        flavor.token(),
        flavor.fix()
    ))
}

/// A non-empty string field of `value`.
fn non_empty(value: &Value, name: &str) -> Option<String> {
    value
        .get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from)
}
