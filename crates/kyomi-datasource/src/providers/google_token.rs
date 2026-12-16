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
//! | `kyomi_oauth` | the token the caller supplied. This crate holds no OAuth client secret, so it cannot renew it |
//!
//! When Google answers 401 the provider calls [`TokenSource::renewed_after_rejection`]
//! once and retries the request with the token it returns. If there is none
//! (a supplied token, or Google issued the same token again) the 401 becomes
//! [`TokenSource::rejected_error`], which names the cause for that mode.

use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;

use super::bigquery::{BIGQUERY_SCOPES, ServiceAccountKey, exchange_service_account_grant};
use super::google_adc::{
    self, AdcCacheKey, AdcEndpoints, Fresh, GoogleAccessToken, ResolvedAdc, cached_or_refresh,
};
use crate::oauth_refresh::{
    TOKEN_EXPIRY_BUFFER_SECS, parse_token_expiry, refresh_bigquery_enterprise,
};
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
        /// What a 401 for it means, in the user's terms.
        rejected: &'static str,
    },
    /// The ADC chain.
    Adc,
    /// A service account key exchanged for a token.
    ServiceAccount {
        key: ServiceAccountKey,
        cache_key: AdcCacheKey,
        project_id: String,
    },
    /// An enterprise OAuth refresh token.
    EnterpriseOAuth {
        refresh_token: String,
        client_id: String,
        client_secret: String,
        cache_key: AdcCacheKey,
        /// The token the credentials came with, until it is inside the expiry
        /// buffer or Google rejects it.
        initial: Mutex<Option<(GoogleAccessToken, std::time::Instant)>>,
    },
}

impl std::fmt::Debug for TokenSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match &self.kind {
            Kind::Supplied { .. } => "supplied",
            Kind::Adc => "adc",
            Kind::ServiceAccount { .. } => "service_account",
            Kind::EnterpriseOAuth { .. } => "enterprise_oauth",
        };
        f.debug_struct("TokenSource").field("kind", &kind).finish()
    }
}

impl TokenSource {
    /// `kyomi_oauth`: the user's token, supplied for this request.
    pub(crate) fn kyomi_oauth(
        client: reqwest::Client,
        endpoints: AdcEndpoints,
        token: String,
    ) -> Self {
        Self {
            client,
            endpoints,
            kind: Kind::Supplied {
                access: GoogleAccessToken::without_quota_project(token),
                rejected: "Google rejected your Google sign-in token (it has expired or been revoked). Sign in with Google again, then try again.",
            },
        }
    }

    /// `enterprise_oauth`: renewable when the credentials hold a refresh token
    /// and the connection holds the OAuth client; otherwise the token as given.
    pub(crate) fn enterprise_oauth(
        client: reqwest::Client,
        endpoints: AdcEndpoints,
        connection_config: &Value,
        credentials: &Value,
        token: String,
    ) -> Self {
        let text = |v: &Value, name: &str| {
            v.get(name)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
        };
        let access = GoogleAccessToken::without_quota_project(token);
        let renewable = (
            text(credentials, "oauth_refresh_token"),
            text(connection_config, "oauth_client_id"),
            text(connection_config, "oauth_client_secret"),
        );
        let (Some(refresh_token), Some(client_id), Some(client_secret)) = renewable else {
            return Self {
                client,
                endpoints,
                kind: Kind::Supplied {
                    access,
                    rejected: "Google rejected the enterprise OAuth access token (it has expired or been revoked), and this datasource has no refresh token and OAuth client to renew it. Reconnect the datasource's Google authorization.",
                },
            };
        };
        let valid_for = credentials
            .get("oauth_token_expiry")
            .and_then(parse_token_expiry)
            .and_then(|expiry| (expiry - chrono::Utc::now()).to_std().ok())
            .and_then(|left| left.checked_sub(Duration::from_secs(TOKEN_EXPIRY_BUFFER_SECS as u64)))
            .filter(|left| !left.is_zero());
        let initial = valid_for.map(|left| (access, endpoints.clock().now() + left));
        let cache_key = AdcCacheKey::for_refresh_token(&refresh_token, &client_id);
        Self {
            client,
            endpoints,
            kind: Kind::EnterpriseOAuth {
                refresh_token,
                client_id,
                client_secret,
                cache_key,
                initial: Mutex::new(initial),
            },
        }
    }

    /// `service_account`: tokens exchanged for the key in the connection.
    /// Returns the source and the key's project, the billing-project default.
    pub(crate) fn service_account(
        client: reqwest::Client,
        endpoints: AdcEndpoints,
        connection_config: &Value,
    ) -> Result<Self, Error> {
        let key_json = connection_config
            .get("service_account_json")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Error::Provider(
                    "BigQuery service_account mode requires service_account_json in connection config"
                        .into(),
                )
            })?;
        let parsed: Value = serde_json::from_str(key_json)
            .map_err(|e| Error::Provider(format!("Invalid service_account_json: {e}")))?;
        let key = ServiceAccountKey::from_value(&parsed)?;
        let project_id = key.project_id().unwrap_or("").to_string();
        let cache_key = AdcCacheKey::for_service_account(key_json, &BIGQUERY_SCOPES.join(" "));
        Ok(Self {
            client,
            endpoints,
            kind: Kind::ServiceAccount {
                key,
                cache_key,
                project_id,
            },
        })
    }

    /// `adc`: tokens from Application Default Credentials.
    pub(crate) fn adc(client: reqwest::Client, endpoints: AdcEndpoints) -> Self {
        Self {
            client,
            endpoints,
            kind: Kind::Adc,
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
            Kind::ServiceAccount {
                key,
                cache_key,
                project_id,
            } => {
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
                        credential_project: Some(project_id.clone()).filter(|p| !p.is_empty()),
                    })
                })
                .await
            }
            Kind::EnterpriseOAuth {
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
                    let config = serde_json::json!({
                        "oauth_client_id": client_id,
                        "oauth_client_secret": client_secret,
                    });
                    let response = refresh_bigquery_enterprise(
                        &self.client,
                        self.endpoints.token_url(),
                        refresh_token,
                        &config,
                    )
                    .await
                    .map_err(|e| {
                        Error::Provider(format!(
                            "Could not renew the enterprise OAuth access token: {e}. Reconnect the datasource's Google authorization if this keeps happening."
                        ))
                    })?;
                    let token = response
                        .get("access_token")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            Error::Provider(
                                "Google's enterprise OAuth refresh response had no access_token"
                                    .into(),
                            )
                        })?
                        .to_string();
                    let expires_in = response
                        .get("expires_in")
                        .and_then(Value::as_u64)
                        .map(Duration::from_secs)
                        .ok_or_else(|| {
                            Error::Provider(
                                "Google's enterprise OAuth refresh response had no expires_in"
                                    .into(),
                            )
                        })?;
                    Ok(Fresh {
                        token,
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
            Kind::EnterpriseOAuth { initial, .. } => {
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
            Kind::Supplied { rejected, .. } => Error::Provider((*rejected).to_string()),
            Kind::Adc => google_adc::login_expired_error(),
            Kind::ServiceAccount { .. } => Error::Provider(
                "Google rejected the service account's access token even after a new one was issued. Check that the service account is enabled and has access to BigQuery."
                    .into(),
            ),
            Kind::EnterpriseOAuth { .. } => Error::Provider(
                "Google rejected the enterprise OAuth access token even after it was renewed. Reconnect the datasource's Google authorization."
                    .into(),
            ),
        }
    }
}
