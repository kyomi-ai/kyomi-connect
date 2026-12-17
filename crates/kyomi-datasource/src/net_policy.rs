//! Which addresses a provider may dial.
//!
//! Kyomi Cloud dials whatever database host an admin types, and the answers
//! (refused, timed out, not a database) would let a customer map Kyomi's own
//! network. [`NetworkPolicy::restricted`] takes the embedding application's
//! rule for which resolved addresses are acceptable and every dial in this crate
//! applies it to the **resolved** address, then connects to **that** address, so
//! a second DNS lookup can never land somewhere else (no DNS rebinding).
//!
//! The rule itself is not defined here: the embedder owns the one address policy
//! and passes it in. [`NetworkPolicy::unrestricted`] (the default, used by
//! desktop, self-hosted and Connect agents) dials as before.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use kyomi_connect_protocol::Error;
use tokio::net::TcpStream;

/// What a refused host says, whatever is or is not listening there: the check
/// runs before any dial, so every refusal is the same.
pub const ADDRESS_REFUSED: &str = "addresses inside Kyomi's network can't be used";

/// The embedder's rule: `true` for an address a provider may dial.
pub type AddressRule = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// Turns a host name into addresses. The default asks the system resolver; a
/// test substitutes its own to script DNS answers.
#[async_trait::async_trait]
pub trait Resolver: Send + Sync {
    /// Resolve `host` (not an IP literal) for `port`.
    async fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>>;
}

struct SystemResolver;

#[async_trait::async_trait]
impl Resolver for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(tokio::net::lookup_host((host, port)).await?.collect())
    }
}

/// Which addresses may be dialled. Cheap to clone.
#[derive(Clone)]
pub struct NetworkPolicy {
    rule: Option<AddressRule>,
    resolver: Arc<dyn Resolver>,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self::unrestricted()
    }
}

impl std::fmt::Debug for NetworkPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkPolicy")
            .field("restricted", &self.rule.is_some())
            .finish()
    }
}

impl NetworkPolicy {
    /// Dial any address. Desktop, self-hosted servers and Connect agents.
    pub fn unrestricted() -> Self {
        Self {
            rule: None,
            resolver: Arc::new(SystemResolver),
        }
    }

    /// Dial only addresses `rule` accepts.
    pub fn restricted(rule: impl Fn(IpAddr) -> bool + Send + Sync + 'static) -> Self {
        Self {
            rule: Some(Arc::new(rule)),
            resolver: Arc::new(SystemResolver),
        }
    }

    /// Use `resolver` instead of the system's (tests).
    #[must_use]
    pub fn with_resolver(mut self, resolver: Arc<dyn Resolver>) -> Self {
        self.resolver = resolver;
        self
    }

    /// Whether a rule applies.
    pub fn is_restricted(&self) -> bool {
        self.rule.is_some()
    }

    /// Resolve `host` and check every answer against the rule. Returns the
    /// addresses to connect to, and callers must connect to these and only
    /// these. A refused host gives [`ADDRESS_REFUSED`] before anything is dialled.
    ///
    /// # Errors
    ///
    /// The refusal, or a lookup failure (which keeps its own wording).
    pub async fn resolve_checked(
        &self,
        host: &str,
        port: u16,
    ) -> kyomi_connect_protocol::Result<Vec<SocketAddr>> {
        let addresses = if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else {
            self.resolver
                .resolve(host, port)
                .await
                .map_err(|e| Error::Internal(format!("Could not resolve host {host}: {e}")))?
        };
        if addresses.is_empty() {
            return Err(Error::Internal(format!(
                "Could not resolve host {host}: no addresses"
            )));
        }
        if let Some(rule) = &self.rule
            && addresses.iter().any(|a| !rule(a.ip()))
        {
            return Err(Error::Provider(ADDRESS_REFUSED.into()));
        }
        Ok(addresses)
    }

    /// Check `host` (see [`resolve_checked`](Self::resolve_checked)) without
    /// keeping the answer, for a save path that only needs the verdict.
    ///
    /// # Errors
    ///
    /// As [`resolve_checked`](Self::resolve_checked).
    pub async fn check_host(&self, host: &str, port: u16) -> kyomi_connect_protocol::Result<()> {
        self.resolve_checked(host, port).await.map(|_| ())
    }

    /// Connect to `host:port`: resolve once, check, and connect to the checked
    /// addresses in order. The first that accepts wins.
    ///
    /// # Errors
    ///
    /// The refusal, a lookup failure or the last connect error.
    pub async fn connect_tcp(
        &self,
        host: &str,
        port: u16,
    ) -> kyomi_connect_protocol::Result<TcpStream> {
        let addresses = self.resolve_checked(host, port).await?;
        let mut last = None;
        for address in addresses {
            match TcpStream::connect(address).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last = Some(e),
            }
        }
        Err(Error::Internal(format!(
            "Connection to {host}:{port} failed: {}",
            last.map_or_else(|| "no address".to_string(), |e| e.to_string())
        )))
    }

    /// [`pin_http`](Self::pin_http) for the host and port `url` actually names, so
    /// a configured value that bends the URL (`10.0.0.5:80/x#`) is judged by where
    /// requests really go.
    ///
    /// # Errors
    ///
    /// The refusal, a lookup failure, or an unusable URL.
    pub async fn pin_http_url(
        &self,
        builder: reqwest::ClientBuilder,
        url: &str,
    ) -> kyomi_connect_protocol::Result<reqwest::ClientBuilder> {
        if !self.is_restricted() {
            return Ok(builder);
        }
        let parsed = reqwest::Url::parse(url)
            .map_err(|e| Error::Provider(format!("Invalid URL {url}: {e}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| Error::Provider(format!("URL {url} has no host")))?;
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| Error::Provider(format!("URL {url} has no port")))?;
        self.pin_http(builder, host, port).await
    }

    /// An HTTP client builder that reaches `host` only at the checked address:
    /// no DNS at connect time, no redirects (which could name another host), no
    /// proxy. Restricted policies only; an unrestricted policy returns `builder`
    /// unchanged so desktop and self-hosted behave as before.
    ///
    /// # Errors
    ///
    /// The refusal or a lookup failure.
    pub async fn pin_http(
        &self,
        builder: reqwest::ClientBuilder,
        host: &str,
        port: u16,
    ) -> kyomi_connect_protocol::Result<reqwest::ClientBuilder> {
        if !self.is_restricted() {
            return Ok(builder);
        }
        let addresses = self.resolve_checked(host, port).await?;
        Ok(builder
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(host, &addresses))
    }
}

/// Dials the host the request names, but only at an address the policy accepts.
#[cfg(any(feature = "flaredb", feature = "datafusion-providers"))]
#[derive(Clone)]
pub(crate) struct PolicyConnector(pub(crate) NetworkPolicy);

#[cfg(any(feature = "flaredb", feature = "datafusion-providers"))]
impl tower_service::Service<http::Uri> for PolicyConnector {
    type Response = hyper_util::rt::TokioIo<tokio::net::TcpStream>;
    type Error = std::io::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let network = self.0.clone();
        Box::pin(async move {
            let host = uri
                .host()
                .ok_or_else(|| std::io::Error::other("request has no host"))?
                .to_string();
            let port = uri
                .port_u16()
                .unwrap_or(if uri.scheme_str() == Some("https") {
                    443
                } else {
                    80
                });
            network
                .connect_tcp(&host, port)
                .await
                .map(hyper_util::rt::TokioIo::new)
                .map_err(std::io::Error::other)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn public_only(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => !(v4.is_private() || v4.is_loopback() || v4.is_link_local()),
            IpAddr::V6(v6) => !v6.is_loopback(),
        }
    }

    /// Answers each lookup from a script, then repeats the last answer.
    struct Scripted(Mutex<Vec<Vec<SocketAddr>>>);

    #[async_trait::async_trait]
    impl Resolver for Scripted {
        async fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
            let mut answers = self.0.lock().unwrap();
            if answers.len() > 1 {
                Ok(answers.remove(0))
            } else {
                Ok(answers[0].clone())
            }
        }
    }

    fn scripted(answers: Vec<Vec<String>>) -> Arc<Scripted> {
        Arc::new(Scripted(Mutex::new(
            answers
                .into_iter()
                .map(|a| a.into_iter().map(|s| s.parse().unwrap()).collect())
                .collect(),
        )))
    }

    fn one(answer: &str) -> Vec<Vec<String>> {
        vec![vec![answer.to_string()]]
    }

    #[tokio::test]
    async fn an_unrestricted_policy_accepts_private_addresses() {
        let policy = NetworkPolicy::unrestricted();
        assert!(!policy.is_restricted());
        assert!(policy.resolve_checked("127.0.0.1", 5432).await.is_ok());
    }

    #[tokio::test]
    async fn a_restricted_policy_refuses_literals_the_rule_rejects() {
        let policy = NetworkPolicy::restricted(public_only);
        for host in ["127.0.0.1", "10.1.2.3", "169.254.169.254", "[::1]", "::1"] {
            let err = policy.resolve_checked(host, 5432).await.unwrap_err();
            assert_eq!(err.to_string(), ADDRESS_REFUSED, "{host}");
        }
        assert!(policy.resolve_checked("93.184.216.34", 5432).await.is_ok());
    }

    #[tokio::test]
    async fn a_host_name_that_resolves_inside_is_refused() {
        let policy =
            NetworkPolicy::restricted(public_only).with_resolver(scripted(one("10.0.0.5:5432")));
        let err = policy
            .resolve_checked("db.example.com", 5432)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), ADDRESS_REFUSED);
    }

    #[tokio::test]
    async fn one_private_answer_among_public_ones_refuses_the_host() {
        let policy = NetworkPolicy::restricted(public_only).with_resolver(scripted(vec![vec![
            "93.184.216.34:5432".into(),
            "10.0.0.5:5432".into(),
        ]]));
        assert_eq!(
            policy
                .resolve_checked("db.example.com", 5432)
                .await
                .unwrap_err()
                .to_string(),
            ADDRESS_REFUSED
        );
    }

    #[tokio::test]
    async fn a_refusal_is_the_same_whether_or_not_anything_listens() {
        // A private host with a listener and one without give the identical error,
        // because nothing is dialled.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap().port();
        let closed = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let policy = NetworkPolicy::restricted(public_only);
        let with_listener = policy.connect_tcp("127.0.0.1", open).await.unwrap_err();
        let without = policy.connect_tcp("127.0.0.1", closed).await.unwrap_err();
        assert_eq!(with_listener.to_string(), ADDRESS_REFUSED);
        assert_eq!(without.to_string(), with_listener.to_string());
        // and the listener never saw a connection
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept())
                .await
                .is_err(),
            "a refused host must not be dialled"
        );
    }

    #[tokio::test]
    async fn a_lookup_failure_keeps_its_own_wording() {
        struct Failing;
        #[async_trait::async_trait]
        impl Resolver for Failing {
            async fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<SocketAddr>> {
                Err(std::io::Error::other("no such host"))
            }
        }
        let policy = NetworkPolicy::restricted(public_only).with_resolver(Arc::new(Failing));
        let err = policy
            .resolve_checked("nope.example.com", 1)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Could not resolve host"), "{err}");
    }

    #[tokio::test]
    async fn the_checked_address_is_the_one_connected_to() {
        // DNS rebinding: the first lookup says public, a second would say private.
        // connect_tcp resolves once, so it can only ever dial the checked answer.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let allow_loopback = NetworkPolicy::restricted(|ip| ip == IpAddr::from([127, 0, 0, 1]))
            .with_resolver(scripted(vec![
                vec![format!("127.0.0.1:{port}")],
                vec!["10.0.0.5:1".to_string()],
            ]));
        let accepted = tokio::spawn(async move { listener.accept().await.is_ok() });
        let stream = allow_loopback.connect_tcp("rebind.example.com", port).await;
        assert!(stream.is_ok(), "{stream:?}");
        assert!(accepted.await.unwrap());
    }

    #[tokio::test]
    async fn pin_http_leaves_an_unrestricted_builder_alone_and_pins_a_restricted_one() {
        let unrestricted = NetworkPolicy::unrestricted();
        assert!(
            unrestricted
                .pin_http(reqwest::Client::builder(), "10.0.0.5", 443)
                .await
                .is_ok()
        );
        let restricted = NetworkPolicy::restricted(public_only);
        let err = restricted
            .pin_http(reqwest::Client::builder(), "10.0.0.5", 443)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), ADDRESS_REFUSED);
        assert!(
            restricted
                .pin_http(reqwest::Client::builder(), "93.184.216.34", 443)
                .await
                .is_ok()
        );
    }
}
