//! The SQL drivers' network-policy transport (PostgreSQL, Redshift, MySQL).
//!
//! sqlx pools re-dial on every reconnect and resolve the host name again each
//! time, so a one-time check is not enough: a name could be re-pointed inside the
//! network after the check. With a restricted [`NetworkPolicy`] and no SSH tunnel
//! the pool connects to a private socket whose relay resolves, checks and
//! connects on **every** connection. The database host name stays in the
//! connect options, so TLS verification is unchanged.

#[cfg(not(unix))]
use kyomi_connect_protocol::Error;

use crate::net_policy::NetworkPolicy;

/// Keeps the relay alive for as long as the provider.
#[cfg(unix)]
pub(crate) type PolicyRelay = crate::relay::UnixRelay;

/// Platforms without Unix sockets cannot host the relay, so a restricted policy
/// is refused there after the host check (it is only ever built for Kyomi Cloud,
/// which runs on Linux). The host check runs first so a refused internal host
/// gets the same policy message on every platform.
#[cfg(not(unix))]
pub(crate) enum PolicyRelay {}

/// A relay for `host:port` when `network` is restricted, `None` when it isn't.
/// A refused host fails here, before the pool is built, with the policy's own
/// message.
///
/// # Errors
///
/// The policy's refusal, a lookup failure, or `NotSupported` where there are no
/// Unix sockets.
pub(crate) async fn bind_policy_relay(
    network: &NetworkPolicy,
    host: &str,
    port: u16,
) -> kyomi_connect_protocol::Result<Option<PolicyRelay>> {
    if !network.is_restricted() {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        network.check_host(host, port).await?;
        let (network, host) = (network.clone(), host.to_string());
        let dial: crate::relay::Dial = std::sync::Arc::new(move || {
            let (network, host) = (network.clone(), host.clone());
            Box::pin(async move { network.connect_tcp(&host, port).await })
        });
        Ok(Some(crate::relay::UnixRelay::bind(port, dial).await?))
    }
    #[cfg(not(unix))]
    {
        network.check_host(host, port).await?;
        Err(Error::NotSupported(
            "Restricting database addresses needs Unix sockets, which this platform does not have"
                .into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Answers from a script that a test can change between connections.
    struct Switchable(Mutex<SocketAddr>);

    #[async_trait::async_trait]
    impl crate::net_policy::Resolver for Switchable {
        async fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
            Ok(vec![*self.0.lock().unwrap()])
        }
    }

    fn loopback_only(ip: std::net::IpAddr) -> bool {
        ip == std::net::IpAddr::from([127, 0, 0, 1])
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_pool_reconnect_after_the_name_moves_inside_is_refused() {
        // An echo server stands in for the database at the address DNS first gave.
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let dns = Arc::new(Switchable(Mutex::new(echo_addr)));
        let network = NetworkPolicy::restricted(loopback_only).with_resolver(dns.clone());
        let relay = bind_policy_relay(&network, "db.example.com", echo_addr.port())
            .await
            .unwrap()
            .expect("a restricted policy binds a relay");
        let socket = relay.dir().join(format!(".s.PGSQL.{}", echo_addr.port()));

        // First connection: the name still points at the allowed address.
        let mut first = tokio::net::UnixStream::connect(&socket).await.unwrap();
        first.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        first.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        // DNS now answers with a private address: the pool's next connection is
        // checked again and refused (the relay closes it without reaching 10.x).
        *dns.0.lock().unwrap() = "10.1.2.3:5432".parse().unwrap();
        let mut second = tokio::net::UnixStream::connect(&socket).await.unwrap();
        let mut rest = Vec::new();
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            second.read_to_end(&mut rest),
        )
        .await
        .expect("a refused connection is closed promptly");
        assert!(
            rest.is_empty(),
            "nothing is forwarded after the refusal: {read:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_unrestricted_policy_binds_no_relay_and_a_refused_host_fails_before_one() {
        assert!(
            bind_policy_relay(&NetworkPolicy::unrestricted(), "127.0.0.1", 5432)
                .await
                .unwrap()
                .is_none()
        );
        let err = bind_policy_relay(&NetworkPolicy::restricted(|_| false), "127.0.0.1", 5432)
            .await
            .err()
            .expect("refused");
        assert_eq!(err.to_string(), crate::net_policy::ADDRESS_REFUSED);
    }

    #[cfg(not(unix))]
    #[tokio::test]
    async fn without_unix_sockets_a_restricted_policy_is_an_explicit_error() {
        let refused = bind_policy_relay(&NetworkPolicy::restricted(|_| false), "127.0.0.1", 5432)
            .await
            .err()
            .expect("a host the policy rejects is refused before the platform limit");
        assert_eq!(refused.to_string(), crate::net_policy::ADDRESS_REFUSED);
        let err = bind_policy_relay(&NetworkPolicy::restricted(|_| true), "127.0.0.1", 5432)
            .await
            .err()
            .expect("restricted policies are not supported here");
        assert!(matches!(err, Error::NotSupported(_)), "{err}");
        assert!(err.to_string().contains("Unix sockets"), "{err}");
    }
}
