//! Live SSH tunnel tests against a real OpenSSH server and a PostgreSQL server
//! behind it. They are ignored by default; `scripts/ssh-tunnel-live-test.sh`
//! starts both in Docker, sets the `SSH_LIVE_*` variables and runs them.
#![cfg(all(feature = "ssh", feature = "postgres"))]

use kyomi_datasource::ssh_tunnel::{SshTunnel, SshTunnelConfig, fetch_host_key};
use sqlx_core::connection::Connection;
use sqlx_core::row::Row;
use sqlx_postgres::PgConnection;

fn env(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} must be set (see ssh-tunnel-live-test.sh)"))
}

fn config(key_file: &str, host_fingerprint: Option<String>) -> SshTunnelConfig {
    SshTunnelConfig {
        enabled: true,
        host: env("SSH_LIVE_HOST"),
        port: env("SSH_LIVE_PORT").parse().expect("SSH_LIVE_PORT"),
        username: env("SSH_LIVE_USER"),
        private_key: std::fs::read_to_string(env(key_file)).expect("read private key"),
        passphrase: None,
        host_fingerprint,
    }
}

/// Open a tunnel to the PostgreSQL server, forward a connection through it and
/// run a query.
async fn query_through_tunnel(key_file: &str) -> i32 {
    let target_host = env("SSH_LIVE_TARGET_HOST");
    let target_port: u16 = env("SSH_LIVE_TARGET_PORT").parse().expect("target port");
    let mut tunnel = SshTunnel::connect(
        &config(key_file, Some(env("SSH_LIVE_HOST_FINGERPRINT"))),
        &target_host,
        target_port,
    )
    .await
    .expect("tunnel must connect");
    let (host, port) = tunnel.local_addr();
    let url = format!(
        "postgres://postgres:{}@{host}:{port}/postgres?sslmode=disable",
        env("SSH_LIVE_PG_PASSWORD")
    );
    let mut conn = PgConnection::connect(&url)
        .await
        .expect("PostgreSQL must be reachable through the tunnel");
    let row = sqlx_core::query::query("select 41 + 1 as answer")
        .fetch_one(&mut conn)
        .await
        .expect("query through the tunnel");
    let answer = row.get::<i32, _>("answer");
    drop(conn);
    tunnel.close().await;
    answer
}

#[tokio::test]
#[ignore = "needs a live sshd; run scripts/ssh-tunnel-live-test.sh"]
async fn ed25519_key_connects_forwards_and_queries() {
    assert_eq!(query_through_tunnel("SSH_LIVE_KEY_ED25519").await, 42);
}

#[tokio::test]
#[ignore = "needs a live sshd; run scripts/ssh-tunnel-live-test.sh"]
async fn rsa_key_connects_forwards_and_queries() {
    assert_eq!(query_through_tunnel("SSH_LIVE_KEY_RSA").await, 42);
}

#[tokio::test]
#[ignore = "needs a live sshd; run scripts/ssh-tunnel-live-test.sh"]
async fn wrong_host_fingerprint_is_rejected() {
    let wrong = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string();
    let err = SshTunnel::connect(&config("SSH_LIVE_KEY_ED25519", Some(wrong)), "unused", 5432)
        .await
        .err()
        .expect("a wrong pinned fingerprint must be rejected");
    let message = err.to_string();
    assert!(
        message.contains("SSH host key changed")
            && message.contains(&env("SSH_LIVE_HOST_FINGERPRINT")),
        "got: {message}"
    );
}

#[tokio::test]
#[ignore = "needs a live sshd; run scripts/ssh-tunnel-live-test.sh"]
async fn key_the_server_does_not_know_is_rejected() {
    let err = SshTunnel::connect(
        &config(
            "SSH_LIVE_KEY_UNAUTHORISED",
            Some(env("SSH_LIVE_HOST_FINGERPRINT")),
        ),
        "unused",
        5432,
    )
    .await
    .err()
    .expect("an unauthorised key must be rejected");
    assert!(
        err.to_string().contains("server rejected the key"),
        "got: {err}"
    );
}

#[tokio::test]
#[ignore = "needs a live sshd; run scripts/ssh-tunnel-live-test.sh"]
async fn fetched_host_key_is_the_servers_and_connects_when_confirmed() {
    let info = fetch_host_key(&env("SSH_LIVE_HOST"), env("SSH_LIVE_PORT").parse().unwrap())
        .await
        .expect("the host key must be fetched");
    // `SSH_LIVE_HOST_FINGERPRINT` comes from `ssh-keygen -lf` on the server's
    // own ed25519 host key file, an independent source.
    assert_eq!(info.fingerprint, env("SSH_LIVE_HOST_FINGERPRINT"));
    assert_eq!(info.key_type, "ssh-ed25519");
    let mut tunnel = SshTunnel::connect(
        &config("SSH_LIVE_KEY_ED25519", Some(info.fingerprint)),
        "unused",
        5432,
    )
    .await
    .expect("the confirmed fingerprint must connect");
    tunnel.close().await;
}

#[tokio::test]
#[ignore = "needs a live sshd; run scripts/ssh-tunnel-live-test.sh"]
async fn unpinned_tunnel_still_connects() {
    let mut tunnel = SshTunnel::connect(&config("SSH_LIVE_KEY_ED25519", None), "unused", 5432)
        .await
        .expect("a tunnel saved before pinning was required keeps connecting");
    tunnel.close().await;
}
