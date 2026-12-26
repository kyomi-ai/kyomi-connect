//! A listing whose query fails is an error, not an empty listing.

use super::*;

/// A closed pool, so every query fails without a server.
async fn provider() -> PostgresProvider {
    let pool = PgPool::connect_lazy_with(sqlx::postgres::PgConnectOptions::new());
    pool.close().await;
    PostgresProvider {
        pool,
        #[cfg(feature = "ssh")]
        _ssh_tunnel: None,
        _policy_relay: None,
    }
}

#[tokio::test]
async fn listing_a_failed_query_is_an_error() {
    let provider = provider().await;
    assert!(provider.list_databases().await.error.is_some());
    assert!(provider.list_schemas().await.error.is_some());
}
