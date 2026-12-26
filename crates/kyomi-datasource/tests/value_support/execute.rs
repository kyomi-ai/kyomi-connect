//! For the tests that create what they read.

use kyomi_datasource::provider::{DatasourceProvider, QueryStatus};

/// Run a statement that only has to succeed.
pub async fn execute(provider: &dyn DatasourceProvider, sql: &str) {
    let result = provider
        .execute_query(sql, None, None, false, None)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
    assert_eq!(
        result.status,
        QueryStatus::Success,
        "{sql}: {:?}",
        result.error
    );
}
