//! Shared upstream SQLx API used by datasource providers.
pub use sqlx_core::arguments::IntoArguments;
pub use sqlx_core::column::Column;
pub use sqlx_core::connection::Connection;
pub use sqlx_core::database::Database;
pub use sqlx_core::database::HasStatementCache;
pub use sqlx_core::error::Error;
pub use sqlx_core::executor::Executor;
pub use sqlx_core::pool::Pool;
pub use sqlx_core::query::query;
pub use sqlx_core::query_scalar::query_scalar;
pub use sqlx_core::row::Row;
/// Marks a SQL string as audited for injection (SQLx 0.9 refuses other dynamic SQL).
///
/// Only the Postgres, MySQL and Redshift providers use it, for the user's own SQL
/// (run as written, with numeric LIMIT/OFFSET appended) and for wrappers around it
/// (`EXPLAIN ...`, `SELECT COUNT(*) FROM (...)`). The datasource runs the user's
/// queries on the user's own database by design; no other input is interpolated.
pub use sqlx_core::sql_str::AssertSqlSafe;
pub use sqlx_core::sql_str::SqlSafeStr;
pub use sqlx_core::statement::Statement;
pub use sqlx_core::type_info::TypeInfo;
#[cfg(feature = "mysql")]
pub use sqlx_mysql::{self as mysql, MySqlPool};
#[cfg(feature = "postgres")]
pub use sqlx_postgres::{self as postgres, PgPool};
