//! Shared helpers for datasource providers.
//!
//! Contains three categories of shared code:
//!
//! - **Query preparation**: [`prepare_query`] (SQL normalisation + pagination)
//!   and [`prepare_query_databricks`] (Databricks-specific variant). Used by
//!   PostgreSQL, MySQL, Redshift, ClickHouse, Snowflake, and Databricks.
//!
//! - **Arrow stream channel**: [`make_arrow_stream_channel`] creates an mpsc
//!   channel and converts the receiver into an [`ArrowStream`]. Used by all
//!   providers that implement `execute_query_stream_arrow`.
//!
//! - **sqlx Arrow streaming driver**: [`drive_sqlx_stream_arrow`] drives a
//!   sqlx row stream through the Schema → Batch* → Complete event protocol.
//!   Used by PostgreSQL, MySQL, and Redshift.

#[cfg(any(feature = "postgres", feature = "mysql", feature = "redshift"))]
use crate::sqlx;
use std::time::Instant;

#[cfg(any(feature = "postgres", feature = "mysql", feature = "redshift"))]
use crate::sqlx::Row;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "redshift"))]
use futures_util::StreamExt;

use crate::provider::ColumnInfo;
use kyomi_connect_protocol::Error;

use crate::arrow_builder::ArrowResultBuilder;
use arrow::datatypes::Schema;
use arrow::ipc::writer::StreamWriter;
use kyomi_connect_protocol::ArrowStreamEvent;

use super::sql_clauses::{Dialect, split_closing_clauses};

// ---------------------------------------------------------------------------
// prepare_query — shared SQL normalisation + pagination
// ---------------------------------------------------------------------------

/// Result of query preparation: the final SQL and whether it is a SELECT.
pub(crate) struct PreparedQuery {
    /// The final SQL string with pagination applied (if applicable).
    pub sql: String,
    /// The stripped SQL (no trailing semicolons, no pagination) — for count queries.
    pub sql_stripped: String,
    /// Whether the original SQL is a SELECT/WITH (used to decide total-count).
    pub is_select: bool,
}

/// Strip trailing semicolons, detect SELECT/WITH, and apply LIMIT/OFFSET
/// pagination for providers that use a default 1000-row limit.
///
/// Used by PostgreSQL, MySQL, ClickHouse, and Snowflake (all share the same
/// normalisation rules).
///
/// The pagination is written before the clauses `dialect` requires to be last.
pub(crate) fn prepare_query(
    sql: &str,
    limit: Option<u32>,
    offset: Option<u32>,
    dialect: Dialect,
) -> PreparedQuery {
    let sql_stripped = sql.trim().trim_end_matches(';').trim();
    let sql_upper = sql_stripped.to_uppercase();
    let is_select = sql_upper.starts_with("SELECT") || sql_upper.starts_with("WITH");

    let effective_limit = limit.unwrap_or(1000);
    let effective_offset = offset.unwrap_or(0);

    let paginated_sql = if is_select && !sql_upper.contains("LIMIT") {
        let pagination = format!("LIMIT {effective_limit} OFFSET {effective_offset}");
        match split_closing_clauses(sql_stripped, dialect) {
            (_, "") => format!("{sql_stripped} {pagination}"),
            (head, tail) => format!("{head}\n{pagination}\n{tail}"),
        }
    } else {
        sql_stripped.to_string()
    };

    PreparedQuery {
        sql: paginated_sql,
        sql_stripped: sql_stripped.to_string(),
        is_select,
    }
}

/// Result of Databricks query preparation.
#[cfg(feature = "databricks")]
pub(crate) struct PreparedQueryDatabricks {
    /// The final SQL string with pagination applied (if applicable).
    pub sql: String,
    /// The stripped SQL (no trailing semicolons, no pagination) — for count queries.
    pub sql_stripped: String,
    /// Whether the original SQL is a SELECT/WITH.
    pub is_select: bool,
    /// Whether the SQL is a metadata command (SHOW, DESCRIBE, DESC).
    pub is_metadata_command: bool,
}

/// Prepare a query for Databricks, which has different pagination rules:
/// - No default 1000-row limit (only applies LIMIT when explicitly provided)
/// - Skips metadata commands (SHOW, DESCRIBE, DESC) from total count
#[cfg(feature = "databricks")]
pub(crate) fn prepare_query_databricks(
    sql: &str,
    limit: Option<u32>,
    offset: Option<u32>,
) -> PreparedQueryDatabricks {
    let sql_stripped = sql.trim().trim_end_matches(';').trim();
    let sql_upper = sql_stripped.to_uppercase();
    let is_select = sql_upper.starts_with("SELECT") || sql_upper.starts_with("WITH");

    let is_metadata_command = sql_upper.starts_with("SHOW ")
        || sql_upper.starts_with("DESCRIBE ")
        || sql_upper.starts_with("DESC ");

    let paginated_sql = if let Some(lim) = limit {
        if !sql_upper.contains("LIMIT") {
            let effective_offset = offset.unwrap_or(0);
            format!("{sql_stripped} LIMIT {lim} OFFSET {effective_offset}")
        } else {
            sql_stripped.to_string()
        }
    } else {
        sql_stripped.to_string()
    };

    PreparedQueryDatabricks {
        sql: paginated_sql,
        sql_stripped: sql_stripped.to_string(),
        is_select,
        is_metadata_command,
    }
}

// ---------------------------------------------------------------------------
// Arrow streaming helpers
// ---------------------------------------------------------------------------

/// Serialize an Arrow [`Schema`] to IPC stream bytes.
///
/// Creates a StreamWriter, which writes the schema as its header, then
/// immediately finishes. The resulting bytes contain just the schema message
/// and the end-of-stream marker.
pub(crate) fn schema_to_ipc_bytes(schema: &Schema) -> Result<Vec<u8>, arrow::error::ArrowError> {
    let mut buf = Vec::new();
    let mut writer = StreamWriter::try_new(&mut buf, schema)?;
    writer.finish()?;
    Ok(buf)
}

/// Create an mpsc channel and convert the receiver into an [`ArrowStream`].
///
/// Delegates to [`crate::stream::make_arrow_stream_channel`].
pub(crate) fn make_arrow_stream_channel() -> (
    tokio::sync::mpsc::Sender<kyomi_connect_protocol::Result<ArrowStreamEvent>>,
    kyomi_connect_protocol::ArrowStream,
) {
    crate::stream::make_arrow_stream_channel()
}

/// The message for a query the database driver could not run.
///
/// sqlx cannot describe a PostgreSQL multirange (`typtype` `m`, code 109) and
/// fails the whole query without naming the column, so say what to do instead.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "redshift"))]
pub(crate) fn query_error_message(error: &sqlx::Error) -> String {
    let message = error.to_string();
    if message.contains("\"typtype\"") && message.contains("unknown type code 109") {
        "the query returns a multirange value that Kyomi cannot show; \
         cast the column to text or leave it out of the query"
            .to_string()
    } else {
        message
    }
}

/// How an empty result gets its columns from the statement.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "redshift"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Describe {
    /// From the statement the query left prepared on its connection. For
    /// PostgreSQL and Redshift, where a query whose columns have changed
    /// fails and is prepared again.
    Prepared,
    /// From a new prepare. MySQL answers such a query with the new columns but
    /// keeps the old ones on the prepared statement.
    Afresh,
}

/// Run `sql` and return its rows with their columns.
///
/// A row carries its own column metadata. With no rows there is none to read,
/// so it comes from the statement, as `describe` says.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "redshift"))]
pub(crate) async fn fetch_all_with_columns<DB>(
    pool: &sqlx::Pool<DB>,
    sql: &str,
    describe: Describe,
    columns_of: fn(&[DB::Column]) -> Vec<ColumnInfo>,
) -> Result<(Vec<DB::Row>, Vec<ColumnInfo>), sqlx::Error>
where
    DB: sqlx::Database + sqlx::HasStatementCache,
    DB::Arguments: sqlx::IntoArguments<DB>,
    for<'c> &'c mut DB::Connection: sqlx::Executor<'c, Database = DB>,
{
    let mut conn = pool.acquire().await?;
    let rows = sqlx::query::<DB>(sqlx::AssertSqlSafe(sql.to_string()))
        .fetch_all(&mut *conn)
        .await?;
    let columns = match rows.first() {
        Some(row) => columns_of(row.columns()),
        None => statement_columns(&mut conn, sql, describe, columns_of).await?,
    };
    Ok((rows, columns))
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "redshift"))]
async fn statement_columns<DB>(
    conn: &mut DB::Connection,
    sql: &str,
    describe: Describe,
    columns_of: fn(&[DB::Column]) -> Vec<ColumnInfo>,
) -> Result<Vec<ColumnInfo>, sqlx::Error>
where
    DB: sqlx::Database + sqlx::HasStatementCache,
    for<'c> &'c mut DB::Connection: sqlx::Executor<'c, Database = DB>,
{
    if describe == Describe::Afresh {
        sqlx::Connection::clear_cached_statements(&mut *conn).await?;
    }
    let statement = sqlx::Executor::prepare(
        conn,
        sqlx::SqlSafeStr::into_sql_str(sqlx::AssertSqlSafe(sql.to_string())),
    )
    .await?;
    Ok(columns_of(sqlx::Statement::columns(&statement)))
}

/// The query a row stream runs, and how to report it.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "redshift"))]
pub(crate) struct StreamQuery {
    pub(crate) sql: String,
    /// Pre-computed total count, if there is one.
    pub(crate) total_rows: Option<i64>,
    /// Rows per batch event.
    pub(crate) chunk_size: usize,
    /// Timer started before the query began.
    pub(crate) start: Instant,
    /// How an empty result gets its columns.
    pub(crate) describe: Describe,
}

/// Drive a sqlx row stream through the Arrow Schema -> Batch* -> Complete
/// event protocol.
///
/// This is the Arrow counterpart of the deleted JSON streaming driver. Instead of
/// collecting JSON rows into `Vec<Vec<Value>>` chunks, it uses
/// [`ArrowResultBuilder`] to build Arrow RecordBatches and emits
/// [`ArrowStreamEvent`] events.
///
/// The caller supplies:
/// - `tx` — sender half of the mpsc channel
/// - `pool` — the pool to run the query on
/// - `query` — the SQL and how to report it, see [`StreamQuery`]
/// - `columns_of` — the column metadata of a row or a statement
/// - `convert_row_arrow` — closure: `(&R, &[ColumnInfo], &mut ArrowResultBuilder)`
///   that appends column values and calls `builder.finish_row()`
#[cfg(any(feature = "postgres", feature = "mysql", feature = "redshift"))]
pub(crate) async fn drive_sqlx_stream_arrow<DB, FR>(
    tx: tokio::sync::mpsc::Sender<kyomi_connect_protocol::Result<ArrowStreamEvent>>,
    pool: sqlx::Pool<DB>,
    query: StreamQuery,
    columns_of: fn(&[DB::Column]) -> Vec<ColumnInfo>,
    convert_row_arrow: FR,
) where
    DB: sqlx::Database + sqlx::HasStatementCache,
    DB::Arguments: sqlx::IntoArguments<DB>,
    for<'c> &'c mut DB::Connection: sqlx::Executor<'c, Database = DB>,
    FR: Fn(&DB::Row, &[ColumnInfo], &mut ArrowResultBuilder),
{
    let StreamQuery {
        sql,
        total_rows,
        chunk_size,
        start,
        describe,
    } = query;
    let mut conn = match tokio::time::timeout(crate::DATASOURCE_TIMEOUT_QUERY, pool.acquire()).await
    {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => return send_query_error(&tx, &e).await,
        Err(_) => return send_query_timeout(&tx).await,
    };
    let mut row_stream = sqlx::query::<DB>(sqlx::AssertSqlSafe(sql.clone())).fetch(&mut *conn);

    let mut columns: Vec<ColumnInfo> = Vec::new();
    let mut columns_ready = false;
    let mut builder: Option<ArrowResultBuilder> = None;
    let mut chunk_index: u32 = 0;
    let mut total_rows_returned: u64 = 0;

    loop {
        let next = tokio::time::timeout(crate::DATASOURCE_TIMEOUT_QUERY, row_stream.next()).await;

        let row_item = match next {
            Ok(Some(Ok(row))) => Some(row),
            Ok(Some(Err(e))) => return send_query_error(&tx, &e).await,
            Ok(None) => None,
            Err(_) => return send_query_timeout(&tx).await,
        };

        match row_item {
            Some(row) => {
                // Extract column metadata from the first row and send Schema event
                if !columns_ready {
                    columns = columns_of(row.columns());
                    columns_ready = true;

                    if !send_schema(&tx, &columns, total_rows).await {
                        return;
                    }

                    builder = Some(ArrowResultBuilder::new(&columns));
                }

                // Convert row to Arrow values
                let b = builder
                    .as_mut()
                    .expect("builder initialized with first row");
                convert_row_arrow(&row, &columns, b);
                total_rows_returned += 1;

                // Flush batch when full
                if b.row_count() >= chunk_size {
                    let full_builder = builder.take().unwrap();
                    match full_builder.finish_to_ipc() {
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
                    builder = Some(ArrowResultBuilder::new(&columns));
                }
            }
            None => {
                // Stream exhausted. With no rows, the columns come from the
                // statement, which needs the connection the stream borrows.
                drop(row_stream);
                if !columns_ready {
                    let described = tokio::time::timeout(
                        crate::DATASOURCE_TIMEOUT_QUERY,
                        statement_columns(&mut conn, &sql, describe, columns_of),
                    )
                    .await;
                    let columns = match described {
                        Ok(Ok(columns)) => columns,
                        Ok(Err(e)) => return send_query_error(&tx, &e).await,
                        Err(_) => return send_query_timeout(&tx).await,
                    };
                    if !send_schema(&tx, &columns, total_rows).await {
                        return;
                    }
                }
                // The database is done; a slow reader must not hold its
                // connection.
                drop(conn);

                // Flush remaining rows
                if let Some(remaining) = builder.take().filter(|b| b.row_count() > 0) {
                    match remaining.finish_to_ipc() {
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
                }

                let execution_time_ms = start.elapsed().as_millis() as i64;
                let _ = tx
                    .send(Ok(ArrowStreamEvent::Complete {
                        execution_time_ms: Some(execution_time_ms),
                        bytes_processed: None,
                        total_chunks: chunk_index,
                        total_rows_returned,
                    }))
                    .await;
                return;
            }
        }
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "redshift"))]
type EventSender = tokio::sync::mpsc::Sender<kyomi_connect_protocol::Result<ArrowStreamEvent>>;

#[cfg(any(feature = "postgres", feature = "mysql", feature = "redshift"))]
async fn send_query_error(tx: &EventSender, error: &sqlx::Error) {
    let _ = tx
        .send(Err(Error::Internal(format!(
            "Query error: {}",
            query_error_message(error)
        ))))
        .await;
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "redshift"))]
async fn send_query_timeout(tx: &EventSender) {
    let _ = tx
        .send(Err(Error::Internal(format!(
            "Query timed out after {}s",
            crate::DATASOURCE_TIMEOUT_QUERY.as_secs()
        ))))
        .await;
}

/// Send the Schema event. `false` means the stream is over.
#[cfg(any(feature = "postgres", feature = "mysql", feature = "redshift"))]
async fn send_schema(tx: &EventSender, columns: &[ColumnInfo], total_rows: Option<i64>) -> bool {
    let builder = ArrowResultBuilder::new(columns);
    let event = schema_to_ipc_bytes(builder.schema())
        .map(|schema_ipc| ArrowStreamEvent::Schema {
            schema_ipc,
            columns: columns.to_vec(),
            total_rows,
        })
        .map_err(|e| Error::Internal(format!("Arrow schema serialization error: {e}")));
    let ok = event.is_ok();
    tx.send(event).await.is_ok() && ok
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pagination_goes_before_closing_clauses() {
        let prepared = prepare_query("SELECT x FROM t FOR UPDATE", None, None, Dialect::MySql);
        assert_eq!(
            prepared.sql,
            "SELECT x FROM t\nLIMIT 1000 OFFSET 0\nFOR UPDATE"
        );
        let prepared = prepare_query(
            "SELECT 1 -- c\nSETTINGS a = 1",
            Some(5),
            None,
            Dialect::ClickHouse,
        );
        assert_eq!(
            prepared.sql,
            "SELECT 1 -- c\nLIMIT 5 OFFSET 0\nSETTINGS a = 1"
        );
        // PostgreSQL takes the pagination after a locking clause.
        let prepared = prepare_query("SELECT x FROM t FOR UPDATE", None, None, Dialect::Other);
        assert_eq!(
            prepared.sql,
            "SELECT x FROM t FOR UPDATE LIMIT 1000 OFFSET 0"
        );
    }

    #[test]
    fn prepare_query_strips_semicolons_and_whitespace() {
        let pq = prepare_query("  SELECT 1 ;  ", None, None, Dialect::Other);
        assert_eq!(pq.sql, "SELECT 1 LIMIT 1000 OFFSET 0");
        assert!(pq.is_select);
    }

    #[test]
    fn prepare_query_applies_custom_limit_offset() {
        let pq = prepare_query("SELECT * FROM t", Some(50), Some(10), Dialect::Other);
        assert_eq!(pq.sql, "SELECT * FROM t LIMIT 50 OFFSET 10");
        assert!(pq.is_select);
    }

    #[test]
    fn prepare_query_preserves_existing_limit() {
        let pq = prepare_query(
            "SELECT * FROM t LIMIT 5",
            Some(50),
            Some(10),
            Dialect::Other,
        );
        assert_eq!(pq.sql, "SELECT * FROM t LIMIT 5");
        assert!(pq.is_select);
    }

    #[test]
    fn prepare_query_non_select() {
        let pq = prepare_query("INSERT INTO t VALUES (1)", None, None, Dialect::Other);
        assert_eq!(pq.sql, "INSERT INTO t VALUES (1)");
        assert!(!pq.is_select);
    }

    #[test]
    fn prepare_query_with_cte() {
        let pq = prepare_query(
            "WITH cte AS (SELECT 1) SELECT * FROM cte",
            None,
            None,
            Dialect::Other,
        );
        assert!(pq.is_select);
        assert!(pq.sql.contains("LIMIT 1000"));
    }

    #[cfg(feature = "databricks")]
    #[test]
    fn prepare_query_databricks_no_default_limit() {
        let pq = prepare_query_databricks("SELECT * FROM t", None, None);
        assert_eq!(pq.sql, "SELECT * FROM t");
        assert!(pq.is_select);
        assert!(!pq.is_metadata_command);
    }

    #[cfg(feature = "databricks")]
    #[test]
    fn prepare_query_databricks_with_explicit_limit() {
        let pq = prepare_query_databricks("SELECT * FROM t", Some(100), Some(20));
        assert_eq!(pq.sql, "SELECT * FROM t LIMIT 100 OFFSET 20");
        assert!(pq.is_select);
    }

    #[cfg(feature = "databricks")]
    #[test]
    fn prepare_query_databricks_metadata_command() {
        let pq = prepare_query_databricks("SHOW CATALOGS", None, None);
        assert!(pq.is_metadata_command);
        let pq = prepare_query_databricks("DESCRIBE TABLE t", None, None);
        assert!(pq.is_metadata_command);
        let pq = prepare_query_databricks("DESC TABLE t", None, None);
        assert!(pq.is_metadata_command);
    }
}
