//! The columns of a result, read both ways.

use arrow::datatypes::{DataType, Schema};
use arrow::ipc::reader::StreamReader;
use futures_util::StreamExt;
use kyomi_connect_protocol::ArrowStreamEvent;
use kyomi_datasource::provider::{DatasourceProvider, QueryStatus};

/// What a result says about its columns, and how many rows it holds.
#[derive(Debug, PartialEq)]
pub struct Shape {
    /// Each column's name and Arrow type, from the data itself.
    pub schema: Vec<(String, DataType)>,
    /// Each column's name and reported type, from the column metadata.
    pub columns: Vec<(String, String)>,
    pub rows: usize,
}

fn fields(schema: &Schema) -> Vec<(String, DataType)> {
    schema
        .fields()
        .iter()
        .map(|f| (f.name().clone(), f.data_type().clone()))
        .collect()
}

async fn buffered(provider: &dyn DatasourceProvider, sql: &str) -> Shape {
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
    let columns = result.columns.unwrap_or_default();
    Shape {
        schema: result
            .record_batch
            .as_ref()
            .map(|b| fields(&b.schema()))
            .unwrap_or_default(),
        columns: columns
            .iter()
            .map(|c| (c.name.clone(), format!("{:?}", c.col_type)))
            .collect(),
        rows: result.record_batch.map_or(0, |b| b.num_rows()),
    }
}

async fn streamed(provider: &dyn DatasourceProvider, sql: &str) -> Shape {
    let mut stream = provider
        .execute_query_stream_arrow(sql, None, None, false, None)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
    let mut shape = None;
    let mut rows = 0;
    while let Some(event) = stream.next().await {
        match event.unwrap_or_else(|e| panic!("{sql}: {e}")) {
            ArrowStreamEvent::Schema {
                schema_ipc,
                columns,
                ..
            } => {
                let reader = StreamReader::try_new(std::io::Cursor::new(schema_ipc), None).unwrap();
                shape = Some((
                    fields(&reader.schema()),
                    columns
                        .iter()
                        .map(|c| (c.name.clone(), format!("{:?}", c.col_type)))
                        .collect(),
                ));
            }
            ArrowStreamEvent::Batch { ipc_bytes, .. } => {
                let reader = StreamReader::try_new(std::io::Cursor::new(ipc_bytes), None).unwrap();
                rows += reader.map(|b| b.unwrap().num_rows()).sum::<usize>();
            }
            ArrowStreamEvent::Complete { .. } => {}
        }
    }
    let (schema, columns) = shape.unwrap_or_else(|| panic!("{sql}: no schema event"));
    Shape {
        schema,
        columns,
        rows,
    }
}

/// The columns of `sql`, read both ways.
pub async fn shape(provider: &dyn DatasourceProvider, sql: &str) -> Shape {
    let one = buffered(provider, sql).await;
    let two = streamed(provider, sql).await;
    assert_eq!(one, two, "buffered and streamed differ for {sql}");
    one
}

/// `empty` must have the columns `full` has, and no rows.
pub async fn assert_empty_keeps_columns(
    provider: &dyn DatasourceProvider,
    full: &str,
    empty: &str,
) {
    let full = shape(provider, full).await;
    assert!(full.rows > 0, "the comparison query returns no rows");
    let empty = shape(provider, empty).await;
    assert_eq!(empty.rows, 0);
    assert_eq!(empty.schema, full.schema);
    assert_eq!(empty.columns, full.columns);
}
