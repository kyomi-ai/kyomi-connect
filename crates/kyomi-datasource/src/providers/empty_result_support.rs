//! What every REST driver's empty result must look like.

use arrow::ipc::reader::StreamReader;
use futures_util::StreamExt;
use kyomi_connect_protocol::ArrowStreamEvent;

use crate::provider::{DatasourceProvider, QueryStatus};

/// `sql` returns no rows and the columns `names`, buffered and streamed.
pub(crate) async fn assert_empty_keeps_columns(
    provider: &dyn DatasourceProvider,
    sql: &str,
    names: &[&str],
) {
    let result = provider
        .execute_query(sql, None, None, false, None)
        .await
        .unwrap();
    assert_eq!(result.status, QueryStatus::Success, "{:?}", result.error);
    let columns: Vec<_> = result
        .columns
        .unwrap()
        .into_iter()
        .map(|c| c.name)
        .collect();
    assert_eq!(columns, names);
    let batch = result.record_batch.unwrap();
    assert_eq!(batch.num_rows(), 0);
    let fields: Vec<_> = batch
        .schema()
        .fields()
        .iter()
        .map(|f| f.name().clone())
        .collect();
    assert_eq!(fields, names);

    let mut stream = provider
        .execute_query_stream_arrow(sql, None, None, false, None)
        .await
        .unwrap();
    let mut schema = Vec::new();
    let mut completed = false;
    while let Some(event) = stream.next().await {
        match event.unwrap() {
            ArrowStreamEvent::Schema { schema_ipc, .. } => {
                let reader = StreamReader::try_new(std::io::Cursor::new(schema_ipc), None).unwrap();
                schema = reader
                    .schema()
                    .fields()
                    .iter()
                    .map(|f| f.name().clone())
                    .collect();
            }
            ArrowStreamEvent::Batch { .. } => {}
            ArrowStreamEvent::Complete {
                total_rows_returned,
                ..
            } => {
                assert_eq!(total_rows_returned, 0);
                completed = true;
            }
        }
    }
    assert!(completed, "the stream did not complete");
    assert_eq!(schema, names);
}
