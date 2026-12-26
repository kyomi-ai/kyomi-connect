//! Helpers for the live value-type tests.
//!
//! They read every result twice, buffered and streamed, and require the two to
//! agree, so each assertion covers both paths.

use arrow::array::{Array, AsArray};
use arrow::compute::cast;
use arrow::datatypes::{DataType, Time64MicrosecondType, TimeUnit};
use arrow::ipc::reader::StreamReader;
use arrow::record_batch::RecordBatch;
use arrow::util::display::array_value_to_string;
use futures_util::StreamExt;
use kyomi_connect_protocol::ArrowStreamEvent;
use kyomi_datasource::provider::DatasourceProvider;
use serde_json::Value;

/// One column of a result: its Arrow type and its cells, `None` for a null.
#[derive(Debug, PartialEq)]
pub struct Column {
    pub data_type: DataType,
    pub cells: Vec<Option<String>>,
}

/// An environment override for a test server setting.
pub fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_string())
}

pub async fn provider(
    db_type: &str,
    config: Value,
    credentials: Value,
) -> Box<dyn DatasourceProvider> {
    let ds_type: kyomi_connect_protocol::DatasourceType = db_type.parse().unwrap();
    kyomi_datasource::create_provider(&ds_type, &config, &credentials, None)
        .await
        .unwrap_or_else(|e| panic!("Failed to create {db_type} provider: {e}"))
}

/// A time is written here because MySQL's may be negative or over a day,
/// which Arrow's own formatter refuses.
fn cell(array: &dyn Array, row: usize) -> String {
    // Arrow's formatter knows offsets but not zone names.
    if matches!(array.data_type(), DataType::Timestamp(_, Some(zone)) if zone.as_ref() == "UTC") {
        let utc = DataType::Timestamp(TimeUnit::Microsecond, Some("+00:00".into()));
        return array_value_to_string(&cast(array, &utc).unwrap(), row).unwrap();
    }
    if *array.data_type() != DataType::Time64(TimeUnit::Microsecond) {
        return array_value_to_string(array, row).unwrap();
    }
    let micros = array.as_primitive::<Time64MicrosecondType>().value(row);
    let sign = if micros < 0 { "-" } else { "" };
    let (seconds, fraction) = (
        micros.unsigned_abs() / 1_000_000,
        micros.unsigned_abs() % 1_000_000,
    );
    let (hours, minutes) = (seconds / 3600, seconds / 60 % 60);
    format!(
        "{sign}{hours:02}:{minutes:02}:{:02}.{fraction:06}",
        seconds % 60
    )
}

fn column(batches: &[RecordBatch], index: usize) -> Column {
    let data_type = batches[0].column(index).data_type().clone();
    let mut cells = Vec::new();
    for batch in batches {
        let array = batch.column(index);
        for row in 0..array.len() {
            cells.push((!array.is_null(row)).then(|| cell(array, row)));
        }
    }
    Column { data_type, cells }
}

async fn buffered(provider: &dyn DatasourceProvider, sql: &str) -> Result<Column, String> {
    let result = provider
        .execute_query(sql, None, None, false, None)
        .await
        .map_err(|e| e.to_string())?;
    if let Some(error) = result.error {
        return Err(error);
    }
    let batch = result.record_batch.expect("a successful query has a batch");
    Ok(column(&[batch], 0))
}

async fn streamed(provider: &dyn DatasourceProvider, sql: &str) -> Result<Column, String> {
    let mut stream = provider
        .execute_query_stream_arrow(sql, None, None, false, Some(2))
        .await
        .map_err(|e| e.to_string())?;
    let mut batches = Vec::new();
    while let Some(event) = stream.next().await {
        if let ArrowStreamEvent::Batch { ipc_bytes, .. } = event.map_err(|e| e.to_string())? {
            let reader = StreamReader::try_new(std::io::Cursor::new(ipc_bytes), None).unwrap();
            batches.extend(reader.map(Result::unwrap));
        }
    }
    Ok(column(&batches, 0))
}

/// The first column of `sql`, read both ways.
pub async fn read(provider: &dyn DatasourceProvider, sql: &str) -> Result<Column, String> {
    let one = buffered(provider, sql).await;
    let two = streamed(provider, sql).await;
    match (&one, &two) {
        (Ok(a), Ok(b)) => assert_eq!(a, b, "buffered and streamed differ for {sql}"),
        (Err(_), Err(_)) => {}
        _ => panic!("buffered {one:?} but streamed {two:?} for {sql}"),
    }
    one
}
