//! Turn the Arrow types FlareDB sends that Kyomi cannot read into text.
//!
//! Kyomi's chart renderer reads strings, integers, floats, booleans, dates,
//! times, timestamps and 128-bit decimals. A column of any other type would be
//! drawn blank, so it is rewritten here as a string column.

use std::sync::Arc;

use arrow::array::{Array, ArrayRef, AsArray, StringArray};
use arrow::compute::cast;
use arrow::datatypes::{DataType, Field, Schema};
use arrow::error::ArrowError;
use arrow::record_batch::RecordBatch;
use arrow::util::display::{ArrayFormatter, FormatOptions};
use serde_json::Value;

/// `batch` with every column in a type Kyomi can read.
///
/// The error names the first column whose type has no text form.
pub(super) fn displayable(batch: &RecordBatch) -> Result<RecordBatch, String> {
    let schema = batch.schema();
    let mut fields = Vec::with_capacity(batch.num_columns());
    let mut columns = Vec::with_capacity(batch.num_columns());

    for (field, column) in schema.fields().iter().zip(batch.columns()) {
        if is_read_as_is(field.data_type()) {
            fields.push(Arc::clone(field));
            columns.push(Arc::clone(column));
            continue;
        }
        let text = as_text(column).map_err(|_| {
            format!(
                "column \"{}\" has a {} value that Kyomi cannot show; \
                 cast the column to text or leave it out of the query",
                field.name(),
                field.data_type()
            )
        })?;
        fields.push(Arc::new(Field::new(field.name(), DataType::Utf8, true)));
        columns.push(Arc::new(text) as ArrayRef);
    }

    RecordBatch::try_new(Arc::new(Schema::new(fields)), columns)
        .map_err(|e| format!("FlareDB result could not be read: {e}"))
}

fn is_read_as_is(data_type: &DataType) -> bool {
    matches!(
        data_type,
        DataType::Null
            | DataType::Utf8
            | DataType::LargeUtf8
            | DataType::Int8
            | DataType::Int16
            | DataType::Int32
            | DataType::Int64
            | DataType::UInt8
            | DataType::UInt16
            | DataType::UInt32
            | DataType::UInt64
            | DataType::Float32
            | DataType::Float64
            | DataType::Boolean
            | DataType::Date32
            | DataType::Date64
            | DataType::Timestamp(_, _)
            | DataType::Time32(_)
            | DataType::Time64(_)
            | DataType::Decimal128(_, _)
    )
}

fn as_text(column: &ArrayRef) -> Result<StringArray, ArrowError> {
    (0..column.len())
        .map(|row| {
            Ok(match json(column, row)? {
                Value::Null => None,
                Value::String(text) => Some(text),
                other => Some(other.to_string()),
            })
        })
        .collect::<Result<Vec<Option<String>>, ArrowError>>()
        .map(StringArray::from)
}

/// One cell as JSON. Lists, structs and maps keep their shape; a value JSON
/// has no type for is its text form.
fn json(array: &ArrayRef, row: usize) -> Result<Value, ArrowError> {
    if array.is_null(row) || *array.data_type() == DataType::Null {
        return Ok(Value::Null);
    }
    Ok(match array.data_type() {
        DataType::Boolean => Value::Bool(array.as_boolean().value(row)),
        DataType::Int8
        | DataType::Int16
        | DataType::Int32
        | DataType::Int64
        | DataType::UInt8
        | DataType::UInt16
        | DataType::UInt32
        | DataType::UInt64
        | DataType::Float16
        | DataType::Float32
        | DataType::Float64 => {
            let text = display(array, row)?;
            // NaN and Infinity are not JSON numbers and stay text.
            serde_json::from_str::<serde_json::Number>(&text)
                .map(Value::Number)
                .unwrap_or(Value::String(text))
        }
        DataType::Binary => hex(array.as_binary::<i32>().value(row)),
        DataType::LargeBinary => hex(array.as_binary::<i64>().value(row)),
        DataType::BinaryView => hex(array.as_binary_view().value(row)),
        DataType::FixedSizeBinary(_) => hex(array.as_fixed_size_binary().value(row)),
        DataType::List(_) => list(&array.as_list::<i32>().value(row))?,
        DataType::LargeList(_) => list(&array.as_list::<i64>().value(row))?,
        DataType::FixedSizeList(_, _) => list(&array.as_fixed_size_list().value(row))?,
        DataType::Struct(_) => {
            let record = array.as_struct();
            Value::Object(
                record
                    .fields()
                    .iter()
                    .zip(record.columns())
                    .map(|(field, column)| Ok((field.name().clone(), json(column, row)?)))
                    .collect::<Result<_, ArrowError>>()?,
            )
        }
        DataType::Map(_, _) => {
            let entries = array.as_map().value(row);
            let (keys, values) = (entries.column(0), entries.column(1));
            // A list or struct cannot name a JSON member without being written
            // as text, which would be escaped again at every level of keys
            // inside keys, so such a map is a list of pairs.
            if keys.data_type().is_nested() {
                return (0..entries.len())
                    .map(|i| Ok(Value::Array(vec![json(keys, i)?, json(values, i)?])))
                    .collect();
            }
            Value::Object(
                (0..entries.len())
                    .map(|i| {
                        let key = match json(keys, i)? {
                            Value::String(key) => key,
                            other => other.to_string(),
                        };
                        Ok((key, json(values, i)?))
                    })
                    .collect::<Result<_, ArrowError>>()?,
            )
        }
        // Unpack this row only, not the whole column for every row.
        DataType::Dictionary(_, value_type) => json(&cast(&array.slice(row, 1), value_type)?, 0)?,
        DataType::Union(_, _) | DataType::RunEndEncoded(_, _) => {
            return Err(ArrowError::NotYetImplemented(array.data_type().to_string()));
        }
        // Strings, dates, times, timestamps, decimals, intervals and durations.
        _ => Value::String(display(array, row)?),
    })
}

fn list(items: &ArrayRef) -> Result<Value, ArrowError> {
    (0..items.len()).map(|i| json(items, i)).collect()
}

fn display(array: &ArrayRef, row: usize) -> Result<String, ArrowError> {
    let options = FormatOptions::default();
    ArrayFormatter::try_new(array.as_ref(), &options)?
        .value(row)
        .try_to_string()
}

fn hex(bytes: &[u8]) -> Value {
    Value::String(super::super::hex_literal(bytes))
}

#[cfg(test)]
mod tests {
    use arrow::array::builder::{ListBuilder, StringBuilder};
    use arrow::array::{
        BinaryArray, Int32Array, ListArray, MapArray, StringViewArray, StructArray, UnionArray,
    };
    use arrow::buffer::OffsetBuffer;
    use arrow::datatypes::Int32Type;

    use super::*;

    fn batch(column: ArrayRef) -> RecordBatch {
        RecordBatch::try_from_iter([("v", column)]).unwrap()
    }

    fn shown(column: ArrayRef) -> Vec<Option<String>> {
        let batch = displayable(&batch(column)).unwrap();
        batch
            .column(0)
            .as_string::<i32>()
            .iter()
            .map(|cell| cell.map(str::to_string))
            .collect()
    }

    #[test]
    fn types_kyomi_cannot_read_become_text() {
        assert_eq!(
            shown(Arc::new(StringViewArray::from(vec![Some("a"), None]))),
            [Some("a".to_string()), None]
        );
        assert_eq!(
            shown(Arc::new(BinaryArray::from(vec![&[0u8, 0xff][..]]))),
            [Some("0x00FF".to_string())]
        );
        let list = ListArray::from_iter_primitive::<Int32Type, _, _>(vec![
            Some(vec![Some(1), None]),
            None,
        ]);
        assert_eq!(shown(Arc::new(list)), [Some("[1,null]".to_string()), None]);
        let record = StructArray::from(vec![(
            Arc::new(Field::new("n", DataType::Int32, false)),
            Arc::new(Int32Array::from(vec![7])) as ArrayRef,
        )]);
        assert_eq!(shown(Arc::new(record)), [Some(r#"{"n":7}"#.to_string())]);
    }

    #[test]
    fn readable_types_are_left_as_they_are() {
        let column: ArrayRef = Arc::new(Int32Array::from(vec![1]));
        let out = displayable(&batch(Arc::clone(&column))).unwrap();
        assert_eq!(out.column(0).data_type(), &DataType::Int32);
    }

    #[test]
    fn a_type_with_no_text_form_is_refused_by_name() {
        let union = UnionArray::try_new(
            [(0i8, Arc::new(Field::new("i", DataType::Int32, false)))]
                .into_iter()
                .collect(),
            vec![0i8].into(),
            None,
            vec![Arc::new(Int32Array::from(vec![1])) as ArrayRef],
        )
        .unwrap();
        let error = displayable(&batch(Arc::new(union))).unwrap_err();
        assert!(error.contains("column \"v\""), "{error}");
    }

    #[test]
    fn maps_keyed_by_maps_stay_small() {
        let mut keys: ArrayRef = Arc::new(StringArray::from(vec!["a\"b"]));
        for _ in 0..16 {
            let entries = StructArray::from(vec![
                (
                    Arc::new(Field::new("keys", keys.data_type().clone(), false)),
                    Arc::clone(&keys),
                ),
                (
                    Arc::new(Field::new("values", DataType::Utf8, true)),
                    Arc::new(StringArray::from(vec!["v"])) as ArrayRef,
                ),
            ]);
            let field = Arc::new(Field::new("entries", entries.data_type().clone(), false));
            let offsets = OffsetBuffer::from_lengths([1]);
            keys = Arc::new(MapArray::new(field, offsets, entries, None, false));
        }

        let text = as_text(&keys).unwrap();

        assert!(text.value(0).len() < 2_000, "{}", text.value(0).len());
    }

    #[test]
    fn map_keys_that_print_alike_both_show() {
        let mut keys = ListBuilder::new(StringBuilder::new());
        keys.append_value([Some("a, b")]);
        keys.append_value([Some("a"), Some("b")]);
        let keys: ArrayRef = Arc::new(keys.finish());
        let entries = StructArray::from(vec![
            (
                Arc::new(Field::new("keys", keys.data_type().clone(), false)),
                keys,
            ),
            (
                Arc::new(Field::new("values", DataType::Utf8, true)),
                Arc::new(StringArray::from(vec!["1", "2"])) as ArrayRef,
            ),
        ]);
        let field = Arc::new(Field::new("entries", entries.data_type().clone(), false));
        let offsets = OffsetBuffer::from_lengths([2]);
        let map: ArrayRef = Arc::new(MapArray::new(field, offsets, entries, None, false));

        assert_eq!(
            as_text(&map).unwrap().value(0),
            r#"[[["a, b"],"1"],[["a","b"],"2"]]"#
        );
    }
}
