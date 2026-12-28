//! One query, read as it arrives.
//!
//! ClickHouse answers `JSONCompact` as one JSON document. It is parsed while it
//! is received, and its rows are passed on in batches. The parser waits for its
//! consumer on a thread of its own: on the runtime's blocking pool, enough
//! paused consumers would stop all other blocking work.
//!
//! The response is received at the consumer's pace, through small fixed
//! buffers. A server ends a query whose response it cannot write for
//! `http_send_timeout`, so a consumer that stops reading for that long gets an
//! error.

use std::fmt;
use std::io::{self, BufReader, Cursor, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use kyomi_connect_protocol::{ArrowStreamEvent, Error};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

use super::stream_settings::{Plan, Used};
use super::{ResultFormat, RowParser, clickhouse_row_to_arrow, parse_meta};
use crate::arrow_builder::ArrowResultBuilder;
use crate::provider::ColumnInfo;

type Events = mpsc::Sender<kyomi_connect_protocol::Result<ArrowStreamEvent>>;
type Chunks = mpsc::Sender<io::Result<Vec<u8>>>;

/// Received chunks waiting to be parsed.
const CHUNKS_WAITING: usize = 4;

/// How much of the end of a response is kept, to find the server's error text.
const TAIL_BYTES: usize = 16 * 1024;

/// When a query was begun, and how long the server took to start answering it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Timing {
    pub(super) start: Instant,
    pub(super) answered: Duration,
}

/// Turn a successful response into stream events. `Complete` follows only a
/// document that ended as it should and reported no exception.
pub(super) async fn forward(
    response: reqwest::Response,
    events: Events,
    plan: Plan,
    server_tz_is_utc: bool,
    batch_rows: usize,
    timing: Timing,
    asked_rows: Option<u64>,
) {
    let Timing { start, answered } = timing;
    let Plan {
        format,
        send_timeout,
        caps,
        ..
    } = plan;
    let result_bytes = result_bytes(&response);
    let tag = exception_tag(&response);
    // The longest the response waited to be taken further.
    let stalled = Arc::new(AtomicU64::new(0));
    let longest_wait = stalled.clone();
    let (chunks, received) = mpsc::channel(CHUNKS_WAITING);
    let closed = events.clone();
    let (parsed, parser) = oneshot::channel();
    let parse = move || {
        let mut document = Document {
            events: &events,
            format,
            server_tz_is_utc,
            batch_rows,
            columns: None,
            rows: 0,
            batches: 0,
            exception: None,
            statistics: Value::Null,
        };
        let mut reader = BufReader::new(ChunkReader {
            received,
            current: Cursor::new(Vec::new()),
            tail: Vec::new(),
        });
        let outcome = document.read(&mut reader);
        let last = match (outcome, document.exception.take()) {
            (_, Some(exception)) => Err(Error::Internal(format!(
                "ClickHouse query error: {exception}"
            ))),
            (Err(e), None) => {
                // A server that fails partway writes why after the rows, so
                // read what is left before looking for it.
                if !events.is_closed() {
                    // A response that broke off has already given its error.
                    let _ = io::copy(&mut reader, &mut io::sink());
                }
                let waited = Duration::from_millis(longest_wait.load(Ordering::Relaxed));
                Err(Error::Internal(failure(
                    &e.to_string(),
                    &reader.get_ref().tail,
                    tag.as_deref(),
                    waited,
                    send_timeout,
                )))
            }
            (Ok(()), None) => {
                let used = Used::new(
                    &document.statistics,
                    document.rows,
                    result_bytes,
                    answered,
                    asked_rows,
                );
                match caps.reached(&used) {
                    Some(cut) => Err(Error::Internal(cut)),
                    None => Ok(ArrowStreamEvent::Complete {
                        execution_time_ms: Some(start.elapsed().as_millis() as i64),
                        bytes_processed: None,
                        total_chunks: document.batches,
                        total_rows_returned: document.rows,
                    }),
                }
            }
        };
        // A failed send means the consumer has gone.
        let _ = events.blocking_send(last);
        let _ = parsed.send(());
    };
    if let Err(e) = std::thread::Builder::new()
        .name("clickhouse-rows".into())
        .spawn(parse)
    {
        let _ = closed
            .send(Err(Error::Internal(format!(
                "Failed to read ClickHouse response: {e}"
            ))))
            .await;
        return;
    }

    tokio::select! {
        () = receive(response, chunks, &stalled) => {}
        // Dropping the response closes the connection, and the server ends a
        // query when it next fails to write to it.
        () = closed.closed() => {}
    }

    // The parser says when it is done; a panic drops the sender without that.
    if parser.await.is_err() {
        let _ = closed
            .send(Err(Error::Internal(
                "Failed to read ClickHouse response".into(),
            )))
            .await;
    }
}

async fn receive(mut response: reqwest::Response, chunks: Chunks, longest_wait: &AtomicU64) {
    loop {
        let chunk = match response.chunk().await {
            Ok(Some(chunk)) => Ok(chunk.to_vec()),
            Ok(None) => return,
            Err(e) => Err(io::Error::other(format!(
                "the response broke off: {}",
                e.without_url()
            ))),
        };
        let failed = chunk.is_err();
        let waiting = Instant::now();
        let sent = chunks.send(chunk).await;
        longest_wait.fetch_max(waiting.elapsed().as_millis() as u64, Ordering::Relaxed);
        if sent.is_err() || failed {
            return;
        }
    }
}

/// The received chunks as a blocking reader.
struct ChunkReader {
    received: mpsc::Receiver<io::Result<Vec<u8>>>,
    current: Cursor<Vec<u8>>,
    /// The last [`TAIL_BYTES`] received.
    tail: Vec<u8>,
}

impl Read for ChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let read = self.current.read(buf)?;
            if read > 0 || buf.is_empty() {
                return Ok(read);
            }
            match self.received.blocking_recv() {
                Some(chunk) => {
                    let chunk = chunk?;
                    self.tail.extend_from_slice(&chunk);
                    let excess = self.tail.len().saturating_sub(TAIL_BYTES);
                    self.tail.drain(..excess);
                    self.current = Cursor::new(chunk);
                }
                None => return Ok(0),
            }
        }
    }
}

/// The size of the result, which the server sends with the headers only when
/// the query was asked to end first.
pub(super) fn result_bytes(response: &reqwest::Response) -> Option<u64> {
    let summary = response.headers().get("x-clickhouse-summary")?;
    let summary: Value = serde_json::from_str(summary.to_str().ok()?).ok()?;
    summary.get("result_bytes")?.as_str()?.parse().ok()
}

/// What marks the server's error text in this response.
pub(super) fn exception_tag(response: &reqwest::Response) -> Option<String> {
    let tag = response.headers().get("x-clickhouse-exception-tag")?;
    Some(tag.to_str().ok()?.to_string())
}

/// The end of a response, where the server's error text is.
pub(super) fn tail(body: &[u8]) -> &[u8] {
    &body[body.len().saturating_sub(TAIL_BYTES)..]
}

/// Why a response could not be read to its end.
pub(super) fn failure(
    read_error: &str,
    tail: &[u8],
    tag: Option<&str>,
    longest_wait: Duration,
    send_timeout: Duration,
) -> String {
    let tail = String::from_utf8_lossy(tail);
    if let Some(exception) = appended_exception(&tail, tag) {
        return format!("ClickHouse query error: {exception}");
    }
    if !send_timeout.is_zero() && longest_wait >= send_timeout {
        return format!(
            "The reader of this result stopped reading for {} seconds, and ClickHouse \
             ends a query after {} seconds of that. The result is not complete; try again.",
            longest_wait.as_secs(),
            send_timeout.as_secs()
        );
    }
    format!("Failed to read ClickHouse response: {read_error}")
}

/// The error a server wrote after the rows it had already sent. Newer servers
/// set it between `__exception__` lines that carry the response's tag; older
/// ones append the text as it is.
fn appended_exception<'a>(tail: &'a str, tag: Option<&str>) -> Option<&'a str> {
    if let Some(tag) = tag {
        let marker = format!("__exception__\r\n{tag}\r\n");
        if let Some((_, after)) = tail.split_once(&marker) {
            // The closing line gives the message's length, then the tag.
            let text = after.split(tag).next().unwrap_or(after).trim_end();
            return Some(
                text.trim_end_matches(|c: char| c.is_ascii_digit())
                    .trim_end(),
            );
        }
    }
    let start = tail.rfind("Code: ")?;
    let text = tail[start..].trim_end();
    text.contains("DB::Exception").then_some(text)
}

struct Document<'a> {
    events: &'a Events,
    format: ResultFormat,
    server_tz_is_utc: bool,
    batch_rows: usize,
    columns: Option<(Vec<ColumnInfo>, Vec<String>)>,
    rows: u64,
    batches: u32,
    exception: Option<String>,
    statistics: Value,
}

impl Document<'_> {
    fn read(&mut self, reader: impl Read) -> serde_json::Result<()> {
        let mut json = serde_json::Deserializer::from_reader(reader);
        json.deserialize_map(TopLevel(self))?;
        json.end()
    }

    fn send<E: de::Error>(&self, event: ArrowStreamEvent) -> Result<(), E> {
        self.events
            .blocking_send(Ok(event))
            .map_err(|_| E::custom("the consumer has gone"))
    }

    fn send_schema<E: de::Error>(&mut self, meta: Value) -> Result<(), E> {
        let (columns, types) = parse_meta(&serde_json::json!({ "meta": meta }));
        let builder = ArrowResultBuilder::new(&columns);
        let schema_ipc = super::super::sqlx_common::schema_to_ipc_bytes(builder.schema())
            .map_err(|e| E::custom(format!("Arrow schema serialization error: {e}")))?;
        self.send(ArrowStreamEvent::Schema {
            schema_ipc,
            columns: columns.clone(),
            total_rows: None,
        })?;
        self.columns = Some((columns, types));
        Ok(())
    }
}

struct TopLevel<'a, 'b>(&'a mut Document<'b>);

impl<'de> Visitor<'de> for TopLevel<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a ClickHouse JSONCompact result")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut has_data = false;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "meta" => self.0.send_schema(map.next_value()?)?,
                "data" => {
                    map.next_value_seed(Data(&mut *self.0))?;
                    has_data = true;
                }
                "exception" => self.0.exception = Some(map.next_value()?),
                "statistics" => self.0.statistics = map.next_value()?,
                _ => {
                    map.next_value::<de::IgnoredAny>()?;
                }
            }
        }
        if !has_data && self.0.exception.is_none() {
            return Err(de::Error::missing_field("data"));
        }
        Ok(())
    }
}

/// The `"data"` array.
struct Data<'a, 'b>(&'a mut Document<'b>);

impl<'de> DeserializeSeed<'de> for Data<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Data<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of rows")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let document = self.0;
        let Some((columns, types)) = document.columns.take() else {
            return Err(de::Error::missing_field("meta"));
        };
        let parser = RowParser::new(&types, document.format);
        loop {
            let mut builder = ArrowResultBuilder::new(&columns);
            let mut rows = 0;
            while rows < document.batch_rows {
                let Some(cells) = seq.next_element::<Vec<Value>>()? else {
                    break;
                };
                clickhouse_row_to_arrow(
                    &parser.parse(&cells),
                    &columns,
                    &types,
                    &mut builder,
                    document.server_tz_is_utc,
                );
                rows += 1;
            }
            if rows == 0 {
                return Ok(());
            }
            let ipc_bytes = builder
                .finish_to_ipc()
                .map_err(|e| de::Error::custom(format!("Arrow IPC serialization error: {e}")))?;
            document.send(ArrowStreamEvent::Batch {
                ipc_bytes,
                chunk_index: document.batches,
            })?;
            document.batches += 1;
            document.rows += rows as u64;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const THIRTY: Duration = Duration::from_secs(30);

    #[test]
    fn the_servers_own_error_is_reported() {
        let tagged = "[1],\r\n__exception__\r\nabcd\r\nCode: 159. DB::Exception: late. \
                      (TIMEOUT_EXCEEDED)\n52 abcd\r\n__exception__\r\n";
        assert_eq!(
            failure("eof", tagged.as_bytes(), Some("abcd"), THIRTY, THIRTY),
            "ClickHouse query error: Code: 159. DB::Exception: late. (TIMEOUT_EXCEEDED)"
        );
        // An older server appends the text as it is.
        let bare = "[1],\n[2Code: 395. DB::Exception: boom";
        assert_eq!(
            failure("eof", bare.as_bytes(), None, Duration::ZERO, THIRTY),
            "ClickHouse query error: Code: 395. DB::Exception: boom"
        );
    }

    #[test]
    fn a_break_after_a_long_wait_is_the_readers() {
        let message = failure("eof", b"[1],", None, Duration::from_secs(45), THIRTY);
        assert!(
            message.contains("stopped reading for 45 seconds"),
            "{message}"
        );
        let message = failure("eof", b"[1],", None, Duration::from_secs(5), THIRTY);
        assert_eq!(message, "Failed to read ClickHouse response: eof");
    }
}
