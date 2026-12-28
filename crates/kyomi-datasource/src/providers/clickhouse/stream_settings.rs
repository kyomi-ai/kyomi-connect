//! What a query is sent with, so that a setting in the user's profile
//! cannot shorten its result without an error.
//!
//! - `limit` and `offset` are sent as 0. The server accepts that from anyone,
//!   unless a constraint holds a set value, and then it refuses naming the
//!   setting.
//! - `result_overflow_mode`, `read_overflow_mode` and `timeout_overflow_mode`
//!   are sent as `throw`, so reaching a cap is an error.
//! - A user who may not change those is told the same once a cap was reached.

use std::collections::HashMap;
use std::time::Duration;

use kyomi_connect_protocol::Error;
use serde_json::Value;

use super::ResultFormat;

/// Sent with every query, and with this read of the settings.
const NO_PROFILE_WINDOW: &str = "&limit=0&offset=0";

/// One row, so that a profile's cap on result rows does not refuse it.
pub(super) const SETTINGS_QUERY: &str = "SELECT arrayStringConcat(groupArray(concat(name, '=', value, \
     '=', toString(readonly))), ';') FROM system.settings WHERE name IN ('output_format_json_quote_denormals', 'http_send_timeout', \
     'result_overflow_mode', 'max_result_rows', 'max_result_bytes', \
     'read_overflow_mode', 'max_rows_to_read', 'max_bytes_to_read', \
     'timeout_overflow_mode', 'max_execution_time')";

/// How to send one query and what to check of its answer.
#[derive(Debug)]
pub(super) struct Plan {
    pub(super) format: ResultFormat,
    /// Appended to the query's URL.
    pub(super) parameters: String,
    /// How long the server waits for a reader before it ends the query.
    pub(super) send_timeout: Duration,
    pub(super) caps: Caps,
}

/// Caps that cut a result without an error, which the user may not change.
/// Zero means there is none.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Caps {
    pub(super) result_rows: u64,
    pub(super) result_bytes: u64,
    pub(super) rows_to_read: u64,
    pub(super) bytes_to_read: u64,
    pub(super) execution_time: Duration,
}

/// What a finished query is known to have used.
#[derive(Debug, Default)]
pub(super) struct Used {
    pub(super) result_rows: u64,
    pub(super) result_bytes: Option<u64>,
    pub(super) rows_read: u64,
    pub(super) bytes_read: u64,
    pub(super) elapsed: Duration,
    /// The most rows the caller asked for, where it asked.
    pub(super) asked_rows: Option<u64>,
}

impl Used {
    /// From a response's `statistics` and what was counted beside them.
    pub(super) fn new(
        statistics: &Value,
        result_rows: u64,
        result_bytes: Option<u64>,
        elapsed: Duration,
        asked_rows: Option<u64>,
    ) -> Self {
        let read = |name: &str| statistics.get(name).and_then(Value::as_u64).unwrap_or(0);
        Self {
            result_rows,
            result_bytes,
            rows_read: read("rows_read"),
            bytes_read: read("bytes_read"),
            elapsed,
            asked_rows,
        }
    }
}

impl Caps {
    /// The error for a result that one of these caps may have cut.
    pub(super) fn reached(&self, used: &Used) -> Option<String> {
        let cut = |mode: &str, cap: &str| {
            Some(format!(
                "ClickHouse's {mode}='break' returns part of a result once {cap} is \
                 reached, and this query reached it. Narrow the query, or ask the \
                 database administrator to raise {cap} or set {mode}='throw'."
            ))
        };
        // Every row asked for is there, so a cap on the result took none of them.
        let filled = used.asked_rows == Some(used.result_rows);
        if !filled && self.result_rows > 0 && used.result_rows >= self.result_rows {
            return cut("result_overflow_mode", "max_result_rows");
        }
        if !filled && self.result_bytes > 0 {
            match used.result_bytes {
                Some(bytes) if bytes < self.result_bytes => {}
                Some(_) => return cut("result_overflow_mode", "max_result_bytes"),
                None => {
                    return Some(
                        "ClickHouse did not report the size of this result, so it cannot \
                         be shown to be complete under result_overflow_mode='break' and \
                         max_result_bytes."
                            .to_string(),
                    );
                }
            }
        }
        if self.rows_to_read > 0 && used.rows_read >= self.rows_to_read {
            return cut("read_overflow_mode", "max_rows_to_read");
        }
        if self.bytes_to_read > 0 && used.bytes_read >= self.bytes_to_read {
            return cut("read_overflow_mode", "max_bytes_to_read");
        }
        if !self.execution_time.is_zero() && used.elapsed >= self.execution_time {
            return cut("timeout_overflow_mode", "max_execution_time");
        }
        None
    }
}

/// Read the user's settings and decide how to send a query.
pub(super) async fn plan(
    client: &reqwest::Client,
    base_url: &str,
    database: &str,
) -> Result<Plan, Error> {
    let url =
        format!("{base_url}/?database={database}&default_format=TabSeparated{NO_PROFILE_WINDOW}");
    let response = tokio::time::timeout(
        crate::DATASOURCE_TIMEOUT_QUERY,
        client.post(&url).body(SETTINGS_QUERY).send(),
    )
    .await
    .map_err(|_| Error::Internal("ClickHouse did not answer in time".into()))?
    .map_err(|e| {
        Error::Internal(format!(
            "ClickHouse HTTP request failed: {}",
            e.without_url()
        ))
    })?;
    let accepted = response.status().is_success();
    let body = response.text().await.map_err(|e| {
        Error::Internal(format!(
            "Failed to read ClickHouse response: {}",
            e.without_url()
        ))
    })?;
    if !accepted {
        return Err(Error::Internal(format!("ClickHouse query error: {body}")));
    }
    plan_from(&body)
}

/// [`plan`] from the answer to [`SETTINGS_QUERY`].
fn plan_from(answer: &str) -> Result<Plan, Error> {
    // A profile with `extremes` adds rows of its own after a blank line.
    let row = answer.lines().next().unwrap_or_default();
    let settings: HashMap<&str, (&str, bool)> = row
        .split(';')
        .filter_map(|entry| {
            let mut fields = entry.split('=');
            let name = fields.next()?;
            let value = fields.next()?;
            let changeable = fields.next()? == "0";
            Some((name, (value, changeable)))
        })
        .collect();
    let Some(&(_, may_quote)) = settings.get("output_format_json_quote_denormals") else {
        return Err(Error::Internal(format!(
            "Could not read this ClickHouse user's settings: {answer}"
        )));
    };
    let number = |name: &str| {
        settings
            .get(name)
            .and_then(|(value, _)| value.parse::<f64>().ok())
            .unwrap_or(0.0)
    };

    let format = if may_quote {
        ResultFormat::Json
    } else {
        ResultFormat::Strings
    };
    let mut parameters = NO_PROFILE_WINDOW.to_string();
    let mut caps = Caps::default();
    for mode in [
        "result_overflow_mode",
        "read_overflow_mode",
        "timeout_overflow_mode",
    ] {
        let Some(&(value, changeable)) = settings.get(mode) else {
            continue;
        };
        if value == "throw" {
            continue;
        }
        if changeable {
            parameters.push_str(&format!("&{mode}=throw"));
            continue;
        }
        match mode {
            "result_overflow_mode" => {
                caps.result_rows = number("max_result_rows") as u64;
                caps.result_bytes = number("max_result_bytes") as u64;
            }
            "read_overflow_mode" => {
                caps.rows_to_read = number("max_rows_to_read") as u64;
                caps.bytes_to_read = number("max_bytes_to_read") as u64;
            }
            _ => {
                caps.execution_time =
                    Duration::try_from_secs_f64(number("max_execution_time")).unwrap_or_default();
            }
        }
    }
    // Asked to end first, the server reports the result's size, and its answer
    // begins when the query has finished rather than when it was read.
    if caps.result_bytes > 0 || !caps.execution_time.is_zero() {
        parameters.push_str("&wait_end_of_query=1");
    }
    Ok(Plan {
        format,
        parameters,
        send_timeout: Duration::from_secs(number("http_send_timeout") as u64),
        caps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(rows: &[(&str, &str, bool)]) -> Plan {
        let mut all = vec![("output_format_json_quote_denormals", "0", true)];
        all.extend_from_slice(rows);
        let row: Vec<String> = all
            .iter()
            .map(|(name, value, changeable)| format!("{name}={value}={}", u8::from(!changeable)))
            .collect();
        // With `extremes`, the row comes again after a blank line.
        let answer = format!("{}\n\nanything=else=0\n", row.join(";"));
        plan_from(&answer).unwrap()
    }

    #[test]
    fn a_user_who_may_change_modes_is_sent_throw() {
        let plan = settings(&[
            ("result_overflow_mode", "break", true),
            ("read_overflow_mode", "throw", true),
            ("max_result_bytes", "100", true),
        ]);
        assert_eq!(
            plan.parameters,
            "&limit=0&offset=0&result_overflow_mode=throw"
        );
        assert_eq!(plan.caps, Caps::default());
    }

    #[test]
    fn a_user_who_may_not_has_the_caps_checked() {
        let plan = settings(&[
            ("result_overflow_mode", "break", false),
            ("max_result_rows", "10", false),
            ("max_result_bytes", "100", false),
            ("timeout_overflow_mode", "break", false),
            ("max_execution_time", "2", false),
        ]);
        assert_eq!(plan.parameters, "&limit=0&offset=0&wait_end_of_query=1");
        let below = Used {
            result_rows: 9,
            result_bytes: Some(99),
            ..Used::default()
        };
        assert_eq!(plan.caps.reached(&below), None);
        for (used, cap) in [
            (
                Used {
                    result_rows: 10,
                    ..below
                },
                "max_result_rows",
            ),
            (
                Used {
                    result_bytes: Some(100),
                    result_rows: 1,
                    ..Used::default()
                },
                "max_result_bytes",
            ),
            (
                Used {
                    result_bytes: None,
                    ..Used::default()
                },
                "max_result_bytes",
            ),
            (
                Used {
                    elapsed: Duration::from_secs(2),
                    result_bytes: Some(1),
                    ..Used::default()
                },
                "max_execution_time",
            ),
        ] {
            let error = plan.caps.reached(&used).unwrap();
            assert!(error.contains(cap), "{error}");
        }
    }

    #[test]
    fn a_result_holding_every_row_asked_for_was_not_cut() {
        let plan = settings(&[
            ("result_overflow_mode", "break", false),
            ("max_result_rows", "10", false),
        ]);
        let used = |result_rows, asked_rows| Used {
            result_rows,
            asked_rows,
            ..Used::default()
        };
        assert_eq!(plan.caps.reached(&used(10, Some(10))), None);
        for cut in [used(10, Some(11)), used(10, None), used(12, Some(10))] {
            assert!(plan.caps.reached(&cut).is_some(), "{cut:?}");
        }
    }

    #[test]
    fn an_answer_without_the_settings_is_an_error() {
        assert!(plan_from("").is_err());
    }
}
