//! The clauses a query must end with, so that pagination is written before them.
//!
//! This is not a SQL parser. It reads words and brackets, passing over strings,
//! quoted names and comments, and looks for a few clauses outside all brackets.

/// Whose quoting, comments and closing clauses to read.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Dialect {
    /// PostgreSQL and Redshift: no clause is moved.
    #[cfg(any(
        feature = "postgres",
        feature = "redshift",
        feature = "databricks",
        feature = "bigquery",
        test
    ))]
    Other,
    /// `FOR UPDATE`, which Snowflake documents as the last clause.
    #[cfg(any(feature = "snowflake", test))]
    Snowflake,
    /// `SETTINGS` and `FORMAT`.
    #[cfg(any(feature = "clickhouse", feature = "datafusion-providers", test))]
    ClickHouse,
    /// `FOR UPDATE`, `FOR SHARE` and `LOCK IN SHARE MODE`.
    #[cfg(any(feature = "mysql", test))]
    MySql,
    /// `OPTION (…)`, `FOR JSON` and `FOR XML`, in SQL Server and Synapse.
    #[cfg(any(feature = "sqlserver", feature = "synapse", test))]
    TSql,
}

#[derive(Debug)]
struct Token<'a> {
    text: &'a str,
    start: usize,
    /// Brackets open around the token.
    depth: u32,
}

impl Token<'_> {
    fn is(&self, word: &str) -> bool {
        self.text.eq_ignore_ascii_case(word)
    }

    #[cfg(any(feature = "clickhouse", feature = "datafusion-providers", test))]
    fn is_word(&self) -> bool {
        self.text
            .starts_with(|c: char| c.is_alphabetic() || c == '_')
    }
}

/// How one dialect writes what has to be passed over.
struct Lexis {
    backslash_escapes: bool,
    bracket_names: bool,
    /// `$$ … $$` is a string.
    dollar_strings: bool,
    line_comment: fn(&str) -> bool,
}

impl Dialect {
    fn lexis(self) -> Lexis {
        let standard = Lexis {
            backslash_escapes: false,
            bracket_names: false,
            dollar_strings: false,
            line_comment: |rest| rest.starts_with("--"),
        };
        match self {
            #[cfg(any(
                feature = "postgres",
                feature = "redshift",
                feature = "databricks",
                feature = "bigquery",
                test
            ))]
            Self::Other => standard,
            #[cfg(any(feature = "snowflake", test))]
            Self::Snowflake => Lexis {
                backslash_escapes: true,
                dollar_strings: true,
                line_comment: |rest| rest.starts_with("--") || rest.starts_with("//"),
                ..standard
            },
            #[cfg(any(feature = "clickhouse", feature = "datafusion-providers", test))]
            Self::ClickHouse => Lexis {
                backslash_escapes: true,
                line_comment: |rest| {
                    rest.starts_with("--") || rest.starts_with("# ") || rest.starts_with("#!")
                },
                ..standard
            },
            // MySQL reads `--` as a comment only before a space.
            #[cfg(any(feature = "mysql", test))]
            Self::MySql => Lexis {
                backslash_escapes: true,
                line_comment: |rest| {
                    rest.starts_with('#')
                        || rest
                            .strip_prefix("--")
                            .is_some_and(|r| r.chars().next().is_none_or(char::is_whitespace))
                },
                ..standard
            },
            #[cfg(any(feature = "sqlserver", feature = "synapse", test))]
            Self::TSql => Lexis {
                bracket_names: true,
                ..standard
            },
        }
    }
}

/// Words, quoted text and single punctuation marks; comments are left out.
fn tokens(sql: &str, dialect: Dialect) -> Vec<Token<'_>> {
    let lexis = dialect.lexis();
    let mut tokens = Vec::new();
    let mut depth = 0_u32;
    let mut at = 0;
    while let Some(c) = sql[at..].chars().next() {
        let rest = &sql[at..];
        if c.is_whitespace() {
            at += c.len_utf8();
            continue;
        }
        if (lexis.line_comment)(rest) {
            at += rest.find('\n').unwrap_or(rest.len());
            continue;
        }
        if let Some(comment) = rest.strip_prefix("/*") {
            at += comment.find("*/").map_or(rest.len(), |end| end + 4);
            continue;
        }
        let length = match c {
            '$' if lexis.dollar_strings && rest.starts_with("$$") => {
                rest[2..].find("$$").map_or(rest.len(), |end| end + 4)
            }
            '\'' | '"' | '`' => quoted(rest, c, lexis.backslash_escapes),
            '[' if lexis.bracket_names => quoted(rest, ']', false),
            c if c.is_alphanumeric() || c == '_' => rest
                .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
                .unwrap_or(rest.len()),
            c => c.len_utf8(),
        };
        // A quoted name has been taken whole, so these are brackets.
        if matches!(c, ')' | ']') {
            depth = depth.saturating_sub(1);
        }
        tokens.push(Token {
            text: &sql[at..at + length],
            start: at,
            depth,
        });
        if c == '(' || c == '[' && !lexis.bracket_names {
            depth += 1;
        }
        at += length;
    }
    tokens
}

/// The length of the quoted text `rest` opens with, up to `close`. A doubled
/// `close` is read as two quoted texts side by side, which is as good here.
fn quoted(rest: &str, close: char, backslash: bool) -> usize {
    let mut chars = rest.char_indices().skip(1);
    while let Some((i, c)) = chars.next() {
        if c == '\\' && backslash {
            chars.next();
        } else if c == close {
            return i + c.len_utf8();
        }
    }
    rest.len()
}

/// Whether the clause that must stay last begins at `tokens[i]`.
fn starts_closing_clause(tokens: &[Token<'_>], i: usize, dialect: Dialect) -> bool {
    #[cfg(any(feature = "clickhouse", feature = "datafusion-providers", test))]
    if dialect == Dialect::ClickHouse {
        // `settings` and `format` may also name a column or a table.
        return tokens[i].is("SETTINGS")
            && tokens.get(i + 1).is_some_and(Token::is_word)
            && tokens.get(i + 2).is_some_and(|t| t.is("="))
            || is_format_clause(tokens, i);
    }
    // The words each clause opens with.
    let clauses: &[&[&str]] = match dialect {
        #[cfg(any(
            feature = "postgres",
            feature = "redshift",
            feature = "databricks",
            feature = "bigquery",
            test
        ))]
        Dialect::Other => &[],
        #[cfg(any(feature = "snowflake", test))]
        Dialect::Snowflake => &[&["FOR", "UPDATE"]],
        #[cfg(any(feature = "clickhouse", feature = "datafusion-providers", test))]
        Dialect::ClickHouse => &[],
        #[cfg(any(feature = "mysql", test))]
        Dialect::MySql => &[
            &["FOR", "UPDATE"],
            &["FOR", "SHARE"],
            &["LOCK", "IN", "SHARE"],
        ],
        #[cfg(any(feature = "sqlserver", feature = "synapse", test))]
        Dialect::TSql => &[&["OPTION", "("], &["FOR", "JSON"], &["FOR", "XML"]],
    };
    clauses.iter().any(|words| {
        words
            .iter()
            .enumerate()
            .all(|(n, word)| tokens.get(i + n).is_some_and(|t| t.is(word)))
    })
}

/// Whether ClickHouse has an output format of this name. The list is
/// `system.formats` of ClickHouse 26.12, whose names are read in any case.
#[cfg(any(feature = "clickhouse", feature = "datafusion-providers", test))]
fn is_format_name(name: &str) -> bool {
    const FORMATS: &[&str] = &[
        "arrow",
        "arrowstream",
        "avro",
        "avroconfluent",
        "bsoneachrow",
        "buffers",
        "capnproto",
        "chart",
        "csv",
        "csvwithnames",
        "csvwithnamesandtypes",
        "customseparated",
        "customseparatedwithnames",
        "customseparatedwithnamesandtypes",
        "geojson",
        "hash",
        "hivetext",
        "json",
        "jsoncolumns",
        "jsoncolumnswithmetadata",
        "jsoncompact",
        "jsoncompactcolumns",
        "jsoncompacteachrow",
        "jsoncompacteachrowwithnames",
        "jsoncompacteachrowwithnamesandtypes",
        "jsoncompacteachrowwithprogress",
        "jsoncompactstrings",
        "jsoncompactstringseachrow",
        "jsoncompactstringseachrowwithnames",
        "jsoncompactstringseachrowwithnamesandtypes",
        "jsoncompactstringseachrowwithprogress",
        "jsoneachrow",
        "jsoneachrowwithprogress",
        "jsonl",
        "jsonlines",
        "jsonobjecteachrow",
        "jsonstrings",
        "jsonstringseachrow",
        "jsonstringseachrowwithprogress",
        "latex",
        "lineasstring",
        "lineasstringwithnames",
        "lineasstringwithnamesandtypes",
        "markdown",
        "md",
        "msgpack",
        "mysqlwire",
        "native",
        "ndjson",
        "npy",
        "null",
        "odbcdriver2",
        "orc",
        "parquet",
        "png",
        "postgresqlwire",
        "pretty",
        "prettycompact",
        "prettycompactmonoblock",
        "prettycompactnoescapes",
        "prettycompactnoescapesmonoblock",
        "prettyjsoneachrow",
        "prettyjsonlines",
        "prettymonoblock",
        "prettyndjson",
        "prettynoescapes",
        "prettynoescapesmonoblock",
        "prettyspace",
        "prettyspacemonoblock",
        "prettyspacenoescapes",
        "prettyspacenoescapesmonoblock",
        "prometheus",
        "protobuf",
        "protobuflist",
        "protobufsingle",
        "puffin",
        "raw",
        "rawblob",
        "rawwithnames",
        "rawwithnamesandtypes",
        "rowbinary",
        "rowbinarywithnames",
        "rowbinarywithnamesandtypes",
        "sqlinsert",
        "sqlite",
        "tabseparated",
        "tabseparatedraw",
        "tabseparatedrawwithnames",
        "tabseparatedrawwithnamesandtypes",
        "tabseparatedwithnames",
        "tabseparatedwithnamesandtypes",
        "template",
        "tskv",
        "tsv",
        "tsvraw",
        "tsvrawwithnames",
        "tsvrawwithnamesandtypes",
        "tsvwithnames",
        "tsvwithnamesandtypes",
        "values",
        "vertical",
        "vortex",
        "xlsx",
        "xml",
    ];
    FORMATS
        .iter()
        .any(|format| name.eq_ignore_ascii_case(format))
}

/// `FORMAT name`, last or followed by `SETTINGS`.
#[cfg(any(feature = "clickhouse", feature = "datafusion-providers", test))]
fn is_format_clause(tokens: &[Token<'_>], i: usize) -> bool {
    let named = tokens
        .get(i + 1)
        .is_some_and(|name| is_format_name(name.text))
        && tokens.get(i + 2).is_none_or(|t| t.is("SETTINGS"));
    let used_as_name = i == 0
        || ["FROM", "JOIN", "SELECT", "AS", ",", "."]
            .iter()
            .any(|word| tokens[i - 1].is(word));
    tokens[i].is("FORMAT") && named && !used_as_name
}

/// `sql` before the clauses that must stay last, and those clauses. A clause
/// with another `SELECT` joined after it is not the last, and is left.
pub(crate) fn split_closing_clauses(sql: &str, dialect: Dialect) -> (&str, &str) {
    let tokens = tokens(sql, dialect);
    let joined =
        |t: &Token<'_>| t.depth == 0 && ["UNION", "EXCEPT", "INTERSECT"].iter().any(|op| t.is(op));
    let from = tokens.iter().rposition(joined).map_or(0, |i| i + 1);
    let start = (from..tokens.len())
        .find(|&i| tokens[i].depth == 0 && starts_closing_clause(&tokens, i, dialect));
    match start {
        Some(i) => (sql[..tokens[i].start].trim_end(), &sql[tokens[i].start..]),
        None => (sql, ""),
    }
}

/// `sql` with `window`, a `LIMIT` or `OFFSET`, written after it, or before the
/// clauses that must stay last.
pub(crate) fn with_window(sql: &str, window: &str, dialect: Dialect) -> String {
    match split_closing_clauses(sql, dialect) {
        (_, "") => format!("{sql} {window}"),
        (head, tail) => format!("{head}\n{window}\n{tail}"),
    }
}

/// Whether a `LIMIT` in `sql` bounds the whole of its result: it is not inside
/// brackets or a comment, and no `SELECT` is joined to another.
#[cfg(feature = "clickhouse")]
pub(crate) fn limit_bounds_result(sql: &str, dialect: Dialect) -> bool {
    let tokens = tokens(sql, dialect);
    let outside = |word: &str| tokens.iter().any(|t| t.depth == 0 && t.is(word));
    outside("LIMIT") && !["UNION", "EXCEPT", "INTERSECT"].into_iter().any(outside)
}

/// A ClickHouse query without its `FORMAT` clause: the driver reads one format,
/// and a clause in the query would override the one it asks for.
#[cfg(feature = "clickhouse")]
pub(crate) fn without_format_clause(sql: &str) -> String {
    let tokens = tokens(sql, Dialect::ClickHouse);
    let clause = (0..tokens.len()).find(|&i| tokens[i].depth == 0 && is_format_clause(&tokens, i));
    let Some(i) = clause else {
        return sql.to_string();
    };
    let name = &tokens[i + 1];
    let before = sql[..tokens[i].start].trim_end();
    let after = &sql[name.start + name.text.len()..];
    // A line comment before the clause must not swallow what follows it.
    if after.trim().is_empty() {
        before.to_string()
    } else {
        format!("{before}\n{}", after.trim_start())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tail(sql: &str, dialect: Dialect) -> &str {
        split_closing_clauses(sql, dialect).1
    }

    #[test]
    fn closing_clauses_are_found() {
        use Dialect::{ClickHouse, MySql, Snowflake, TSql};
        for (sql, dialect, expected) in [
            ("SELECT 1 SETTINGS a = 1", ClickHouse, "SETTINGS a = 1"),
            ("SELECT 1 format JSON", ClickHouse, "format JSON"),
            ("SELECT 1 FORMAT NDJSON", ClickHouse, "FORMAT NDJSON"),
            ("SELECT 1 FORMAT MD", ClickHouse, "FORMAT MD"),
            (
                "SELECT 1 FORMAT TSV SETTINGS a = 1",
                ClickHouse,
                "FORMAT TSV SETTINGS a = 1",
            ),
            (
                "SELECT '\\' SETTINGS a = 1' x -- FORMAT TSV\n SETTINGS a = 1",
                ClickHouse,
                "SETTINGS a = 1",
            ),
            ("SELECT x FROM t FOR UPDATE", MySql, "FOR UPDATE"),
            (
                "SELECT x FROM t FOR UPDATE WAIT 60",
                Snowflake,
                "FOR UPDATE WAIT 60",
            ),
            (
                "SELECT x FROM t for share nowait",
                MySql,
                "for share nowait",
            ),
            (
                "SELECT x FROM t LOCK IN SHARE MODE",
                MySql,
                "LOCK IN SHARE MODE",
            ),
            ("SELECT x FROM t FOR JSON PATH", TSql, "FOR JSON PATH"),
            (
                "SELECT [a)b] FROM t OPTION (MAXDOP 1)",
                TSql,
                "OPTION (MAXDOP 1)",
            ),
        ] {
            assert_eq!(tail(sql, dialect), expected, "{sql}");
        }
    }

    #[test]
    fn words_that_are_not_closing_clauses_are_left() {
        use Dialect::{ClickHouse, MySql, Other, Snowflake, TSql};
        for (sql, dialect) in [
            ("SELECT settings FROM t WHERE settings = 1", ClickHouse),
            ("SELECT format FROM format f", ClickHouse),
            ("SELECT x FROM t ORDER BY format DESC", ClickHouse),
            ("SELECT 1 SETTINGS a = 1 UNION ALL SELECT 2", ClickHouse),
            ("SELECT x FROM t ORDER BY format ASC", ClickHouse),
            ("SELECT x FROM t FOR UPDATE", TSql),
            ("SELECT a AS format FROM t", ClickHouse),
            ("SELECT formatDateTime(d, '%Y') FROM t", ClickHouse),
            ("SELECT (SELECT 1 SETTINGS a = 1) x", ClickHouse),
            ("SELECT 'FOR UPDATE' /* FOR UPDATE */ # FOR UPDATE", MySql),
            ("SELECT \"OPTION (\" FROM t", TSql),
            ("SELECT 1 FOR UPDATE", Other),
            ("SELECT $$ FOR UPDATE $$ // FOR UPDATE", Snowflake),
        ] {
            assert_eq!(tail(sql, dialect), "", "{sql}");
        }
    }

    #[cfg(feature = "clickhouse")]
    #[test]
    fn the_format_clause_is_removed() {
        for (sql, expected) in [
            ("SELECT 1 FORMAT JSON", "SELECT 1"),
            (
                "SELECT 1 -- c\nFORMAT TSV SETTINGS a = 1",
                "SELECT 1 -- c\nSETTINGS a = 1",
            ),
            (
                "SELECT 1 SETTINGS a = 1 FORMAT TSV",
                "SELECT 1 SETTINGS a = 1",
            ),
            ("SELECT format FROM t", "SELECT format FROM t"),
        ] {
            assert_eq!(without_format_clause(sql), expected, "{sql}");
        }
    }

    #[cfg(feature = "clickhouse")]
    #[test]
    fn a_limit_that_bounds_the_whole_result() {
        let bounds = |sql| limit_bounds_result(sql, Dialect::ClickHouse);
        assert!(bounds("SELECT x FROM t LIMIT 5 OFFSET 0"));
        assert!(bounds("SELECT x FROM t\nLIMIT 5\nSETTINGS max_threads = 1"));
        assert!(!bounds("SELECT x FROM t -- note LIMIT 5"));
        assert!(!bounds("SELECT (SELECT 1 LIMIT 1)"));
        assert!(!bounds("SELECT 1 UNION ALL SELECT 2 LIMIT 5"));
    }
}
