//! Values from the PostgreSQL wire protocol (also used by Redshift).
//!
//! sqlx asks for every value in PostgreSQL's binary format. Columns that map to
//! a number, boolean, date or time go into the matching Arrow builder; every
//! other type is written as the text `psql` shows for it. A type with no reader
//! here fails the query (see [`ArrowResultBuilder::reject`]), so that a value
//! never turns into a blank.

use std::fmt::Write as _;

use crate::sqlx::TypeInfo;
use crate::sqlx::postgres::{PgTypeInfo, PgTypeKind, PgValueFormat, PgValueRef};
use chrono::{Datelike, NaiveDate, NaiveDateTime, TimeDelta, Timelike};
use sqlx_core::value::ValueRef;

use crate::arrow_builder::ArrowResultBuilder;
use crate::provider::SimpleType;
use crate::type_mapping::map_postgres_type_oid;

/// Days from 1970-01-01 to 2000-01-01, PostgreSQL's epoch.
const EPOCH_DAYS: i32 = 10_957;
/// The same span in microseconds.
const EPOCH_MICROS: i64 = EPOCH_DAYS as i64 * 86_400_000_000;

/// How many values deep records, composites, arrays and ranges may nest,
/// counting the innermost. Each level quotes the text of the one inside it,
/// doubling its quotes and backslashes, so the text of a nested value doubles
/// with every level and a few dozen levels would take all the memory there is.
const MAX_DEPTH: u8 = 16;

/// The column type of a PostgreSQL column. A domain is its base type.
pub(crate) fn column_type(info: &PgTypeInfo) -> SimpleType {
    match info.kind() {
        PgTypeKind::Domain(base) => column_type(base),
        PgTypeKind::Simple => map_postgres_type_oid(builtin_oid(info.name())),
        _ => SimpleType::Unknown,
    }
}

/// The OID [`map_postgres_type_oid`] knows a built-in type by.
fn builtin_oid(name: &str) -> u32 {
    match name {
        "BOOL" => 16,
        "INT2" => 21,
        "INT4" => 23,
        "INT8" => 20,
        "OID" => 26,
        "FLOAT4" => 700,
        "FLOAT8" => 701,
        "NUMERIC" => 1700,
        "MONEY" => 790,
        "\"CHAR\"" => 18,
        "NAME" => 19,
        "TEXT" => 25,
        "CHAR" => 1042,
        "VARCHAR" => 1043,
        "DATE" => 1082,
        "TIME" => 1083,
        "TIMESTAMP" => 1114,
        "TIMESTAMPTZ" => 1184,
        "JSON" => 114,
        "JSONB" => 3802,
        "UUID" => 2950,
        "INTERVAL" => 1186,
        "BYTEA" => 17,
        _ => 0,
    }
}

/// Append the value of column `idx` to the builder.
pub(crate) fn append(
    builder: &mut ArrowResultBuilder,
    idx: usize,
    col_type: SimpleType,
    value: PgValueRef<'_>,
) {
    if value.is_null() {
        builder.append_null(idx);
        return;
    }
    let info = value.type_info().into_owned();
    let name = info.name().to_string();
    let bytes = match (value.format(), value.as_bytes()) {
        (PgValueFormat::Binary, Ok(bytes)) => bytes,
        _ => return builder.reject(idx, &name),
    };
    if append_bytes(builder, idx, col_type, &info, bytes).is_none() {
        builder.reject(idx, &name);
    }
}

/// `None` when the bytes cannot be read as the column's type.
fn append_bytes(
    builder: &mut ArrowResultBuilder,
    idx: usize,
    col_type: SimpleType,
    info: &PgTypeInfo,
    bytes: &[u8],
) -> Option<()> {
    if let PgTypeKind::Domain(base) = info.kind() {
        return append_bytes(builder, idx, col_type, base, bytes);
    }
    let mut r = Reader(bytes);
    match col_type {
        SimpleType::Boolean => builder.append_bool(idx, r.u8()? != 0),
        SimpleType::Number => match info.name() {
            "INT2" => builder.append_i64(idx, r.i16()?.into()),
            "INT4" => builder.append_i64(idx, r.i32()?.into()),
            "INT8" => builder.append_i64(idx, r.i64()?),
            "OID" => builder.append_i64(idx, r.u32()?.into()),
            "FLOAT4" => builder.append_f64(idx, f32::from_bits(r.u32()?).into()),
            "FLOAT8" => builder.append_f64(idx, r.f64()?),
            "NUMERIC" => builder.append_f64(idx, numeric(&mut r)?.parse().ok()?),
            "MONEY" => builder.append_f64(idx, r.i64()? as f64 / 100.0),
            _ => return None,
        },
        SimpleType::Date => match r.i32()? {
            i32::MIN | i32::MAX => builder.append_unrepresentable_time(idx),
            days => builder.append_date_days(idx, days.checked_add(EPOCH_DAYS)?),
        },
        SimpleType::Time => builder.append_time_micros(idx, r.i64()?),
        SimpleType::Timestamp | SimpleType::TimestampTz => match r.i64()? {
            i64::MIN | i64::MAX => builder.append_unrepresentable_time(idx),
            micros => builder.append_timestamp_micros(idx, micros.checked_add(EPOCH_MICROS)?),
        },
        SimpleType::String | SimpleType::Unknown => {
            // `void` has no value to show.
            if info.name() == "VOID" {
                builder.append_null(idx);
            } else {
                builder.append_string(idx, &text(info, bytes, MAX_DEPTH)?);
            }
        }
    }
    Some(())
}

/// The `psql` text of a value of the type `info` describes, `None` also when it
/// nests more than `levels` deep.
fn text(info: &PgTypeInfo, bytes: &[u8], levels: u8) -> Option<String> {
    let levels = levels.checked_sub(1)?;
    match info.kind() {
        // A domain is its base type, not a value inside it.
        PgTypeKind::Domain(base) => text(base, bytes, levels + 1),
        PgTypeKind::Enum(_) => utf8(bytes),
        PgTypeKind::Array(element) => {
            let delimiter = if element.name() == "BOX" { ';' } else { ',' };
            array(bytes, delimiter, |_, item| text(element, item, levels))
        }
        PgTypeKind::Range(element) => range(bytes, |item| text(element, item, levels)),
        // The fields are as this connection first read them. A field whose type
        // has changed since is refused rather than read as the old one.
        PgTypeKind::Composite(fields) => record(bytes, |i, oid, item| {
            let field = &fields.get(i)?.1;
            (field.oid()?.0 == oid)
                .then(|| text(field, item, levels))
                .flatten()
        }),
        PgTypeKind::Simple | PgTypeKind::Pseudo => named_text(info.name(), bytes, levels + 1),
    }
}

/// The text of a built-in or extension type, known by its name.
fn named_text(name: &str, bytes: &[u8], levels: u8) -> Option<String> {
    let levels = levels.checked_sub(1)?;
    // An extension outside the search path is reported with its schema.
    let name = name.rsplit('.').next().unwrap_or(name).to_ascii_uppercase();
    let name = name.as_str();
    if let Some(element) = name.strip_suffix("[]") {
        let delimiter = if element == "BOX" { ';' } else { ',' };
        return array(bytes, delimiter, |_, item| {
            named_text(element, item, levels)
        });
    }
    let mut r = Reader(bytes);
    let out = match name {
        "BOOL" => if r.u8()? != 0 { "t" } else { "f" }.to_string(),
        "INT2" => r.i16()?.to_string(),
        "INT4" => r.i32()?.to_string(),
        "INT8" => r.i64()?.to_string(),
        "OID" | "XID" | "CID" | "REGPROC" | "REGPROCEDURE" | "REGOPER" | "REGOPERATOR"
        | "REGCLASS" | "REGTYPE" | "REGCONFIG" | "REGDICTIONARY" | "REGNAMESPACE" | "REGROLE"
        | "REGCOLLATION" => r.u32()?.to_string(),
        "XID8" => (r.i64()? as u64).to_string(),
        "FLOAT4" => float(f32::from_bits(r.u32()?)),
        "FLOAT8" => float(r.f64()?),
        "NUMERIC" => numeric(&mut r)?,
        "MONEY" => {
            let cents = r.i64()?;
            let sign = if cents < 0 { "-" } else { "" };
            let cents = cents.unsigned_abs();
            format!("{sign}{}.{:02}", cents / 100, cents % 100)
        }
        "\"CHAR\"" => match r.u8()? {
            0 => String::new(),
            c => char::from(c).to_string(),
        },
        "TEXT" | "VARCHAR" | "CHAR" | "NAME" | "UNKNOWN" | "XML" | "JSON" | "REFCURSOR"
        | "CITEXT" | "SUPER" => utf8(bytes)?,
        "JSONB" | "JSONPATH" | "LTREE" => utf8(bytes.strip_prefix(&[1])?)?,
        "BYTEA" => format!("\\x{}", hex::encode(bytes)),
        // PostGIS shows its binary form as hex; Redshift's binary types likewise.
        "GEOMETRY" | "GEOGRAPHY" | "VARBYTE" => hex::encode_upper(bytes),
        "UUID" => uuid::Uuid::from_slice(bytes).ok()?.to_string(),
        "DATE" => date_text(r.i32()?)?,
        "TIME" => time_text(r.i64()?),
        "TIMETZ" => {
            let micros = r.i64()?;
            // Seconds west of UTC.
            let zone = r.i32()?;
            format!("{}{}", time_text(micros), offset_text(zone.checked_neg()?))
        }
        "TIMESTAMP" => timestamp_text(r.i64()?, "")?,
        "TIMESTAMPTZ" => timestamp_text(r.i64()?, "+00")?,
        "INTERVAL" => {
            let micros = r.i64()?;
            let days = r.i32()?;
            let months = r.i32()?;
            interval_text(months, days, micros)
        }
        "INET" | "CIDR" => inet(&mut r)?,
        "MACADDR" | "MACADDR8" => bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
        "BIT" | "VARBIT" => {
            let bits = usize::try_from(r.i32()?).ok()?;
            let data = r.0;
            (0..bits)
                .map(|i| {
                    let byte = data.get(i / 8)?;
                    Some(if byte & (0x80 >> (i % 8)) != 0 {
                        '1'
                    } else {
                        '0'
                    })
                })
                .collect::<Option<String>>()?
        }
        "PG_LSN" => {
            let lsn = r.i64()? as u64;
            format!("{:X}/{:X}", lsn >> 32, lsn & 0xFFFF_FFFF)
        }
        "TID" => {
            let block = r.u32()?;
            let offset = r.i16()? as u16;
            format!("({block},{offset})")
        }
        "POINT" => point(&mut r)?,
        "LSEG" => format!("[{},{}]", point(&mut r)?, point(&mut r)?),
        "BOX" => format!("{},{}", point(&mut r)?, point(&mut r)?),
        "LINE" => format!(
            "{{{},{},{}}}",
            float(r.f64()?),
            float(r.f64()?),
            float(r.f64()?)
        ),
        "CIRCLE" => format!("<{},{}>", point(&mut r)?, float(r.f64()?)),
        "PATH" => {
            let closed = r.u8()? != 0;
            let points = points(&mut r)?;
            if closed {
                format!("({points})")
            } else {
                format!("[{points}]")
            }
        }
        "POLYGON" => format!("({})", points(&mut r)?),
        "TSVECTOR" => tsvector(&mut r)?,
        "TSQUERY" => tsquery(&mut r)?,
        "HSTORE" => hstore(&mut r)?,
        "VECTOR" => vector(&mut r)?,
        "RECORD" => record(bytes, |_, oid, item| builtin_text(oid, item, levels))?,
        _ => return None,
    };
    Some(out)
}

/// The built-in types an anonymous record can hold, as `pg_type` numbers them:
/// name, OID, and the OID of its array type.
#[rustfmt::skip]
const BUILTIN_TYPES: &[(&str, u32, u32)] = &[
    ("BOOL", 16, 1000),
    ("BYTEA", 17, 1001),
    ("\"CHAR\"", 18, 1002),
    ("NAME", 19, 1003),
    ("INT8", 20, 1016),
    ("INT2", 21, 1005),
    ("INT4", 23, 1007),
    ("TEXT", 25, 1009),
    ("OID", 26, 1028),
    ("TID", 27, 1010),
    ("XID", 28, 1011),
    ("CID", 29, 1012),
    ("JSON", 114, 199),
    ("XML", 142, 143),
    ("POINT", 600, 1017),
    ("LSEG", 601, 1018),
    ("PATH", 602, 1019),
    ("BOX", 603, 1020),
    ("POLYGON", 604, 1027),
    ("LINE", 628, 629),
    ("CIDR", 650, 651),
    ("FLOAT4", 700, 1021),
    ("FLOAT8", 701, 1022),
    ("CIRCLE", 718, 719),
    ("MACADDR8", 774, 775),
    ("MONEY", 790, 791),
    ("MACADDR", 829, 1040),
    ("INET", 869, 1041),
    ("CHAR", 1042, 1014),
    ("VARCHAR", 1043, 1015),
    ("DATE", 1082, 1182),
    ("TIME", 1083, 1183),
    ("TIMESTAMP", 1114, 1115),
    ("TIMESTAMPTZ", 1184, 1185),
    ("INTERVAL", 1186, 1187),
    ("TIMETZ", 1266, 1270),
    ("BIT", 1560, 1561),
    ("VARBIT", 1562, 1563),
    ("NUMERIC", 1700, 1231),
    ("REGCLASS", 2205, 2210),
    ("UUID", 2950, 2951),
    ("PG_LSN", 3220, 3221),
    ("TSVECTOR", 3614, 3643),
    ("TSQUERY", 3615, 3645),
    ("JSONB", 3802, 3807),
    ("JSONPATH", 4072, 4073),
    ("XID8", 5069, 271),
];

/// The text of a value an anonymous record refers to by OID.
fn builtin_text(oid: u32, bytes: &[u8], levels: u8) -> Option<String> {
    match oid {
        705 => utf8(bytes),
        2249 => named_text("RECORD", bytes, levels),
        _ => {
            let &(name, scalar, _) = BUILTIN_TYPES
                .iter()
                .find(|(_, scalar, array)| oid == *scalar || oid == *array)?;
            if oid == scalar {
                named_text(name, bytes, levels)
            } else {
                named_text(&format!("{name}[]"), bytes, levels)
            }
        }
    }
}

/// A cursor over a value's bytes, in network byte order.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if len > self.0.len() {
            return None;
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.array::<1>()?[0])
    }

    fn i16(&mut self) -> Option<i16> {
        self.array().map(i16::from_be_bytes)
    }

    fn i32(&mut self) -> Option<i32> {
        self.array().map(i32::from_be_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    fn i64(&mut self) -> Option<i64> {
        self.array().map(i64::from_be_bytes)
    }

    fn f64(&mut self) -> Option<f64> {
        self.array().map(f64::from_be_bytes)
    }

    /// A length-prefixed value, `Some(None)` for a null.
    fn value(&mut self) -> Option<Option<&'a [u8]>> {
        match self.i32()? {
            -1 => Some(None),
            len => self.take(usize::try_from(len).ok()?).map(Some),
        }
    }

    fn cstring(&mut self) -> Option<String> {
        let end = self.0.iter().position(|b| *b == 0)?;
        let out = utf8(self.take(end)?)?;
        self.take(1)?;
        Some(out)
    }
}

fn utf8(bytes: &[u8]) -> Option<String> {
    std::str::from_utf8(bytes).ok().map(str::to_string)
}

/// The decimal digits of a `numeric`, exactly, including `NaN` and infinity.
fn numeric(r: &mut Reader<'_>) -> Option<String> {
    let count = r.i16()?;
    let weight = i32::from(r.i16()?);
    let sign = r.i16()? as u16;
    let scale = usize::try_from(r.i16()?).ok()?;
    match sign {
        0xC000 => return Some("NaN".to_string()),
        0xD000 => return Some("Infinity".to_string()),
        0xF000 => return Some("-Infinity".to_string()),
        0 | 0x4000 => {}
        _ => return None,
    }
    let groups = (0..count).map(|_| r.i16()).collect::<Option<Vec<_>>>()?;
    let group = |i: i32| {
        usize::try_from(i)
            .ok()
            .and_then(|i| groups.get(i).copied())
            .unwrap_or(0)
    };

    let mut out = String::new();
    if sign == 0x4000 {
        out.push('-');
    }
    if weight < 0 {
        out.push('0');
    } else {
        for i in 0..=weight {
            if i == 0 {
                write!(out, "{}", group(i)).ok()?;
            } else {
                write!(out, "{:04}", group(i)).ok()?;
            }
        }
    }
    if scale > 0 {
        let mut fraction = String::new();
        let mut i = weight + 1;
        while fraction.len() < scale {
            write!(fraction, "{:04}", group(i)).ok()?;
            i += 1;
        }
        fraction.truncate(scale);
        out.push('.');
        out.push_str(&fraction);
    }
    Some(out)
}

/// PostgreSQL's shortest float text.
fn float<F>(value: F) -> String
where
    F: std::fmt::Display + std::fmt::LowerExp + Into<f64> + Copy,
{
    let wide: f64 = value.into();
    if wide.is_nan() {
        return "NaN".to_string();
    }
    if wide.is_infinite() {
        return if wide > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
    }
    let scientific = format!("{value:e}");
    let Some((mantissa, exponent)) = scientific.split_once('e') else {
        return scientific;
    };
    let Ok(exponent) = exponent.parse::<i32>() else {
        return scientific;
    };
    let limit = if std::mem::size_of::<F>() == 4 { 6 } else { 15 };
    if wide != 0.0 && !(-4..limit).contains(&exponent) {
        let sign = if exponent < 0 { '-' } else { '+' };
        format!("{mantissa}e{sign}{:02}", exponent.abs())
    } else {
        value.to_string()
    }
}

/// `2026-01-02`, with PostgreSQL's ` BC` for years before 1.
fn calendar_text(date: NaiveDate) -> (String, &'static str) {
    let (year, era) = match date.year() {
        y if y <= 0 => (1 - y, " BC"),
        y => (y, ""),
    };
    (
        format!("{year:04}-{:02}-{:02}", date.month(), date.day()),
        era,
    )
}

fn date_text(days: i32) -> Option<String> {
    match days {
        i32::MAX => Some("infinity".to_string()),
        i32::MIN => Some("-infinity".to_string()),
        days => {
            let date = NaiveDate::from_ymd_opt(2000, 1, 1)?
                .checked_add_signed(TimeDelta::try_days(days.into())?)?;
            let (date, era) = calendar_text(date);
            Some(format!("{date}{era}"))
        }
    }
}

/// `.5` for half a second, nothing for a whole one.
fn fraction_text(micros: u64) -> String {
    if micros == 0 {
        String::new()
    } else {
        format!(".{micros:06}").trim_end_matches('0').to_string()
    }
}

fn time_text(micros: i64) -> String {
    let micros = micros.unsigned_abs();
    let seconds = micros / 1_000_000;
    format!(
        "{:02}:{:02}:{:02}{}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60,
        fraction_text(micros % 1_000_000)
    )
}

/// A UTC offset in seconds east, as `+05:30` or `+00`.
fn offset_text(seconds: i32) -> String {
    let sign = if seconds < 0 { '-' } else { '+' };
    let s = seconds.unsigned_abs();
    let mut out = format!("{sign}{:02}", s / 3600);
    if !s.is_multiple_of(3600) {
        let _ = write!(out, ":{:02}", s / 60 % 60);
    }
    if !s.is_multiple_of(60) {
        let _ = write!(out, ":{:02}", s % 60);
    }
    out
}

fn timestamp_text(micros: i64, zone: &str) -> Option<String> {
    match micros {
        i64::MAX => Some("infinity".to_string()),
        i64::MIN => Some("-infinity".to_string()),
        micros => {
            let at: NaiveDateTime = NaiveDate::from_ymd_opt(2000, 1, 1)?
                .and_hms_opt(0, 0, 0)?
                .checked_add_signed(TimeDelta::microseconds(micros))?;
            let (date, era) = calendar_text(at.date());
            Some(format!(
                "{date} {:02}:{:02}:{:02}{}{zone}{era}",
                at.hour(),
                at.minute(),
                at.second(),
                fraction_text(u64::from(at.nanosecond() / 1_000))
            ))
        }
    }
}

/// PostgreSQL's default interval output, e.g. `-1 years +2 days -00:00:01.5`.
fn interval_text(months: i32, days: i32, micros: i64) -> String {
    let mut out = String::new();
    let mut negative_before = false;
    for (value, unit) in [(months / 12, "year"), (months % 12, "mon"), (days, "day")] {
        if value == 0 {
            continue;
        }
        let space = if out.is_empty() { "" } else { " " };
        let plus = if negative_before && value > 0 {
            "+"
        } else {
            ""
        };
        let plural = if value == 1 { "" } else { "s" };
        let _ = write!(out, "{space}{plus}{value} {unit}{plural}");
        negative_before = value < 0;
    }
    if micros != 0 || out.is_empty() {
        let space = if out.is_empty() { "" } else { " " };
        let sign = if micros < 0 {
            "-"
        } else if negative_before {
            "+"
        } else {
            ""
        };
        let _ = write!(out, "{space}{sign}{}", time_text(micros));
    }
    out
}

fn inet(r: &mut Reader<'_>) -> Option<String> {
    let _family = r.u8()?;
    let bits = r.u8()?;
    let cidr = r.u8()? != 0;
    let len = r.u8()?;
    let address: std::net::IpAddr = match len {
        4 => std::net::Ipv4Addr::from(r.array::<4>()?).into(),
        16 => std::net::Ipv6Addr::from(r.array::<16>()?).into(),
        _ => return None,
    };
    let full = if len == 4 { 32 } else { 128 };
    Some(if cidr || bits != full {
        format!("{address}/{bits}")
    } else {
        address.to_string()
    })
}

fn point(r: &mut Reader<'_>) -> Option<String> {
    Some(format!("({},{})", float(r.f64()?), float(r.f64()?)))
}

fn points(r: &mut Reader<'_>) -> Option<String> {
    let count = r.i32()?;
    let points = (0..count).map(|_| point(r)).collect::<Option<Vec<_>>>()?;
    Some(points.join(","))
}

/// Quote `item` for an array when PostgreSQL would.
fn quoted(item: &str, special: &[char]) -> String {
    let needs = item.is_empty()
        || item.eq_ignore_ascii_case("null")
        || item
            .chars()
            .any(|c| c == '"' || c == '\\' || c.is_ascii_whitespace() || special.contains(&c));
    if needs {
        format!("\"{}\"", item.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        item.to_string()
    }
}

/// Quote `item` for a record field or range bound, where PostgreSQL doubles
/// quotes and backslashes.
fn doubled(item: &str, special: &[char]) -> String {
    let needs = item.is_empty()
        || item
            .chars()
            .any(|c| c == '"' || c == '\\' || c.is_ascii_whitespace() || special.contains(&c));
    if needs {
        format!("\"{}\"", item.replace('\\', "\\\\").replace('"', "\"\""))
    } else {
        item.to_string()
    }
}

/// The binary array format: a header, one `(length, lower bound)` pair per
/// dimension, then every element in order.
fn array(
    bytes: &[u8],
    delimiter: char,
    element: impl Fn(u32, &[u8]) -> Option<String>,
) -> Option<String> {
    let mut r = Reader(bytes);
    let ndim = usize::try_from(r.i32()?).ok()?;
    // PostgreSQL's `MAXDIM`.
    if ndim > 6 {
        return None;
    }
    let _has_null = r.i32()?;
    let oid = r.u32()?;
    let dims = (0..ndim)
        .map(|_| Some((usize::try_from(r.i32()?).ok()?, r.i32()?)))
        .collect::<Option<Vec<_>>>()?;
    if dims.is_empty() {
        return Some("{}".to_string());
    }
    // PostgreSQL sends an empty array with no dimensions.
    if dims.iter().any(|(len, _)| *len == 0) {
        return None;
    }
    let total = dims
        .iter()
        .try_fold(1usize, |total, (len, _)| total.checked_mul(*len))?;
    let mut items = Vec::new();
    for _ in 0..total {
        items.push(match r.value()? {
            None => "NULL".to_string(),
            Some(item) => quoted(&element(oid, item)?, &['{', '}', delimiter]),
        });
    }
    for (len, _) in dims.iter().skip(1).rev() {
        items = items
            .chunks(*len)
            .map(|chunk| format!("{{{}}}", chunk.join(&delimiter.to_string())))
            .collect();
    }
    let mut out = String::new();
    if dims.iter().any(|(_, lower)| *lower != 1) {
        for (len, lower) in &dims {
            let upper = i64::from(*lower) + *len as i64 - 1;
            let _ = write!(out, "[{lower}:{upper}]");
        }
        out.push('=');
    }
    let _ = write!(out, "{{{}}}", items.join(&delimiter.to_string()));
    Some(out)
}

fn range(bytes: &[u8], element: impl Fn(&[u8]) -> Option<String>) -> Option<String> {
    let mut r = Reader(bytes);
    let flags = r.u8()?;
    if flags & 0x01 != 0 {
        return Some("empty".to_string());
    }
    let mut bound = |infinite: u8| {
        if flags & infinite != 0 {
            return Some(String::new());
        }
        let item = element(r.value()??)?;
        Some(doubled(&item, &[',', '(', ')', '[', ']']))
    };
    let lower = bound(0x08)?;
    let upper = bound(0x10)?;
    let open = if flags & 0x02 != 0 { '[' } else { '(' };
    let close = if flags & 0x04 != 0 { ']' } else { ')' };
    Some(format!("{open}{lower},{upper}{close}"))
}

fn record(bytes: &[u8], field: impl Fn(usize, u32, &[u8]) -> Option<String>) -> Option<String> {
    let mut r = Reader(bytes);
    let count = usize::try_from(r.i32()?).ok()?;
    let mut fields = Vec::new();
    for i in 0..count {
        let oid = r.u32()?;
        fields.push(match r.value()? {
            None => String::new(),
            Some(item) => doubled(&field(i, oid, item)?, &['(', ')', ',']),
        });
    }
    Some(format!("({})", fields.join(",")))
}

fn tsvector(r: &mut Reader<'_>) -> Option<String> {
    let count = r.i32()?;
    let mut lexemes = Vec::new();
    for _ in 0..count {
        let word = r.cstring()?;
        let mut out = format!("'{}'", word.replace('\\', "\\\\").replace('\'', "''"));
        let positions = r.i16()?;
        for i in 0..positions {
            let entry = r.i16()? as u16;
            let weight = match entry >> 14 {
                3 => "A",
                2 => "B",
                1 => "C",
                _ => "",
            };
            let separator = if i == 0 { ':' } else { ',' };
            let _ = write!(out, "{separator}{}{weight}", entry & 0x3FFF);
        }
        lexemes.push(out);
    }
    Some(lexemes.join(" "))
}

/// A node of a `tsquery`, with its operands held by position.
enum QueryNode {
    Word(String),
    Not,
    Binary {
        /// Binding strength: or, and, phrase, not.
        priority: u8,
        symbol: String,
        phrase: bool,
    },
}

/// What is left to write of a `tsquery`.
enum QueryPart<'a> {
    Node {
        at: usize,
        parent: u8,
        right_of_phrase: bool,
    },
    Text(&'a str),
}

fn tsquery_node(r: &mut Reader<'_>) -> Option<QueryNode> {
    match r.u8()? {
        1 => {
            let weights = r.u8()?;
            let prefix = r.u8()? != 0;
            let word = r.cstring()?;
            let mut out = format!("'{}'", word.replace('\\', "\\\\").replace('\'', "''"));
            if weights != 0 || prefix {
                out.push(':');
                if prefix {
                    out.push('*');
                }
                for (bit, letter) in [(8, 'A'), (4, 'B'), (2, 'C'), (1, 'D')] {
                    if weights & bit != 0 {
                        out.push(letter);
                    }
                }
            }
            Some(QueryNode::Word(out))
        }
        2 => {
            let (priority, symbol) = match r.u8()? {
                1 => return Some(QueryNode::Not),
                2 => (2, " & ".to_string()),
                3 => (1, " | ".to_string()),
                4 => match r.i16()? {
                    1 => (3, " <-> ".to_string()),
                    distance => (3, format!(" <{distance}> ")),
                },
                _ => return None,
            };
            Some(QueryNode::Binary {
                priority,
                symbol,
                phrase: priority == 3,
            })
        }
        _ => None,
    }
}

/// A `tsquery` is sent in prefix order, each operator followed by its right
/// operand and then its left one. A query is as deep as it has terms, so it is
/// written with a stack of its own and needs no depth limit.
fn tsquery(r: &mut Reader<'_>) -> Option<String> {
    let count = usize::try_from(r.i32()?).ok()?;
    let nodes = (0..count)
        .map(|_| tsquery_node(r))
        .collect::<Option<Vec<_>>>()?;
    if nodes.is_empty() {
        return Some(String::new());
    }

    // Where the subtree at each position ends.
    let mut ends = vec![0; nodes.len()];
    for at in (0..nodes.len()).rev() {
        ends[at] = match nodes[at] {
            QueryNode::Word(_) => at + 1,
            QueryNode::Not => *ends.get(at + 1)?,
            QueryNode::Binary { .. } => {
                let left = *ends.get(at + 1)?;
                *ends.get(left)?
            }
        };
    }
    if ends[0] != nodes.len() {
        return None;
    }

    let mut out = String::new();
    let mut parts = vec![QueryPart::Node {
        at: 0,
        parent: 0,
        right_of_phrase: false,
    }];
    while let Some(part) = parts.pop() {
        let (at, parent, right_of_phrase) = match part {
            QueryPart::Text(text) => {
                out.push_str(text);
                continue;
            }
            QueryPart::Node {
                at,
                parent,
                right_of_phrase,
            } => (at, parent, right_of_phrase),
        };
        match nodes.get(at)? {
            QueryNode::Word(word) => out.push_str(word),
            QueryNode::Not => {
                out.push('!');
                parts.push(QueryPart::Node {
                    at: at + 1,
                    parent: 4,
                    right_of_phrase: false,
                });
            }
            QueryNode::Binary {
                priority,
                symbol,
                phrase,
            } => {
                if *priority < parent || (*phrase && right_of_phrase) {
                    out.push_str("( ");
                    parts.push(QueryPart::Text(" )"));
                }
                // Last in, first out: left operand, operator, right operand.
                parts.push(QueryPart::Node {
                    at: at + 1,
                    parent: *priority,
                    right_of_phrase: *phrase,
                });
                parts.push(QueryPart::Text(symbol));
                parts.push(QueryPart::Node {
                    at: *ends.get(at + 1)?,
                    parent: *priority,
                    right_of_phrase: false,
                });
            }
        }
    }
    Some(out)
}

fn hstore(r: &mut Reader<'_>) -> Option<String> {
    let escape = |bytes: &[u8]| {
        Some(format!(
            "\"{}\"",
            utf8(bytes)?.replace('\\', "\\\\").replace('"', "\\\"")
        ))
    };
    let count = r.i32()?;
    let mut pairs = Vec::new();
    for _ in 0..count {
        let key = escape(r.value()??)?;
        let value = match r.value()? {
            None => "NULL".to_string(),
            Some(value) => escape(value)?,
        };
        pairs.push(format!("{key}=>{value}"));
    }
    Some(pairs.join(", "))
}

/// pgvector's `vector`: a dimension count, an unused word, then `float4`s.
fn vector(r: &mut Reader<'_>) -> Option<String> {
    let dimensions = u16::try_from(r.i16()?).ok()?;
    let _unused = r.i16()?;
    let items = (0..dimensions)
        .map(|_| Some(float(f32::from_bits(r.u32()?))))
        .collect::<Option<Vec<_>>>()?;
    Some(format!("[{}]", items.join(",")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The value `bytes` of type `oid` inside `records` anonymous records, as
    /// PostgreSQL sends it.
    fn nested_in_records(mut oid: u32, mut bytes: Vec<u8>, records: usize) -> Vec<u8> {
        for _ in 0..records {
            let mut outer = 1i32.to_be_bytes().to_vec();
            outer.extend(oid.to_be_bytes());
            outer.extend((bytes.len() as i32).to_be_bytes());
            outer.extend(bytes);
            (oid, bytes) = (2249, outer);
        }
        bytes
    }

    fn nested_record(records: usize) -> Vec<u8> {
        nested_in_records(23, 7i32.to_be_bytes().to_vec(), records)
    }

    /// An array of the one element `item`.
    fn array_of(oid: u32, item: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for word in [1, 0, oid as i32, 1, 1, item.len() as i32] {
            bytes.extend(word.to_be_bytes());
        }
        bytes.extend(item);
        bytes
    }

    /// An `int4[]` of one element, with the given dimension lengths.
    fn int_array(dimensions: &[i32]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for word in [dimensions.len() as i32, 0, 23] {
            bytes.extend(word.to_be_bytes());
        }
        for length in dimensions {
            bytes.extend(length.to_be_bytes());
            bytes.extend(1i32.to_be_bytes());
        }
        bytes
    }

    #[test]
    fn records_nest_only_so_deep() {
        let levels = usize::from(MAX_DEPTH);
        // The number inside is a level of its own.
        assert!(named_text("RECORD", &nested_record(levels - 1), MAX_DEPTH).is_some());
        assert_eq!(
            named_text("RECORD", &nested_record(levels), MAX_DEPTH),
            None
        );
        assert_eq!(
            named_text("RECORD", &nested_record(100_000), MAX_DEPTH),
            None
        );
    }

    #[test]
    fn arrays_and_records_share_the_limit() {
        // An array of records around an array of numbers: two arrays and the
        // number are three levels.
        let mixed = |records| {
            let numbers = array_of(23, &7i32.to_be_bytes());
            array_of(2249, &nested_in_records(1007, numbers, records))
        };
        let records = usize::from(MAX_DEPTH) - 3;
        assert!(named_text("RECORD[]", &mixed(records), MAX_DEPTH).is_some());
        assert_eq!(named_text("RECORD[]", &mixed(records + 1), MAX_DEPTH), None);
    }

    #[test]
    fn arrays_and_ranges_count_as_levels() {
        let int = PgTypeInfo::with_name("INT4");
        assert_eq!(text(&int, &7i32.to_be_bytes(), 0), None);
        let mut array = int_array(&[1]);
        array.extend(4i32.to_be_bytes());
        array.extend(7i32.to_be_bytes());
        assert_eq!(named_text("INT4[]", &array, 2).as_deref(), Some("{7}"));
        assert_eq!(named_text("INT4[]", &array, 1), None);
    }

    #[test]
    fn an_array_with_an_empty_dimension_is_refused() {
        for dimensions in [&[0][..], &[2, 0], &[0, 2]] {
            assert_eq!(
                named_text("INT4[]", &int_array(dimensions), MAX_DEPTH),
                None
            );
        }
        assert_eq!(
            named_text("INT4[]", &int_array(&[]), MAX_DEPTH).as_deref(),
            Some("{}")
        );
    }

    #[test]
    fn counts_and_dimensions_postgres_cannot_send_are_refused() {
        let negative = (-1i32).to_be_bytes();
        assert_eq!(named_text("TSQUERY", &negative, MAX_DEPTH), None);
        assert_eq!(named_text("VECTOR", &negative, MAX_DEPTH), None);
        assert_eq!(named_text("INT4[]", &int_array(&[1; 7]), MAX_DEPTH), None);
    }

    #[test]
    fn a_truncated_or_malformed_tsquery_is_refused() {
        // `'a' & 'b'`: the operator, then its right and left operands.
        let mut bytes = 3i32.to_be_bytes().to_vec();
        bytes.extend([2, 2, 1, 0, 0, b'b', 0, 1, 0, 0, b'a', 0]);
        assert_eq!(
            named_text("TSQUERY", &bytes, MAX_DEPTH).as_deref(),
            Some("'a' & 'b'")
        );
        for length in 0..bytes.len() {
            assert_eq!(named_text("TSQUERY", &bytes[..length], MAX_DEPTH), None);
        }
        // An operator without its operands, and a node no operator takes.
        for bytes in [
            &[0, 0, 0, 1, 2, 2][..],
            &[0, 0, 0, 2, 1, 0, 0, b'a', 0, 1, 0, 0, b'b', 0],
        ] {
            assert_eq!(named_text("TSQUERY", bytes, MAX_DEPTH), None);
        }
    }
}
