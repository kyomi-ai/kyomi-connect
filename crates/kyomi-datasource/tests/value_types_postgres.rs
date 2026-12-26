//! Every PostgreSQL column type shows its value, against a real PostgreSQL 16
//! with the `postgis`, `vector`, `ltree`, `hstore` and `citext` extensions.
//!
//! Run with: `cargo test -p kyomi-datasource --test value_types_postgres -- --ignored`
//! against `test_user`/`test_password`/`test_db` on port 5434 (override with
//! `KYOMI_TEST_POSTGRES_PORT`).

#[path = "value_support/execute.rs"]
mod execute_support;
mod value_support;

use execute_support::execute;
use kyomi_datasource::provider::DatasourceProvider;
use serde_json::json;
use tokio::sync::OnceCell;
use value_support::{env_or, provider, read};

async fn postgres() -> Box<dyn DatasourceProvider> {
    let port: u16 = env_or("KYOMI_TEST_POSTGRES_PORT", "5434").parse().unwrap();
    let db = provider(
        "postgres",
        json!({"host": "127.0.0.1", "port": port, "database": "test_db", "ssl_mode": "disable"}),
        json!({"username": "test_user", "password": "test_password"}),
    )
    .await;
    SAMPLE_TYPES
        .get_or_init(|| create_sample_types(db.as_ref()))
        .await;
    db
}

/// The tests run side by side and share the database.
static SAMPLE_TYPES: OnceCell<()> = OnceCell::const_new();

async fn create_sample_types(db: &dyn DatasourceProvider) {
    for statement in [
        "CREATE EXTENSION IF NOT EXISTS postgis",
        "CREATE EXTENSION IF NOT EXISTS vector",
        "CREATE EXTENSION IF NOT EXISTS ltree",
        "CREATE EXTENSION IF NOT EXISTS hstore",
        "CREATE EXTENSION IF NOT EXISTS citext",
        "DROP TYPE IF EXISTS vt_mood, vt_pair CASCADE",
        "CREATE TYPE vt_mood AS ENUM ('happy', 'sad')",
        "CREATE TYPE vt_pair AS (a int, b text)",
        "DROP DOMAIN IF EXISTS vt_positive",
        "CREATE DOMAIN vt_positive AS int CHECK (VALUE > 0)",
    ] {
        execute(db, statement).await;
    }
}

async fn cell(db: &dyn DatasourceProvider, expression: &str) -> Result<Option<String>, String> {
    let column = read(db, &format!("SELECT {expression} AS v")).await?;
    Ok(column.cells[0].clone())
}

/// Types whose shown form is what `psql` prints, which is what `::text` gives.
const AS_PSQL: &[&str] = &[
    "'x'::\"char\"",
    "'{\"a\": 1}'::json",
    "'{\"b\": [1, 2]}'::jsonb",
    "'$.a[*]'::jsonpath",
    "'a3f1c2d4-0000-4000-8000-000000000001'::uuid",
    "'<a>1</a>'::xml",
    "'01:02:03+05:30'::timetz",
    "'23:59:59.5-08'::timetz",
    "'{1,2,NULL}'::int[]",
    "'{}'::int[]",
    "'{{1,2},{3,4}}'::int[]",
    "'[0:1]={1,2}'::int[]",
    "ARRAY['a b', 'c', NULL, 'NULL', '', 'q\"uote', 'back\\slash', '{x}']",
    "'{1.50,NaN}'::numeric[]",
    "'{t,f}'::bool[]",
    "'{1.5,-2,NaN,Infinity}'::float8[]",
    "ARRAY['2026-01-02'::date, 'infinity']",
    "ARRAY['2026-01-02 03:04:05.5'::timestamp]",
    "ARRAY['2026-01-02 03:04:05+00'::timestamptz]",
    "ARRAY['{\"a\":1}'::jsonb]",
    "ARRAY['happy'::vt_mood, 'sad']",
    "ARRAY[box '(1,2),(3,4)', box '(5,6),(7,8)']",
    "'10.0.0.0/8'::cidr",
    "'08:00:2b:01:02:03'::macaddr",
    "'08:00:2b:01:02:03:04:05'::macaddr8",
    "B'1010'::bit(4)",
    "B'101010101'::varbit",
    "'2001:db8::1'::inet::cidr",
    "'$1,234.50'::money::text::money::text",
    "'1 year 2 mons 3 days 04:05:06.789'::interval",
    "'-1 day +02:03:00'::interval",
    "'-1 year -2 mons 3 days -00:00:00.5'::interval",
    "'0'::interval",
    "'(1,2)'::point",
    "'[(1,2),(3,4)]'::lseg",
    "'(3,4),(1,2)'::box",
    "'{1,-1,0}'::line",
    "'<(1,2),3>'::circle",
    "'((0,0),(1,1),(1,0))'::path",
    "'[(0,0),(1,1)]'::path",
    "'((0,0),(1,1),(1,0))'::polygon",
    "'[1,5)'::int4range",
    "'[1,)'::int8range",
    "'(1.5,2.5]'::numrange",
    "'empty'::int4range",
    "'[2026-01-01,2026-02-01)'::daterange",
    "'[2026-01-01 00:00,2026-01-02 00:00)'::tsrange",
    "'[2026-01-01 00:00+00,)'::tstzrange",
    "ROW(1, 'a b')::vt_pair",
    "ROW(NULL, '')::vt_pair",
    "ROW(1, 'x')",
    "'happy'::vt_mood",
    "'a=>1, \"b c\"=>NULL'::hstore",
    "'Top.Science.Astronomy'::ltree",
    "'[1,2.5,-3]'::vector",
    "'MiXed'::citext",
    "'a fat cat'::tsvector",
    "'a:1A fat:2 cat:3B,4'::tsvector",
    "'fat & (rat | !cat)'::tsquery",
    "'supern:*A <2> x'::tsquery",
    "'16/B374D848'::pg_lsn",
    "'(0,1)'::tid",
    "'42'::xid",
    "'42'::xid8",
    "ST_GeomFromText('POINT(1 2)', 4326)",
    "ST_GeogFromText('POINT(1 2)')",
];

/// Types whose shown form differs from `::text`, with the expected cell.
const EXPECTED: &[(&str, &str)] = &[
    ("'42'::oid", "42.0"),
    ("'pg_class'::regclass", "1259"),
    ("'NaN'::numeric", "NaN"),
    ("'Infinity'::numeric", "inf"),
    ("'-Infinity'::numeric", "-inf"),
    (
        "'12345678901234567890123456789012.5'::numeric",
        "1.2345678901234567e31",
    ),
    ("'NaN'::float8", "NaN"),
    ("'-Infinity'::float4", "-inf"),
    ("'192.168.0.1'::inet", "192.168.0.1"),
    ("'10.1.2.3/24'::inet", "10.1.2.3/24"),
    ("'\\xdeadbeef'::bytea", "\\xdeadbeef"),
    ("5::vt_positive", "5.0"),
    ("'24:00:00'::time", "24:00:00.000000"),
];

#[tokio::test]
#[ignore]
async fn every_column_type_shows_its_value() {
    let db = postgres().await;
    let db = db.as_ref();
    let mut wrong = Vec::new();
    for expression in AS_PSQL {
        let shown = cell(db, expression).await;
        let psql = cell(db, &format!("({expression})::text")).await.unwrap();
        if shown != Ok(psql.clone()) {
            wrong.push(format!("{expression}: {shown:?}, psql shows {psql:?}"));
        }
    }
    for (expression, expected) in EXPECTED {
        let shown = cell(db, expression).await;
        if shown != Ok(Some(expected.to_string())) {
            wrong.push(format!("{expression}: {shown:?}, expected {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
#[ignore]
async fn a_null_of_every_type_stays_blank() {
    let db = postgres().await;
    for expression in AS_PSQL.iter().chain(EXPECTED.iter().map(|(e, _)| e)) {
        let null = format!("CASE WHEN false THEN {expression} END");
        assert_eq!(cell(db.as_ref(), &null).await, Ok(None), "{null}");
    }
}

#[tokio::test]
#[ignore]
async fn a_multirange_fails_saying_what_to_do() {
    let db = postgres().await;
    let error = cell(db.as_ref(), "'{[1,5)}'::int4multirange")
        .await
        .unwrap_err();
    assert!(error.contains("multirange"), "{error}");
    assert!(error.contains("text"), "{error}");
}
