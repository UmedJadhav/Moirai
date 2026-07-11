#![allow(missing_docs)]

use moirai_query_language::parse;

#[test]
fn printer_has_independent_expected_canonical_output() {
    for (source, expected) in [
        (
            "create table t (age integer)",
            "CREATE TABLE t (age INTEGER NOT NULL)",
        ),
        (
            "insert into t (name) values ('O''Brien')",
            "INSERT INTO t (name) VALUES ('O''Brien')",
        ),
        (
            "select * from t where age >= 21 and not active = false",
            "SELECT * FROM t WHERE ((age >= 21) AND NOT ((active = FALSE)))",
        ),
        (
            "edge create 'a' to 'b' label knows",
            "EDGE CREATE 'a' TO 'b' LABEL knows DIRECTED",
        ),
        ("explain similar 'a' top 5", "EXPLAIN SIMILAR 'a' TOP 5"),
    ] {
        let printed = parse(source).expect("source").to_string();
        assert_eq!(printed, expected);
        assert_eq!(parse(&printed).expect("printed").to_string(), expected);
    }
}
