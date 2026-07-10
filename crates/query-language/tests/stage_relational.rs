#![allow(missing_docs)]

use moirai_query_language::{AstColumnType, LiteralKind, Span, StatementKind, parse};

#[test]
fn table_columns_preserve_order_types_nullability_and_spans() {
    let source = "CREATE TABLE people (name STRING NOT NULL, age INTEGER NULL)";
    let statement = parse(source).expect("table");
    assert_eq!(statement.span, Span::new(0, source.len()));
    let StatementKind::CreateTable { name, columns } = statement.kind else {
        panic!("expected table");
    };
    assert_eq!(name, "people");
    assert_eq!(columns.len(), 2);
    assert_eq!(columns[0].name, "name");
    assert_eq!(columns[0].kind, AstColumnType::String);
    assert!(!columns[0].nullable);
    assert_eq!(columns[1].kind, AstColumnType::Integer);
    assert!(columns[1].nullable);
    assert_eq!(
        &source[columns[0].span.start.0..columns[0].span.end.0],
        "name STRING NOT NULL"
    );
}

#[test]
fn insert_signed_literals_preserve_minus_and_column_order() {
    let source = "INSERT INTO data (value, active) VALUES (-12, TRUE)";
    let statement = parse(source).expect("insert");
    let StatementKind::Insert {
        table,
        columns,
        values,
    } = statement.kind
    else {
        panic!("expected insert");
    };
    assert_eq!(table, "data");
    assert_eq!(columns, ["value", "active"]);
    assert_eq!(values[0].kind, LiteralKind::Integer(-12));
    assert_eq!(&source[values[0].span.start.0..values[0].span.end.0], "-12");
    assert_eq!(values[1].kind, LiteralKind::Bool(true));
}

#[test]
fn select_uses_optional_expression_and_requires_complete_input() {
    assert!(matches!(
        parse("SELECT * FROM people").expect("select").kind,
        StatementKind::Select { filter: None, .. }
    ));
    assert!(matches!(
        parse("SELECT * FROM people WHERE age >= 21")
            .expect("select")
            .kind,
        StatementKind::Select {
            filter: Some(_),
            ..
        }
    ));
    for source in [
        "SELECT name FROM people",
        "SELECT * FROM people extra",
        "CREATE TABLE t ()",
        "INSERT INTO t (x) VALUES (-TRUE)",
        "INSERT INTO t (x,) VALUES (1)",
    ] {
        assert!(parse(source).is_err(), "{source}");
    }
}
