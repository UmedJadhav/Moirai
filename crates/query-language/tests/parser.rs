#![allow(missing_docs)]

use moirai_query_language::{
    BinaryOp, ExprKind, StatementKind, TokenKind, UnaryOp, lex, parse, parse_bytes,
};
use proptest::prelude::*;

#[test]
fn tokens_preserve_exact_byte_spans_and_keywords_ignore_case() {
    let source = "select α FROM people WHERE age >= 21";
    let tokens = lex(source).expect("valid tokens");
    assert!(matches!(tokens[0].kind, TokenKind::Select));
    assert_eq!(tokens[0].span.start.0, 0);
    assert_eq!(tokens[0].span.end.0, 6);
    assert_eq!(tokens[1].span.start.0, 7);
    assert_eq!(tokens[1].span.end.0, 9);
    assert!(matches!(tokens[2].kind, TokenKind::From));
    assert!(matches!(tokens[6].kind, TokenKind::GreaterEqual));
    assert_eq!(
        tokens
            .iter()
            .map(|token| (token.span.start.0, token.span.end.0))
            .collect::<Vec<_>>(),
        vec![
            (0, 6),
            (7, 9),
            (10, 14),
            (15, 21),
            (22, 27),
            (28, 31),
            (32, 34),
            (35, 37),
            (37, 37)
        ]
    );
    assert!(matches!(
        tokens.last().map(|token| &token.kind),
        Some(TokenKind::Eof)
    ));
}

#[test]
fn pratt_parser_applies_not_then_comparison_then_and_then_or() {
    let statement =
        parse("SELECT * FROM people WHERE NOT active = FALSE OR role = 'engineer' AND age >= 21")
            .expect("valid select");
    let StatementKind::Select {
        filter: Some(filter),
        ..
    } = statement.kind
    else {
        panic!("expected filtered select");
    };
    let ExprKind::Binary {
        op: BinaryOp::Or,
        left,
        right,
    } = filter.kind
    else {
        panic!("expected OR root");
    };
    assert!(matches!(
        left.kind,
        ExprKind::Unary {
            op: UnaryOp::Not,
            ..
        }
    ));
    let ExprKind::Binary {
        op: BinaryOp::And, ..
    } = right.kind
    else {
        panic!("expected AND on right");
    };
}

#[test]
fn every_statement_round_trips_through_the_pretty_printer() {
    let sources = [
        "CREATE TABLE people (name STRING NOT NULL, age INTEGER NULL)",
        "INSERT INTO people (name, age) VALUES ('Ada', 37)",
        "SELECT * FROM people WHERE age >= 21 AND NOT active = FALSE",
        "NODE CREATE 'user:ada' LABEL person SET role = 'engineer', active = TRUE",
        "EDGE CREATE 'team:core' TO 'user:ada' LABEL member DIRECTED",
        "NEIGHBORS 'team:core'",
        "EMBED STORE 'user:ada' [1, -0.5, 0]",
        "SIMILAR 'user:ada' TOP 5",
        "SPATIAL INTERSECTS USING x, y, min_x, min_y, max_x, max_y BOUNDS [-1, -2.5, 3, 4] LIMIT 100",
        "FIND NODE person WHERE role = 'engineer' SIMILAR TO 'user:ada' CONNECTED TO 'team:core' LIMIT 5",
        "EXPLAIN FIND NODE person WHERE role = 'engineer' SIMILAR TO 'user:ada' CONNECTED TO 'team:core' LIMIT 5",
    ];
    for source in sources {
        let first = parse(source).expect("first parse");
        let rendered = first.to_string();
        let second = parse(&rendered).expect("pretty output parses");
        assert_eq!(rendered, second.to_string());
    }
}

#[test]
fn diagnostics_include_line_column_caret_found_and_expected() {
    let error = parse("SELECT * FROM people\nWHERE role = 'unterminated")
        .expect_err("unterminated string must fail");
    assert_eq!(error.line(), 2);
    assert!(error.column() > 1);
    assert!(error.expected().contains("closing"));
    let rendered = error.render();
    assert_eq!(
        rendered,
        "WHERE role = 'unterminated\n             ^^^^^^^^^^^^^ unterminated string (expected closing ')"
    );
}

#[test]
fn malformed_numbers_punctuation_and_nesting_are_rejected() {
    for source in [
        "SELECT * FROM t WHERE x = 999999999999999999999999999999",
        "SELECT * FROM t WHERE x @ 1",
        "SELECT * FROM t WHERE (x = 1",
        "EMBED STORE 'user:a' [1,,2]",
    ] {
        assert!(parse(source).is_err(), "{source}");
    }
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = parse_bytes(&bytes);
    }

    #[test]
    fn generated_expression_trees_round_trip(expression in expression_strategy()) {
        let source = format!("SELECT * FROM data WHERE {expression}");
        let first = parse(&source).expect("generated expression parses");
        let rendered = first.to_string();
        let second = parse(&rendered).expect("rendered expression parses");
        prop_assert_eq!(rendered, second.to_string());
    }
}

fn expression_strategy() -> BoxedStrategy<String> {
    let leaf = prop_oneof![
        Just("active = TRUE".to_owned()),
        Just("role = 'engineer'".to_owned()),
        (-1_000_i64..1_000).prop_map(|value| format!("age >= {value}")),
    ];
    leaf.prop_recursive(4, 64, 2, |inner| {
        prop_oneof![
            inner.clone().prop_map(|value| format!("NOT ({value})")),
            (inner.clone(), inner.clone())
                .prop_map(|(left, right)| format!("({left}) AND ({right})")),
            (inner.clone(), inner).prop_map(|(left, right)| format!("({left}) OR ({right})")),
        ]
    })
    .boxed()
}

#[test]
fn unary_negation_is_represented_in_the_ast() {
    let statement = parse("SELECT * FROM t WHERE score >= -1.5").expect("valid expression");
    let StatementKind::Select {
        filter: Some(filter),
        ..
    } = statement.kind
    else {
        panic!("expected filter");
    };
    let ExprKind::Binary { right, .. } = filter.kind else {
        panic!("expected comparison");
    };
    assert!(matches!(
        right.kind,
        ExprKind::Unary {
            op: UnaryOp::Negate,
            ..
        }
    ));
}

#[test]
fn insert_literals_carry_their_own_byte_spans() {
    let source = "INSERT INTO data (value) VALUES (-12)";
    let statement = parse(source).expect("valid insert");
    let StatementKind::Insert { values, .. } = statement.kind else {
        panic!("expected insert");
    };
    assert_eq!(&source[values[0].span.start.0..values[0].span.end.0], "-12");
}
