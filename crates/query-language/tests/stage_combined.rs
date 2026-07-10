#![allow(missing_docs)]

use moirai_query_language::{ExprKind, LiteralKind, Span, StatementKind, parse, parse_bytes};

#[test]
fn combined_query_preserves_each_required_clause() {
    let source = "FIND NODE person WHERE age >= 21 SIMILAR TO 'a' CONNECTED TO 'b' LIMIT 5";
    let statement = parse(source).expect("combined");
    assert_eq!(statement.span, Span::new(0, source.len()));
    let StatementKind::FindNode {
        label,
        filter,
        similar_to,
        connected_to,
        limit,
    } = statement.kind
    else {
        panic!("expected combined");
    };
    assert_eq!(
        (
            label.as_str(),
            similar_to.as_str(),
            connected_to.as_str(),
            limit
        ),
        ("person", "a", "b", 5)
    );
    let ExprKind::Binary { left, right, .. } = filter.kind else {
        panic!("comparison");
    };
    assert!(matches!(left.kind, ExprKind::Identifier(ref name) if name == "age"));
    assert!(
        matches!(right.kind, ExprKind::Literal(ref value) if value.kind == LiteralKind::Integer(21))
    );
    for source in [
        "FIND NODE person WHERE age >= 21",
        "FIND NODE person SIMILAR TO 'a' CONNECTED TO 'b' LIMIT 5",
        "FIND NODE person WHERE age >= 21 CONNECTED TO 'b' SIMILAR TO 'a' LIMIT 5",
    ] {
        assert!(parse(source).is_err(), "{source}");
    }
}

#[test]
fn explain_wraps_nested_syntax_with_distinct_spans() {
    let source = "EXPLAIN EXPLAIN NEIGHBORS 'a'";
    let outer = parse(source).expect("explain");
    assert_eq!(outer.span, Span::new(0, source.len()));
    let StatementKind::Explain(inner) = outer.kind else {
        panic!("outer explain");
    };
    assert_eq!(inner.span, Span::new(8, source.len()));
    let StatementKind::Explain(query) = inner.kind else {
        panic!("inner explain");
    };
    assert_eq!(query.span, Span::new(16, source.len()));
    assert!(matches!(query.kind, StatementKind::Neighbors { ref key } if key == "a"));
    assert!(parse("EXPLAIN").is_err());
    assert!(parse("EXPLAIN NEIGHBORS 'a' extra").is_err());
}

#[test]
fn byte_input_reports_invalid_utf8_without_panicking() {
    assert!(parse_bytes(b"NEIGHBORS 'a'").is_ok());
    let error = parse_bytes(&[b'N', 0xff, b'A']).expect_err("invalid utf8");
    assert_eq!(error.span(), Span::new(1, 2));
    assert!(error.to_string().contains("invalid UTF-8"));
}
