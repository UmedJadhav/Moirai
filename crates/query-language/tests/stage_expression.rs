#![allow(missing_docs)]

use moirai_query_language::{
    BinaryOp, Expr, ExprKind, LiteralKind, Span, UnaryOp, parse_expression,
};

fn binary(expression: Expr, expected: BinaryOp) -> (Expr, Expr) {
    let ExprKind::Binary { left, op, right } = expression.kind else {
        panic!("expected binary expression");
    };
    assert_eq!(op, expected);
    (*left, *right)
}

#[test]
fn not_wraps_comparison_and_and_binds_before_or() {
    let source = "NOT active = FALSE OR role = 'engineer' AND age >= 21";
    let expression = parse_expression(source).expect("expression");
    assert_eq!(expression.span, Span::new(0, source.len()));
    let (left, right) = binary(expression, BinaryOp::Or);
    let ExprKind::Unary { op, expr } = left.kind else {
        panic!("expected NOT");
    };
    assert_eq!(op, UnaryOp::Not);
    let (active, value) = binary(*expr, BinaryOp::Equal);
    assert_eq!(active.kind, ExprKind::Identifier("active".to_owned()));
    assert!(
        matches!(value.kind, ExprKind::Literal(literal) if literal.kind == LiteralKind::Bool(false))
    );
    let (role, age) = binary(right, BinaryOp::And);
    binary(role, BinaryOp::Equal);
    binary(age, BinaryOp::GreaterEqual);
}

#[test]
fn parentheses_override_binding_and_cover_the_delimiters() {
    let source = "(a OR b) AND c";
    let (left, _) = binary(parse_expression(source).expect("expression"), BinaryOp::And);
    assert_eq!(left.span, Span::new(0, 8));
    binary(left, BinaryOp::Or);
}

#[test]
fn minus_binds_tighter_than_comparison_and_spans_include_it() {
    let source = "score >= -1.5";
    let (_, right) = binary(
        parse_expression(source).expect("expression"),
        BinaryOp::GreaterEqual,
    );
    assert_eq!(right.span, Span::new(9, 13));
    let ExprKind::Unary { op, expr } = right.kind else {
        panic!("expected numeric negation");
    };
    assert_eq!(op, UnaryOp::Negate);
    assert_eq!(expr.span, Span::new(10, 13));
    assert!(
        matches!(expr.kind, ExprKind::Literal(literal) if matches!(literal.kind, LiteralKind::Float(value) if (value - 1.5).abs() < f64::EPSILON))
    );
}

#[test]
fn equal_binding_powers_associate_left() {
    let (left, right) = binary(
        parse_expression("a = b = c").expect("expression"),
        BinaryOp::Equal,
    );
    binary(left, BinaryOp::Equal);
    assert_eq!(right.kind, ExprKind::Identifier("c".to_owned()));
}

#[test]
fn missing_operands_closers_and_trailing_tokens_are_rejected() {
    for source in ["", "NOT", "a AND", "(a = 1", "a b", "a )"] {
        assert!(parse_expression(source).is_err(), "{source}");
    }
    let error = parse_expression("a b").expect_err("trailing name");
    assert_eq!(error.span(), Span::new(2, 3));
    assert_eq!(error.expected(), "end of input");
}
