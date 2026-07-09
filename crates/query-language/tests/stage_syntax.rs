#![allow(missing_docs)]

use moirai_query_language::{
    BinaryOp, BytePos, Expr, ExprKind, Literal, LiteralKind, Span, UnaryOp,
};

#[test]
fn spans_slice_utf8_bytes_and_join_in_source_order() {
    let source = "α >= 21";
    let name = Span::new(0, 2);
    let number = Span::new(6, 8);
    assert_eq!(&source[name.start.0..name.end.0], "α");
    assert_eq!(&source[number.start.0..number.end.0], "21");
    assert_eq!(name.join(number), Span::new(0, source.len()));
    assert_eq!(Span::default(), Span::new(0, 0));
    assert!(BytePos(2) < BytePos(6));
}

#[test]
fn expressions_own_structure_without_engine_values() {
    let source = "NOT active = FALSE";
    let literal = Literal {
        kind: LiteralKind::Bool(false),
        span: Span::new(13, 18),
    };
    let comparison = Expr {
        kind: ExprKind::Binary {
            left: Box::new(Expr {
                kind: ExprKind::Identifier("active".to_owned()),
                span: Span::new(4, 10),
            }),
            op: BinaryOp::Equal,
            right: Box::new(Expr {
                span: literal.span,
                kind: ExprKind::Literal(literal),
            }),
        },
        span: Span::new(4, 18),
    };
    let expression = Expr {
        kind: ExprKind::Unary {
            op: UnaryOp::Not,
            expr: Box::new(comparison),
        },
        span: Span::new(0, source.len()),
    };
    assert_eq!(
        &source[expression.span.start.0..expression.span.end.0],
        source
    );
    let ExprKind::Unary { op, expr } = expression.kind else {
        panic!("expected unary expression");
    };
    assert_eq!(op, UnaryOp::Not);
    let ExprKind::Binary { left, op, right } = expr.kind else {
        panic!("expected comparison");
    };
    assert_eq!(op, BinaryOp::Equal);
    assert_eq!(left.kind, ExprKind::Identifier("active".to_owned()));
    assert!(matches!(
        right.kind,
        ExprKind::Literal(Literal {
            kind: LiteralKind::Bool(false),
            ..
        })
    ));
}
