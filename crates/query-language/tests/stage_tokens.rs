#![allow(missing_docs)]

use moirai_query_language::{Span, Token, TokenKind};

#[test]
fn decoded_strings_and_identifiers_keep_distinct_categories() {
    let name = Token {
        kind: TokenKind::Identifier("α".to_owned()),
        span: Span::new(0, 2),
    };
    let quoted = Token {
        kind: TokenKind::String("α".to_owned()),
        span: Span::new(0, 4),
    };
    assert_ne!(name.kind, quoted.kind);
    assert_eq!(name.clone(), name);
    assert_eq!(quoted.span, Span::new(0, 4));
}

#[test]
fn eof_and_minus_are_tokens_not_literal_values() {
    let eof = Token {
        kind: TokenKind::Eof,
        span: Span::new(8, 8),
    };
    assert_eq!(eof.span.start, eof.span.end);
    assert_ne!(TokenKind::Minus, TokenKind::Integer(-1));
    assert_ne!(TokenKind::IntegerType, TokenKind::Integer(1));
    assert_ne!(
        TokenKind::StringType,
        TokenKind::String("STRING".to_owned())
    );
}
