#![allow(missing_docs)]

use moirai_query_language::{Span, TokenKind, lex};

#[test]
fn keywords_unicode_names_and_eof_have_exact_source_spans() {
    let source = "select α FROM people WHERE age >= 21";
    let tokens = lex(source).expect("valid tokens");
    assert_eq!(tokens[0].kind, TokenKind::Select);
    assert_eq!(tokens[1].kind, TokenKind::Identifier("α".to_owned()));
    assert_eq!(tokens[6].kind, TokenKind::GreaterEqual);
    assert_eq!(
        tokens.iter().map(|token| token.span).collect::<Vec<_>>(),
        vec![
            Span::new(0, 6),
            Span::new(7, 9),
            Span::new(10, 14),
            Span::new(15, 21),
            Span::new(22, 27),
            Span::new(28, 31),
            Span::new(32, 34),
            Span::new(35, 37),
            Span::new(37, 37),
        ]
    );
    assert_eq!(tokens.last().expect("EOF").kind, TokenKind::Eof);
    let empty = lex("").expect("empty input lexes");
    assert_eq!(empty.len(), 1);
    assert_eq!(empty[0].span, Span::new(0, 0));
}

#[test]
fn quoted_strings_decode_doubled_delimiters_without_losing_source() {
    let source = "'Ada''s α'";
    let tokens = lex(source).expect("quoted string");
    assert_eq!(tokens[0].kind, TokenKind::String("Ada's α".to_owned()));
    assert_eq!(tokens[0].span, Span::new(0, source.len()));
    assert_eq!(
        &source[tokens[0].span.start.0..tokens[0].span.end.0],
        source
    );
}

#[test]
fn numbers_keep_minus_separate_and_reject_overflow() {
    let tokens = lex("-12 0.5").expect("numbers");
    assert_eq!(tokens[0].kind, TokenKind::Minus);
    assert_eq!(tokens[1].kind, TokenKind::Integer(12));
    assert!(
        matches!(tokens[2].kind, TokenKind::Float(value) if (value - 0.5).abs() < f64::EPSILON)
    );
    assert!(lex("999999999999999999999999999999").is_err());
    assert!(lex(&format!("{}.0", "9".repeat(400))).is_err());
}

#[test]
fn diagnostics_render_unicode_columns_and_complete_unclosed_strings() {
    let error = lex("α\n  @").expect_err("unknown token");
    assert_eq!(error.line(), 2);
    assert_eq!(error.column(), 3);
    assert_eq!(error.span(), Span::new(5, 6));
    assert_eq!(error.expected(), "query token");
    assert_eq!(
        error.render(),
        "  @\n  ^ unexpected character '@' (expected query token)"
    );
    let source = "SELECT * FROM people\nWHERE role = 'unterminated";
    let error = lex(source).expect_err("unclosed string");
    assert_eq!(error.line(), 2);
    assert_eq!(error.column(), 14);
    assert_eq!(
        error.render(),
        "WHERE role = 'unterminated\n             ^^^^^^^^^^^^^ unterminated string (expected closing ')"
    );
}
