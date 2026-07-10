#![allow(missing_docs)]

use moirai_query_language::{StatementKind, parse};

#[test]
fn embeddings_accept_signed_numbers_and_preserve_order() {
    let StatementKind::EmbedStore { key, values } = parse("EMBED STORE 'a' [1, -2, 0.5]")
        .expect("embedding")
        .kind
    else {
        panic!("expected embedding");
    };
    assert_eq!(key, "a");
    assert_eq!(values, [1.0, -2.0, 0.5]);
    let StatementKind::EmbedStore { values, .. } =
        parse("EMBED STORE 'a' []").expect("empty syntax").kind
    else {
        panic!("expected embedding");
    };
    assert!(values.is_empty());
}

#[test]
fn embedding_conversion_rejects_nonfinite_f32_and_bad_lists() {
    for source in [
        "EMBED STORE 'a' [999999999999999999999999999999999999999999999999999999.0]",
        "EMBED STORE 'a' [TRUE]",
        "EMBED STORE 'a' [1,]",
        "EMBED STORE 'a' [1 2]",
        "EMBED STORE 'a' [1] extra",
    ] {
        assert!(parse(source).is_err(), "{source}");
    }
}

#[test]
fn similarity_counts_require_nonnegative_integer_syntax() {
    let StatementKind::Similar { key, top } = parse("SIMILAR 'a' TOP 5").expect("similar").kind
    else {
        panic!("expected similarity");
    };
    assert_eq!((key.as_str(), top), ("a", 5));
    assert!(matches!(
        parse("SIMILAR 'a' TOP 0").expect("zero syntax").kind,
        StatementKind::Similar { top: 0, .. }
    ));
    for source in [
        "SIMILAR 'a' TOP -1",
        "SIMILAR 'a' TOP 1.5",
        "SIMILAR 'a' TOP TRUE",
    ] {
        assert!(parse(source).is_err(), "{source}");
    }
}
