#![allow(missing_docs)]

use moirai_query_language::{LiteralKind, StatementKind, parse};

#[test]
fn node_assignments_keep_literal_values_order_and_source_spans() {
    let source = "NODE CREATE 'user:ada' LABEL person SET age = -12, active = TRUE";
    let StatementKind::NodeCreate {
        key,
        label,
        properties,
    } = parse(source).expect("node").kind
    else {
        panic!("expected node");
    };
    assert_eq!(key, "user:ada");
    assert_eq!(label, "person");
    assert_eq!(properties.len(), 2);
    assert_eq!(properties[0].name, "age");
    assert_eq!(properties[0].value.kind, LiteralKind::Integer(-12));
    assert_eq!(
        &source[properties[0].span.start.0..properties[0].span.end.0],
        "age = -12"
    );
    assert_eq!(properties[1].name, "active");
    assert_eq!(properties[1].value.kind, LiteralKind::Bool(true));
    let StatementKind::NodeCreate {
        label, properties, ..
    } = parse("NODE CREATE 'a' LABEL 'quoted label'")
        .expect("node")
        .kind
    else {
        panic!("expected node");
    };
    assert_eq!(label, "quoted label");
    assert!(properties.is_empty());
}

#[test]
fn edge_direction_is_explicit_or_defaults_to_directed() {
    for (suffix, expected) in [("", true), (" DIRECTED", true), (" UNDIRECTED", false)] {
        let source = format!("EDGE CREATE 'a' TO 'b' LABEL knows{suffix}");
        let StatementKind::EdgeCreate {
            from,
            to,
            label,
            directed,
        } = parse(&source).expect("edge").kind
        else {
            panic!("expected edge");
        };
        assert_eq!(
            (from.as_str(), to.as_str(), label.as_str()),
            ("a", "b", "knows")
        );
        assert_eq!(directed, expected);
    }
}

#[test]
fn entity_keys_require_strings_and_assignments_require_literals() {
    let StatementKind::Neighbors { key } = parse("NEIGHBORS 'a'").expect("neighbors").kind else {
        panic!("expected neighbors");
    };
    assert_eq!(key, "a");
    for source in [
        "NEIGHBORS a",
        "NODE CREATE a LABEL person",
        "NODE CREATE 'a' LABEL person SET",
        "NODE CREATE 'a' LABEL person SET age = other",
        "EDGE CREATE 'a' TO 'b' LABEL knows UNDIRECTED DIRECTED",
    ] {
        assert!(parse(source).is_err(), "{source}");
    }
}
