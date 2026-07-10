#![allow(missing_docs)]

use moirai_query_language::{StatementKind, parse};

#[test]
fn spatial_fields_and_bounds_preserve_fixed_order() {
    let source = "SPATIAL INTERSECTS USING x, y, min_x, min_y, max_x, max_y BOUNDS [-1, -2.5, 3, 4] LIMIT 100";
    let StatementKind::SpatialIntersects {
        fields,
        bounds,
        limit,
    } = parse(source).expect("spatial").kind
    else {
        panic!("expected spatial");
    };
    assert_eq!(fields, ["x", "y", "min_x", "min_y", "max_x", "max_y"]);
    assert_eq!(
        bounds.map(f64::to_bits),
        [-1.0_f64, -2.5, 3.0, 4.0].map(f64::to_bits)
    );
    assert_eq!(limit, 100);
}

#[test]
fn spatial_syntax_rejects_wrong_arity_types_and_limits() {
    for source in [
        "SPATIAL INTERSECTS USING x, y BOUNDS [0, 0, 1, 1] LIMIT 1",
        "SPATIAL INTERSECTS USING a, b, c, d, e, f, g BOUNDS [0, 0, 1, 1] LIMIT 1",
        "SPATIAL INTERSECTS USING a, b, c, d, e, f BOUNDS [0, 0, 1] LIMIT 1",
        "SPATIAL INTERSECTS USING a, b, c, d, e, f BOUNDS [0, 0, 1, 1, 2] LIMIT 1",
        "SPATIAL INTERSECTS USING a, b, c, d, e, f BOUNDS [TRUE, 0, 1, 1] LIMIT 1",
        "SPATIAL INTERSECTS USING a, b, c, d, e, f BOUNDS [0, 0, 1, 1] LIMIT -1",
    ] {
        assert!(parse(source).is_err(), "{source}");
    }
}
