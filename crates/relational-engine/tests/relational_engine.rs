#![allow(missing_docs)]

use moirai_relational_engine::{Column, ColumnType, RelationalError, Row, RowId, Schema, Value};

#[test]
fn schema_requires_nonempty_unique_named_columns() {
    assert!(matches!(
        Schema::new(vec![]),
        Err(RelationalError::EmptySchema)
    ));
    for name in ["", "bad-name", "café", "has space"] {
        assert!(matches!(
            Column::new(name, ColumnType::Integer, false),
            Err(RelationalError::InvalidIdentifier(value)) if value == name
        ));
    }
    let column = Column::new("value_1", ColumnType::Integer, false).unwrap();
    assert_eq!(column.name(), "value_1");
    assert_eq!(column.column_type(), ColumnType::Integer);
    assert!(!column.is_nullable());
    assert!(matches!(
        Schema::new(vec![column.clone(), column.clone()]),
        Err(RelationalError::DuplicateColumn(name)) if name == "value_1"
    ));
    let nullable = Column::new("optional", ColumnType::String, true).unwrap();
    let schema = Schema::new(vec![column.clone(), nullable.clone()]).unwrap();
    assert_eq!(schema.columns(), &[column, nullable]);
    assert!(schema.columns()[1].is_nullable());
}

#[test]
fn row_builder_orders_fields_and_rejects_names_before_replacement() {
    let mut row = Row::new();
    assert_eq!(row.insert("z", Value::Int(1)).unwrap(), None);
    assert_eq!(row.insert("a", Value::Null).unwrap(), None);
    assert_eq!(row.insert("z", Value::Int(2)).unwrap(), Some(Value::Int(1)));
    assert!(matches!(
        row.insert("bad-name", Value::Bool(true)),
        Err(RelationalError::InvalidIdentifier(_))
    ));
    assert_eq!(
        row.iter().map(|(name, _)| name).collect::<Vec<_>>(),
        ["a", "z"]
    );
    assert_eq!(row.get("z"), Some(&Value::Int(2)));
    assert_eq!(row.get("missing"), None);
    assert_eq!(RowId::new(u64::MAX).get(), u64::MAX);
    assert!(RowId::new(1) < RowId::new(2));
}
