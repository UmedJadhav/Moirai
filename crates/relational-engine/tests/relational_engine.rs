#![allow(missing_docs)]

use moirai_core_types::{TensorData, TensorValue};
use moirai_relational_engine::RelationalEngine;
use moirai_relational_engine::{Column, ColumnType, RelationalError, Row, RowId, Schema, Value};
use moirai_tensor_store::{KeyValueStore, MemoryStore};

fn schema() -> Schema {
    Schema::new(vec![
        Column::new("name", ColumnType::String, false).unwrap(),
    ])
    .unwrap()
}

#[test]
fn tables_reopen_from_store_metadata_in_lexical_order() {
    let store = MemoryStore::new();
    let engine = RelationalEngine::new(store.clone());
    engine.create_table("zeta", schema()).unwrap();
    engine.create_table("alpha", schema()).unwrap();
    assert!(
        matches!(engine.create_table("alpha", schema()), Err(RelationalError::TableExists(name)) if name == "alpha")
    );
    let reopened = RelationalEngine::new(store.clone());
    assert_eq!(reopened.schema("alpha").unwrap(), schema());
    assert_eq!(reopened.list_tables().unwrap(), ["alpha", "zeta"]);
    let data = store.get("_meta:table:alpha").unwrap().unwrap();
    let Some(TensorValue::Scalar(Value::Bytes(bytes))) = data.get("metadata") else {
        panic!("expected metadata bytes");
    };
    assert_eq!(bytes, br#"{"schema":{"columns":[{"name":"name","kind":"string","nullable":false}]},"next_row_id":1,"indexes":[]}"#);
    assert!(
        matches!(reopened.schema("missing"), Err(RelationalError::TableNotFound(name)) if name == "missing")
    );
}

#[test]
fn table_creation_cancellation_and_invalid_names_leave_store_unchanged() {
    let store = MemoryStore::new();
    let engine = RelationalEngine::new(store.clone());
    for cancel_at in [1, 2] {
        let mut calls = 0;
        assert!(matches!(
            engine.create_table_with_cancellation("people", schema(), || {
                calls += 1;
                calls == cancel_at
            }),
            Err(RelationalError::ExecutionInterrupted)
        ));
        assert_eq!(calls, cancel_at);
        assert!(store.scan_prefix("").unwrap().is_empty());
    }
    assert!(matches!(
        engine.create_table("bad:name", schema()),
        Err(RelationalError::InvalidIdentifier(_))
    ));
    assert!(engine.list_tables().unwrap().is_empty());
}

#[test]
fn malformed_metadata_returns_typed_errors() {
    let store = MemoryStore::new();
    let engine = RelationalEngine::new(store.clone());
    store
        .put("_meta:table:people".into(), TensorData::new())
        .unwrap();
    assert!(matches!(
        engine.schema("people"),
        Err(RelationalError::CorruptData(_))
    ));
    let mut invalid_json = TensorData::new();
    invalid_json
        .insert("metadata", TensorValue::Scalar(Value::Bytes(b"{".to_vec())))
        .unwrap();
    store
        .put("_meta:table:people".into(), invalid_json)
        .unwrap();
    assert!(matches!(
        engine.schema("people"),
        Err(RelationalError::Codec(_))
    ));
}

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
