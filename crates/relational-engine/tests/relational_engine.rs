#![allow(missing_docs)]

use moirai_core_types::{FiniteF64, ScalarValue, TensorData, TensorValue};
use moirai_relational_engine::Condition;
use moirai_relational_engine::RelationalEngine;
use moirai_relational_engine::{Column, ColumnType, RelationalError, Row, RowId, Schema, Value};
use moirai_tensor_store::{KeyValueStore, MemoryStore};

fn schema() -> Schema {
    Schema::new(vec![
        Column::new("name", ColumnType::String, false).unwrap(),
    ])
    .unwrap()
}

fn named_row(name: &str) -> Row {
    let mut row = Row::new();
    row.insert("name", Value::String(name.into())).unwrap();
    row
}

#[test]
fn equality_indexes_track_mutations_reopen_and_rebuild_from_rows() {
    let store = MemoryStore::new();
    let engine = RelationalEngine::new(store.clone());
    engine.create_table("people", schema()).unwrap();
    engine
        .insert_batch(
            "people",
            vec![named_row("Ada"), named_row("Grace"), named_row("Ada")],
        )
        .unwrap();
    assert!(matches!(
        engine.rebuild_index("people", "name"),
        Err(RelationalError::IndexNotFound(_))
    ));
    assert!(matches!(
        engine.create_index("people", "missing"),
        Err(RelationalError::UnknownColumn(_))
    ));
    assert!(engine.create_index("people", "name").unwrap());
    assert!(!engine.create_index("people", "name").unwrap());
    let ada = Condition::Equal {
        column: "name".into(),
        value: Value::String("Ada".into()),
    };
    let ids = |engine: &RelationalEngine<MemoryStore>| {
        engine
            .select("people", &ada)
            .unwrap()
            .iter()
            .map(|row| row.id().get())
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&engine), [1, 3]);
    assert_eq!(
        engine.select_limited("people", &ada, 1).unwrap()[0].id(),
        RowId::new(1)
    );
    engine
        .insert_batch("people", vec![named_row("Ada"), named_row("Ada")])
        .unwrap();
    engine
        .update("people", RowId::new(2), named_row("Ada"))
        .unwrap();
    engine
        .update("people", RowId::new(3), named_row("Grace"))
        .unwrap();
    engine
        .update("people", RowId::new(4), named_row("Ada"))
        .unwrap();
    engine.delete("people", RowId::new(1)).unwrap();
    let reopened = RelationalEngine::new(store.clone());
    assert_eq!(ids(&reopened), [2, 4, 5]);
    let healthy = store.scan_prefix("").unwrap();
    let indexes = store.scan_prefix("table:people:index:name:").unwrap();
    for (key, _) in &indexes {
        store.delete(key).unwrap();
    }
    store
        .put("table:people:index:name:orphan".into(), TensorData::new())
        .unwrap();
    assert!(ids(&reopened).is_empty());
    reopened.rebuild_index("people", "name").unwrap();
    assert_eq!(ids(&reopened), [2, 4, 5]);
    assert_eq!(store.scan_prefix("").unwrap(), healthy);
    for id in [2, 4, 5] {
        reopened.delete("people", RowId::new(id)).unwrap();
    }
    assert!(ids(&reopened).is_empty());
    assert_eq!(
        store.scan_prefix("table:people:index:name:").unwrap().len(),
        1
    );
    reopened.drop_table("people").unwrap();
    assert!(store.scan_prefix("").unwrap().is_empty());
}

#[test]
fn indexed_cancellation_and_malformed_rebuild_publish_nothing() {
    let store = MemoryStore::new();
    let engine = RelationalEngine::new(store.clone());
    engine.create_table("people", schema()).unwrap();
    engine
        .insert_batch("people", vec![named_row("Ada"), named_row("Ada")])
        .unwrap();
    engine.create_index("people", "name").unwrap();
    let before = store.scan_prefix("").unwrap();
    for gate in 1..=8 {
        let mut checks = 0;
        assert!(matches!(
            engine.insert_batch_with_cancellation(
                "people",
                vec![named_row("Ada"), named_row("Grace")],
                || {
                    checks += 1;
                    checks == gate
                }
            ),
            Err(RelationalError::ExecutionInterrupted)
        ));
        assert_eq!(store.scan_prefix("").unwrap(), before);
    }
    let ada = Condition::Equal {
        column: "name".into(),
        value: Value::String("Ada".into()),
    };
    for gate in 1..=5 {
        let mut checks = 0;
        assert!(matches!(
            engine.select_limited_with_cancellation("people", &ada, 10, || {
                checks += 1;
                checks == gate
            }),
            Err(RelationalError::ExecutionInterrupted)
        ));
    }
    let mut broken = TensorData::new();
    broken
        .insert("wrong", TensorValue::Scalar(Value::Int(1)))
        .unwrap();
    store
        .put("table:people:row:00000000000000000001".into(), broken)
        .unwrap();
    let corrupt = store.scan_prefix("").unwrap();
    assert!(matches!(
        engine.rebuild_index("people", "name"),
        Err(RelationalError::CorruptData(_))
    ));
    assert_eq!(store.scan_prefix("").unwrap(), corrupt);
}

#[test]
fn updates_validate_complete_rows_and_deletes_do_not_reuse_identifiers() {
    let store = MemoryStore::new();
    let engine = RelationalEngine::new(store.clone());
    engine.create_table("people", schema()).unwrap();
    let id = engine.insert("people", named_row("Ada")).unwrap();
    let before = store.scan_prefix("").unwrap();
    let mut invalid = Row::new();
    invalid.insert("name", Value::Null).unwrap();
    assert!(matches!(
        engine.update("people", id, invalid),
        Err(RelationalError::MissingOrNullColumn(_))
    ));
    let mut unknown = Row::new();
    unknown.insert("extra", Value::Int(1)).unwrap();
    assert!(matches!(
        engine.update("people", id, unknown),
        Err(RelationalError::UnknownColumn(_))
    ));
    assert_eq!(store.scan_prefix("").unwrap(), before);
    assert_eq!(
        engine.update("people", id, named_row("Grace")).unwrap(),
        named_row("Grace")
    );
    let reopened = RelationalEngine::new(store);
    assert_eq!(
        reopened.get("people", id).unwrap().unwrap().row(),
        &named_row("Grace")
    );
    assert_eq!(
        reopened.delete("people", id).unwrap(),
        Some(named_row("Grace"))
    );
    assert_eq!(reopened.delete("people", id).unwrap(), None);
    assert!(
        matches!(reopened.update("people", id, named_row("Ada")), Err(RelationalError::RowNotFound(missing)) if missing == id)
    );
    assert_eq!(
        reopened.insert("people", named_row("Linus")).unwrap(),
        RowId::new(2)
    );
}

#[test]
fn drop_table_removes_only_its_namespace_and_can_be_recreated() {
    let store = MemoryStore::new();
    let engine = RelationalEngine::new(store.clone());
    for table in ["people", "people2"] {
        engine.create_table(table, schema()).unwrap();
        engine.insert(table, named_row("Ada")).unwrap();
    }
    store.put("outside".into(), TensorData::new()).unwrap();
    engine.drop_table("people").unwrap();
    assert!(store.scan_prefix("table:people:").unwrap().is_empty());
    assert!(store.get("_meta:table:people").unwrap().is_none());
    assert_eq!(engine.list_tables().unwrap(), ["people2"]);
    assert!(engine.get("people2", RowId::new(1)).unwrap().is_some());
    assert!(store.get("outside").unwrap().is_some());
    assert!(matches!(
        engine.drop_table("people"),
        Err(RelationalError::TableNotFound(_))
    ));
    engine.create_table("people", schema()).unwrap();
    assert_eq!(
        engine.insert("people", named_row("Grace")).unwrap(),
        RowId::new(1)
    );
}

#[test]
fn row_batches_canonicalize_nullable_values_and_reopen_allocators() {
    let store = MemoryStore::new();
    let engine = RelationalEngine::new(store.clone());
    let schema = Schema::new(vec![
        Column::new("name", ColumnType::String, false).unwrap(),
        Column::new("age", ColumnType::Integer, true).unwrap(),
    ])
    .unwrap();
    engine.create_table("people", schema).unwrap();
    let ids = engine
        .insert_batch("people", vec![named_row("Ada"), named_row("Grace")])
        .unwrap();
    assert_eq!(ids, [RowId::new(1), RowId::new(2)]);
    let reopened = RelationalEngine::new(store);
    let stored = reopened.get("people", ids[0]).unwrap().unwrap();
    assert_eq!(stored.id(), ids[0]);
    assert_eq!(stored.row().get("name"), Some(&Value::String("Ada".into())));
    assert_eq!(stored.row().get("age"), Some(&Value::Null));
    assert_eq!(
        reopened.insert("people", named_row("Edsger")).unwrap(),
        RowId::new(3)
    );
    assert_eq!(reopened.get("people", RowId::new(9)).unwrap(), None);
    assert!(reopened.insert_batch("people", vec![]).unwrap().is_empty());
}

#[test]
fn invalid_rows_cancelled_batches_and_store_rejection_preserve_allocator() {
    let store = MemoryStore::new();
    let engine = RelationalEngine::new(store.clone());
    engine.create_table("people", schema()).unwrap();
    let before = store.scan_prefix("").unwrap();
    assert!(matches!(
        engine.insert_batch("people", vec![named_row("Ada"), Row::new()]),
        Err(RelationalError::MissingOrNullColumn(_))
    ));
    let mut wrong = Row::new();
    wrong.insert("name", Value::Int(1)).unwrap();
    assert!(matches!(
        engine.insert("people", wrong),
        Err(RelationalError::TypeMismatch { .. })
    ));
    let mut unknown = named_row("Ada");
    unknown.insert("extra", Value::Bool(true)).unwrap();
    assert!(matches!(
        engine.insert("people", unknown),
        Err(RelationalError::UnknownColumn(_))
    ));
    for cancel_at in 1..=6 {
        let mut calls = 0;
        assert!(matches!(
            engine.insert_batch_with_cancellation(
                "people",
                vec![named_row("Ada"), named_row("Grace")],
                || {
                    calls += 1;
                    calls == cancel_at
                }
            ),
            Err(RelationalError::ExecutionInterrupted)
        ));
        assert_eq!(calls, cancel_at);
        assert_eq!(store.scan_prefix("").unwrap(), before);
    }
    let oversized = named_row(&"x".repeat(moirai_tensor_store::MAX_RECORD_BYTES));
    assert!(matches!(
        engine.insert_batch("people", vec![named_row("Ada"), oversized]),
        Err(RelationalError::Store(
            moirai_tensor_store::StoreError::RecordTooLarge { .. }
        ))
    ));
    assert_eq!(store.scan_prefix("").unwrap(), before);
    assert_eq!(
        engine.insert("people", named_row("Grace")).unwrap(),
        RowId::new(1)
    );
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
fn exhausted_allocator_rejects_batch_without_publishing_a_row() {
    let store = MemoryStore::new();
    let engine = RelationalEngine::new(store.clone());
    engine.create_table("people", schema()).unwrap();
    let data = store.get("_meta:table:people").unwrap().unwrap();
    let Some(TensorValue::Scalar(Value::Bytes(bytes))) = data.get("metadata") else {
        panic!("expected metadata bytes");
    };
    let mut metadata: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    metadata["next_row_id"] = u64::MAX.into();
    let mut exhausted = TensorData::new();
    exhausted
        .insert(
            "metadata",
            TensorValue::Scalar(Value::Bytes(serde_json::to_vec(&metadata).unwrap())),
        )
        .unwrap();
    store.put("_meta:table:people".into(), exhausted).unwrap();
    let before = store.scan_prefix("").unwrap();
    assert!(matches!(
        engine.insert("people", named_row("Ada")),
        Err(RelationalError::IdentifierExhausted)
    ));
    assert_eq!(store.scan_prefix("").unwrap(), before);
}

fn users_schema() -> Schema {
    Schema::new(vec![
        Column::new("name", ColumnType::String, false).expect("valid column"),
        Column::new("role", ColumnType::String, false).expect("valid column"),
        Column::new("age", ColumnType::Integer, false).expect("valid column"),
        Column::new("score", ColumnType::Float, true).expect("valid column"),
        Column::new("active", ColumnType::Bool, false).expect("valid column"),
    ])
    .expect("valid schema")
}

fn user(index: i64, role: &str) -> Row {
    let mut row = Row::new();
    row.insert("name", ScalarValue::String(format!("user-{index:04}")))
        .expect("valid column");
    row.insert("role", ScalarValue::String(role.to_owned()))
        .expect("valid column");
    row.insert("age", ScalarValue::Int(20 + index % 50))
        .expect("valid column");
    if index % 3 == 0 {
        row.insert(
            "score",
            ScalarValue::Float(
                FiniteF64::new(
                    f64::from(i32::try_from(index).expect("test index fits i32")) / 10.0,
                )
                .expect("finite value"),
            ),
        )
        .expect("valid column");
    }
    row.insert("active", ScalarValue::Bool(index % 2 == 0))
        .expect("valid column");
    row
}

#[test]
fn schema_and_row_validation_cover_type_nullability_and_names() {
    assert!(matches!(
        Schema::new(Vec::new()),
        Err(RelationalError::EmptySchema)
    ));
    assert!(matches!(
        Schema::new(vec![
            Column::new("value", ColumnType::Integer, false).expect("valid column"),
            Column::new("value", ColumnType::String, false).expect("valid column"),
        ]),
        Err(RelationalError::DuplicateColumn(name)) if name == "value"
    ));

    let engine = RelationalEngine::new(MemoryStore::new());
    engine
        .create_table("users", users_schema())
        .expect("create table");

    let mut missing = Row::new();
    missing
        .insert("name", ScalarValue::String("alice".to_owned()))
        .expect("valid column");
    assert!(matches!(
        engine.insert("users", missing),
        Err(RelationalError::MissingOrNullColumn(name)) if name == "role"
    ));

    let mut wrong_type = user(1, "engineer");
    wrong_type
        .insert("age", ScalarValue::String("old".to_owned()))
        .expect("valid column");
    assert!(matches!(
        engine.insert("users", wrong_type),
        Err(RelationalError::TypeMismatch { column, .. }) if column == "age"
    ));

    let mut unknown = user(2, "engineer");
    unknown
        .insert("unknown", ScalarValue::Bool(true))
        .expect("valid identifier");
    assert!(matches!(
        engine.insert("users", unknown),
        Err(RelationalError::UnknownColumn(name)) if name == "unknown"
    ));
}

#[test]
fn conditions_obey_comparison_and_boolean_truth_tables() {
    let engine = RelationalEngine::new(MemoryStore::new());
    engine
        .create_table("users", users_schema())
        .expect("create table");
    engine
        .insert_batch(
            "users",
            vec![user(1, "engineer"), user(2, "analyst"), user(3, "engineer")],
        )
        .expect("insert rows");

    let engineer = Condition::Equal {
        column: "role".to_owned(),
        value: ScalarValue::String("engineer".to_owned()),
    };
    let older_than_21 = Condition::GreaterThan {
        column: "age".to_owned(),
        value: ScalarValue::Int(21),
    };
    assert_eq!(
        engine
            .select(
                "users",
                &Condition::And(vec![engineer.clone(), older_than_21])
            )
            .expect("select succeeds")
            .iter()
            .map(moirai_relational_engine::StoredRow::id)
            .collect::<Vec<_>>(),
        [RowId::new(3)]
    );
    assert_eq!(
        engine
            .select(
                "users",
                &Condition::Or(vec![
                    Condition::Equal {
                        column: "age".to_owned(),
                        value: ScalarValue::Int(21),
                    },
                    Condition::Equal {
                        column: "age".to_owned(),
                        value: ScalarValue::Int(22),
                    },
                ]),
            )
            .expect("select succeeds")
            .len(),
        2
    );
}
