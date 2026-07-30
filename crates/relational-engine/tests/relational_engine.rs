#![allow(missing_docs)]

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use moirai_core_types::{FiniteF64, ScalarValue, TensorData};
use moirai_relational_engine::{
    Column, ColumnType, Condition, RelationalEngine, RelationalError, Row, RowId, Schema,
};
use moirai_tensor_store::{KeyValueStore, MemoryStore, StoreError};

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

#[test]
fn thousand_row_workflow_and_rebuilt_index_match_full_scan() {
    let store = MemoryStore::new();
    let engine = RelationalEngine::new(store.clone());
    engine
        .create_table("users", users_schema())
        .expect("create table");
    let rows = (0..1_000)
        .map(|index| {
            user(
                index,
                if index % 4 == 0 {
                    "engineer"
                } else {
                    "analyst"
                },
            )
        })
        .collect();
    let ids = engine.insert_batch("users", rows).expect("insert rows");
    assert_eq!(ids.first(), Some(&RowId::new(1)));
    assert_eq!(ids.last(), Some(&RowId::new(1_000)));

    let condition = Condition::Equal {
        column: "role".to_owned(),
        value: ScalarValue::String("engineer".to_owned()),
    };
    let full_scan = engine.select("users", &condition).expect("scan succeeds");
    assert_eq!(full_scan.len(), 250);
    engine.create_index("users", "role").expect("create index");
    let indexed = engine.select("users", &condition).expect("indexed select");
    assert_eq!(indexed, full_scan);

    let scan_with_index_present = engine
        .select(
            "users",
            &Condition::And(vec![condition.clone(), Condition::True]),
        )
        .expect("forced full scan");
    assert_eq!(scan_with_index_present, indexed);

    for (key, _) in store
        .scan_prefix("table:users:index:role:")
        .expect("scan index keys")
    {
        store.delete(&key).expect("delete derived index entry");
    }
    assert!(
        engine
            .select("users", &condition)
            .expect("missing index reads empty")
            .is_empty()
    );
    engine
        .rebuild_index("users", "role")
        .expect("rebuild index");
    assert_eq!(
        engine.select("users", &condition).expect("rebuilt select"),
        full_scan
    );

    let mut changes = Row::new();
    changes
        .insert("role", ScalarValue::String("manager".to_owned()))
        .expect("valid column");
    engine
        .update("users", RowId::new(1), changes)
        .expect("update row");
    assert_eq!(
        engine
            .select("users", &condition)
            .expect("select after update")
            .len(),
        249
    );
    engine.delete("users", RowId::new(5)).expect("delete row");
    assert_eq!(
        engine
            .select("users", &condition)
            .expect("select after delete")
            .len(),
        248
    );

    engine.drop_table("users").expect("drop table");
    assert!(
        store
            .scan_prefix("table:users:")
            .expect("scan dropped table")
            .is_empty()
    );
    assert!(matches!(
        engine.schema("users"),
        Err(RelationalError::TableNotFound(_))
    ));
}

#[test]
fn failed_batch_leaves_no_partial_rows_or_consumed_identifiers() {
    let inner = MemoryStore::new();
    let store = InjectedStore::new(inner);
    let engine = RelationalEngine::new(store.clone());
    engine
        .create_table("users", users_schema())
        .expect("create table");
    store.arm(2);
    assert!(matches!(
        engine.insert_batch("users", vec![user(1, "engineer"), user(2, "analyst")]),
        Err(RelationalError::Store(StoreError::LockPoisoned))
    ));
    assert!(
        engine
            .select("users", &Condition::True)
            .expect("scan after rollback")
            .is_empty()
    );

    store.disarm();
    assert_eq!(
        engine
            .insert("users", user(3, "engineer"))
            .expect("next insert succeeds"),
        RowId::new(1)
    );
}

#[test]
fn metadata_recovers_identifiers_and_failed_indexed_updates_are_atomic() {
    let inner = MemoryStore::new();
    let store = InjectedStore::new(inner.clone());
    let engine = RelationalEngine::new(store.clone());
    engine
        .create_table("users", users_schema())
        .expect("create table");
    assert_eq!(
        engine
            .insert("users", user(1, "engineer"))
            .expect("insert first row"),
        RowId::new(1)
    );
    engine.create_index("users", "role").expect("create index");

    store.arm(2);
    let mut changes = Row::new();
    changes
        .insert("role", ScalarValue::String("manager".to_owned()))
        .expect("valid column");
    assert!(matches!(
        engine.update("users", RowId::new(1), changes),
        Err(RelationalError::Store(StoreError::LockPoisoned))
    ));
    store.disarm();
    let engineer = Condition::Equal {
        column: "role".to_owned(),
        value: ScalarValue::String("engineer".to_owned()),
    };
    assert_eq!(
        engine
            .select("users", &engineer)
            .expect("index remains consistent")
            .len(),
        1
    );

    let restarted = RelationalEngine::new(inner);
    assert_eq!(
        restarted
            .insert("users", user(2, "analyst"))
            .expect("allocator recovered from metadata"),
        RowId::new(2)
    );
}

#[derive(Clone)]
struct InjectedStore {
    inner: MemoryStore,
    calls: Arc<AtomicUsize>,
    fail_at: Arc<AtomicUsize>,
}

impl InjectedStore {
    fn new(inner: MemoryStore) -> Self {
        Self {
            inner,
            calls: Arc::new(AtomicUsize::new(0)),
            fail_at: Arc::new(AtomicUsize::new(usize::MAX)),
        }
    }

    fn arm(&self, fail_at: usize) {
        self.calls.store(0, Ordering::SeqCst);
        self.fail_at.store(fail_at, Ordering::SeqCst);
    }

    fn disarm(&self) {
        self.fail_at.store(usize::MAX, Ordering::SeqCst);
        self.calls.store(0, Ordering::SeqCst);
    }

    fn maybe_fail(&self) -> Result<(), StoreError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call == self.fail_at.load(Ordering::SeqCst) {
            Err(StoreError::LockPoisoned)
        } else {
            Ok(())
        }
    }
}

impl KeyValueStore for InjectedStore {
    fn get(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.inner.get(key)
    }

    fn put(&self, key: String, value: TensorData) -> Result<Option<TensorData>, StoreError> {
        self.maybe_fail()?;
        self.inner.put(key, value)
    }

    fn delete(&self, key: &str) -> Result<Option<TensorData>, StoreError> {
        self.maybe_fail()?;
        self.inner.delete(key)
    }

    fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, TensorData)>, StoreError> {
        self.inner.scan_prefix(prefix)
    }
}
