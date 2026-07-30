#![allow(missing_docs)]

use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::{Debug, Display},
};

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_durable_store::{DurabilityLevel, DurableStore};
use moirai_performance_index::{
    HnswConfig, HnswIndex, IndexGeneration, RangeQuery, RelationalRangeIndex,
};
use moirai_relational_engine::{
    Column, ColumnType, Condition, RelationalEngine, Row, RowId, Schema,
};
use moirai_spatial_index::{BoundingBox, Point2, SpatialIndex};
use moirai_store_validator::{ValidationPolicy, open_durable_store_validated, validate_store};
use moirai_tensor_store::KeyValueStore;
use moirai_unified_engine::{EntityKey, Properties, UnifiedEdgeId, UnifiedEngine};
use moirai_vector_engine::{DistanceMetric, Embedding, Metadata, VectorEngine};
use tempfile::TempDir;

const SMOKE_SEED: u64 = 0x5eed_cafe_1024_2048;
const GENERATED_COMMANDS: usize = 48;
const SEED_ENV: &str = "MOIRAI_STATE_MODEL_SEED";
const COMMANDS_ENV: &str = "MOIRAI_STATE_MODEL_COMMANDS";
const TABLE: &str = "records";
const COLLECTION: &str = "vectors";
const MARKER_PREFIX: &str = "state-model/marker/";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    CreateSchema,
    RelationalInsert {
        value: i64,
    },
    RelationalUpdate {
        selector: usize,
        value: i64,
    },
    RelationalDelete {
        selector: usize,
    },
    RelationalQuery {
        threshold: i64,
    },
    CreateVectorCollection,
    VectorUpsert {
        slot: u8,
        values: [i16; 3],
    },
    VectorDelete {
        selector: usize,
    },
    ExactVectorQuery,
    ApproximateVectorQuery,
    EntityCreate {
        slot: u8,
        value: i64,
        x: i64,
        y: i64,
    },
    EntityProperties {
        selector: usize,
        value: i64,
        x: i64,
        y: i64,
    },
    EntityEmbedding {
        selector: usize,
        values: [i16; 3],
    },
    EntityClearEmbedding {
        selector: usize,
    },
    EntityConnect {
        left: usize,
        right: usize,
    },
    EntityDelete {
        selector: usize,
    },
    DerivedRebuildQuery,
    SpatialRebuildQuery,
    TransactionCommit {
        slot: u8,
        value: i64,
    },
    TransactionAbort {
        slot: u8,
        value: i64,
    },
    Snapshot,
    Reopen,
}

#[derive(Debug, Clone, PartialEq)]
struct EntityModel {
    value: i64,
    x: i64,
    y: i64,
    embedding: Option<[f32; 3]>,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Model {
    table_created: bool,
    rows: BTreeMap<RowId, i64>,
    vector_collection_created: bool,
    vectors: BTreeMap<String, [f32; 3]>,
    entities: BTreeMap<String, EntityModel>,
    edges: BTreeMap<UnifiedEdgeId, (String, String)>,
    markers: BTreeMap<String, i64>,
    relational_generation: u64,
    vector_generation: u64,
    unified_generation: u64,
}

struct Harness {
    directory: TempDir,
    store: Option<DurableStore>,
    model: Model,
}

impl Harness {
    fn new() -> Result<Self, String> {
        let directory = tempfile::tempdir().map_err(display_error("create temporary directory"))?;
        let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .map_err(display_error("open durable store"))?;
        Ok(Self {
            directory,
            store: Some(store),
            model: Model::default(),
        })
    }

    fn execute(&mut self, command: &Command) -> Result<(), String> {
        match command {
            Command::CreateSchema => self.create_schema()?,
            Command::RelationalInsert { value } => self.relational_insert(*value)?,
            Command::RelationalUpdate { selector, value } => {
                self.relational_update(*selector, *value)?;
            }
            Command::RelationalDelete { selector } => self.relational_delete(*selector)?,
            Command::RelationalQuery { threshold } => self.relational_query(*threshold)?,
            Command::CreateVectorCollection => self.create_vector_collection()?,
            Command::VectorUpsert { slot, values } => self.vector_upsert(*slot, *values)?,
            Command::VectorDelete { selector } => self.vector_delete(*selector)?,
            Command::ExactVectorQuery => self.exact_vector_query()?,
            Command::ApproximateVectorQuery => self.approximate_vector_query()?,
            Command::EntityCreate { slot, value, x, y } => {
                self.entity_create(*slot, *value, *x, *y)?;
            }
            Command::EntityProperties {
                selector,
                value,
                x,
                y,
            } => self.entity_properties(*selector, *value, *x, *y)?,
            Command::EntityEmbedding { selector, values } => {
                self.entity_embedding(*selector, *values)?;
            }
            Command::EntityClearEmbedding { selector } => {
                self.entity_clear_embedding(*selector)?;
            }
            Command::EntityConnect { left, right } => self.entity_connect(*left, *right)?,
            Command::EntityDelete { selector } => self.entity_delete(*selector)?,
            Command::DerivedRebuildQuery => self.derived_rebuild_query()?,
            Command::SpatialRebuildQuery => self.spatial_rebuild_query()?,
            Command::TransactionCommit { slot, value } => {
                self.transaction_commit(*slot, *value)?;
            }
            Command::TransactionAbort { slot, value } => self.transaction_abort(*slot, *value)?,
            Command::Snapshot => self.snapshot()?,
            Command::Reopen => self.reopen()?,
        }
        self.validate_and_compare()
    }

    fn store(&self) -> Result<DurableStore, String> {
        self.store
            .clone()
            .ok_or_else(|| "durable store is closed".to_owned())
    }

    fn create_schema(&mut self) -> Result<(), String> {
        if self.model.table_created {
            return Ok(());
        }
        let schema = Schema::new(vec![
            Column::new("value", ColumnType::Integer, false)
                .map_err(display_error("create value column"))?,
            Column::new("active", ColumnType::Bool, false)
                .map_err(display_error("create active column"))?,
        ])
        .map_err(display_error("create schema"))?;
        RelationalEngine::new(self.store()?)
            .create_table(TABLE, schema)
            .map_err(display_error("create table"))?;
        self.model.table_created = true;
        self.bump_relational_generation();
        Ok(())
    }

    fn relational_insert(&mut self, value: i64) -> Result<(), String> {
        if !self.model.table_created {
            return Ok(());
        }
        let id = RelationalEngine::new(self.store()?)
            .insert(TABLE, relational_row(value)?)
            .map_err(display_error("insert relational row"))?;
        self.model.rows.insert(id, value);
        self.bump_relational_generation();
        Ok(())
    }

    fn relational_update(&mut self, selector: usize, value: i64) -> Result<(), String> {
        let Some(id) = select_key(self.model.rows.keys(), selector).copied() else {
            return Ok(());
        };
        let mut changes = Row::new();
        changes
            .insert("value", ScalarValue::Int(value))
            .map_err(display_error("build relational update"))?;
        RelationalEngine::new(self.store()?)
            .update(TABLE, id, changes)
            .map_err(display_error("update relational row"))?;
        self.model.rows.insert(id, value);
        self.bump_relational_generation();
        Ok(())
    }

    fn relational_delete(&mut self, selector: usize) -> Result<(), String> {
        let Some(id) = select_key(self.model.rows.keys(), selector).copied() else {
            return Ok(());
        };
        let deleted = RelationalEngine::new(self.store()?)
            .delete(TABLE, id)
            .map_err(display_error("delete relational row"))?;
        ensure(deleted.is_some(), "relational delete returned no row")?;
        self.model.rows.remove(&id);
        self.bump_relational_generation();
        Ok(())
    }

    fn relational_query(&self, threshold: i64) -> Result<(), String> {
        if !self.model.table_created {
            return Ok(());
        }
        let condition = Condition::GreaterThanOrEqual {
            column: "value".to_owned(),
            value: ScalarValue::Int(threshold),
        };
        let actual = RelationalEngine::new(self.store()?)
            .select(TABLE, &condition)
            .map_err(display_error("query relational rows"))?
            .into_iter()
            .map(|stored| stored.id())
            .collect::<Vec<_>>();
        let expected = self
            .model
            .rows
            .iter()
            .filter_map(|(id, value)| (*value >= threshold).then_some(*id))
            .collect::<Vec<_>>();
        ensure_equal(&actual, &expected, "relational query results")
    }

    fn create_vector_collection(&mut self) -> Result<(), String> {
        if self.model.vector_collection_created {
            return Ok(());
        }
        VectorEngine::new(self.store()?)
            .create_collection(COLLECTION, 3, DistanceMetric::DotProduct)
            .map_err(display_error("create vector collection"))?;
        self.model.vector_collection_created = true;
        self.bump_vector_generation();
        Ok(())
    }

    fn vector_upsert(&mut self, slot: u8, values: [i16; 3]) -> Result<(), String> {
        if !self.model.vector_collection_created {
            return Ok(());
        }
        let key = format!("vector-{slot:02}");
        let values = embedding_values(values);
        VectorEngine::new(self.store()?)
            .upsert(COLLECTION, &key, embedding(values)?, Metadata::new())
            .map_err(display_error("upsert vector"))?;
        self.model.vectors.insert(key, values);
        self.bump_vector_generation();
        Ok(())
    }

    fn vector_delete(&mut self, selector: usize) -> Result<(), String> {
        let Some(key) = select_key(self.model.vectors.keys(), selector).cloned() else {
            return Ok(());
        };
        let deleted = VectorEngine::new(self.store()?)
            .delete(COLLECTION, &key)
            .map_err(display_error("delete vector"))?;
        ensure(deleted.is_some(), "vector delete returned no item")?;
        self.model.vectors.remove(&key);
        self.bump_vector_generation();
        Ok(())
    }

    fn exact_vector_query(&self) -> Result<(), String> {
        if !self.model.vector_collection_created {
            return Ok(());
        }
        let query_values = [1.0_f32, 0.5, -0.25];
        let actual = VectorEngine::new(self.store()?)
            .search(COLLECTION, &embedding(query_values)?, 4, None)
            .map_err(display_error("run exact vector query"))?
            .into_iter()
            .map(|result| result.key().to_owned())
            .collect::<Vec<_>>();
        let expected = exact_vector_keys(&self.model.vectors, query_values, 4);
        ensure_equal(&actual, &expected, "exact vector query results")
    }

    fn approximate_vector_query(&self) -> Result<(), String> {
        if !self.model.vector_collection_created {
            return Ok(());
        }
        let engine = VectorEngine::new(self.store()?);
        let generation = IndexGeneration::new(self.model.vector_generation);
        let index = HnswIndex::rebuild(&engine, COLLECTION, generation, HnswConfig::default())
            .map_err(display_error("rebuild approximate vector index"))?;
        let outcome = index
            .search_with_stats(
                &embedding([1.0, 0.5, -0.25])?,
                4,
                self.model.vectors.len().max(8),
            )
            .map_err(display_error("run approximate vector query"))?;
        let mut seen = BTreeSet::new();
        for result in &outcome.results {
            ensure(
                self.model.vectors.contains_key(&result.key),
                "approximate query returned an unknown key",
            )?;
            ensure(
                seen.insert(&result.key),
                "approximate query returned a duplicate",
            )?;
            ensure(
                result.score.is_finite(),
                "approximate query returned a non-finite score",
            )?;
        }
        ensure(
            outcome.results.len() <= 4 && outcome.visited <= self.model.vectors.len(),
            "approximate query exceeded its bounds",
        )?;
        let report = index
            .check_invariants(&engine, generation)
            .map_err(display_error("check approximate vector index"))?;
        ensure(report.is_valid(), "approximate vector index diverged")
    }

    fn entity_create(&mut self, slot: u8, value: i64, x: i64, y: i64) -> Result<(), String> {
        let key = format!("item:{slot:02}");
        if self.model.entities.contains_key(&key) {
            return Ok(());
        }
        let entity_key = EntityKey::new(&key).map_err(display_error("create entity key"))?;
        UnifiedEngine::new(self.store()?)
            .create(entity_key, "item", properties(value, x, y), None, None)
            .map_err(display_error("create entity"))?;
        self.model.entities.insert(
            key,
            EntityModel {
                value,
                x,
                y,
                embedding: None,
            },
        );
        self.bump_unified_generation();
        Ok(())
    }

    fn entity_properties(
        &mut self,
        selector: usize,
        value: i64,
        x: i64,
        y: i64,
    ) -> Result<(), String> {
        let Some(key) = select_key(self.model.entities.keys(), selector).cloned() else {
            return Ok(());
        };
        let entity_key = EntityKey::new(&key).map_err(display_error("create entity key"))?;
        UnifiedEngine::new(self.store()?)
            .update_properties(&entity_key, properties(value, x, y))
            .map_err(display_error("update entity properties"))?;
        let entity = self
            .model
            .entities
            .get_mut(&key)
            .ok_or_else(|| "selected entity disappeared from model".to_owned())?;
        entity.value = value;
        entity.x = x;
        entity.y = y;
        self.bump_unified_generation();
        Ok(())
    }

    fn entity_embedding(&mut self, selector: usize, values: [i16; 3]) -> Result<(), String> {
        let Some(key) = select_key(self.model.entities.keys(), selector).cloned() else {
            return Ok(());
        };
        let values = embedding_values(values);
        let entity_key = EntityKey::new(&key).map_err(display_error("create entity key"))?;
        UnifiedEngine::new(self.store()?)
            .set_embedding(&entity_key, embedding(values)?)
            .map_err(display_error("set entity embedding"))?;
        self.model
            .entities
            .get_mut(&key)
            .ok_or_else(|| "selected entity disappeared from model".to_owned())?
            .embedding = Some(values);
        self.bump_unified_generation();
        Ok(())
    }

    fn entity_clear_embedding(&mut self, selector: usize) -> Result<(), String> {
        let Some(key) = select_key(self.model.entities.keys(), selector).cloned() else {
            return Ok(());
        };
        let entity_key = EntityKey::new(&key).map_err(display_error("create entity key"))?;
        UnifiedEngine::new(self.store()?)
            .clear_embedding(&entity_key)
            .map_err(display_error("clear entity embedding"))?;
        self.model
            .entities
            .get_mut(&key)
            .ok_or_else(|| "selected entity disappeared from model".to_owned())?
            .embedding = None;
        self.bump_unified_generation();
        Ok(())
    }

    fn entity_connect(&mut self, left: usize, right: usize) -> Result<(), String> {
        if self.model.entities.len() < 2 {
            return Ok(());
        }
        let from = select_key(self.model.entities.keys(), left)
            .cloned()
            .ok_or_else(|| "missing source entity".to_owned())?;
        let mut to = select_key(self.model.entities.keys(), right)
            .cloned()
            .ok_or_else(|| "missing target entity".to_owned())?;
        if from == to {
            to = select_key(self.model.entities.keys(), right.saturating_add(1))
                .cloned()
                .ok_or_else(|| "missing alternate target entity".to_owned())?;
        }
        let from_key = EntityKey::new(&from).map_err(display_error("create source key"))?;
        let to_key = EntityKey::new(&to).map_err(display_error("create target key"))?;
        let edge = UnifiedEngine::new(self.store()?)
            .connect(&from_key, &to_key, "linked", true)
            .map_err(display_error("connect entities"))?;
        self.model.edges.insert(edge.id(), (from, to));
        self.bump_unified_generation();
        Ok(())
    }

    fn entity_delete(&mut self, selector: usize) -> Result<(), String> {
        let Some(key) = select_key(self.model.entities.keys(), selector).cloned() else {
            return Ok(());
        };
        let entity_key = EntityKey::new(&key).map_err(display_error("create entity key"))?;
        let deleted = UnifiedEngine::new(self.store()?)
            .delete(&entity_key)
            .map_err(display_error("delete entity"))?;
        ensure(deleted, "entity delete returned false")?;
        self.model.entities.remove(&key);
        self.model
            .edges
            .retain(|_, (from, to)| from != &key && to != &key);
        self.bump_unified_generation();
        Ok(())
    }

    fn derived_rebuild_query(&self) -> Result<(), String> {
        if !self.model.table_created {
            return Ok(());
        }
        let engine = RelationalEngine::new(self.store()?);
        let generation = IndexGeneration::new(self.model.relational_generation);
        let index = RelationalRangeIndex::rebuild(&engine, TABLE, "value", generation)
            .map_err(display_error("rebuild relational range index"))?;
        let query = RangeQuery {
            lower: Some((ScalarValue::Int(-3), true)),
            upper: Some((ScalarValue::Int(3), true)),
        };
        let actual = index
            .search(&query)
            .map_err(display_error("query relational range index"))?;
        let mut expected = self
            .model
            .rows
            .iter()
            .filter(|(_, value)| (-3..=3).contains(*value))
            .map(|(id, value)| (*value, *id))
            .collect::<Vec<_>>();
        expected.sort_unstable();
        let expected = expected.into_iter().map(|(_, id)| id).collect::<Vec<_>>();
        ensure_equal(&actual, &expected, "relational range-index results")?;
        let report = index
            .check_invariants(&engine, generation)
            .map_err(display_error("check relational range index"))?;
        ensure(report.is_valid(), "relational range index diverged")
    }

    fn spatial_rebuild_query(&self) -> Result<(), String> {
        let engine = UnifiedEngine::new(self.store()?);
        let mut index =
            SpatialIndex::new("x", "y").map_err(display_error("create spatial index"))?;
        index
            .rebuild(&engine, self.model.unified_generation)
            .map_err(display_error("rebuild spatial index"))?;
        let bounds = BoundingBox::new(-4.0, -4.0, 4.0, 4.0)
            .map_err(display_error("create spatial bounds"))?;
        let actual = index
            .within(bounds)
            .into_iter()
            .map(|(key, _)| key.as_str().to_owned())
            .collect::<Vec<_>>();
        let expected = self
            .model
            .entities
            .iter()
            .filter(|(_, entity)| (-4..=4).contains(&entity.x) && (-4..=4).contains(&entity.y))
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>();
        ensure_equal(&actual, &expected, "spatial bounds results")?;
        let nearest = index.nearest(
            Point2::new(0.0, 0.0).map_err(display_error("create spatial query point"))?,
            3,
        );
        let actual_nearest = nearest
            .iter()
            .map(|item| item.key().as_str().to_owned())
            .collect::<Vec<_>>();
        let mut expected_nearest = self
            .model
            .entities
            .iter()
            .map(|(key, entity)| {
                let x = f64::from(i32::try_from(entity.x).expect("generated x fits in i32"));
                let y = f64::from(i32::try_from(entity.y).expect("generated y fits in i32"));
                (key.clone(), x.hypot(y))
            })
            .collect::<Vec<_>>();
        expected_nearest.sort_by(|left, right| {
            left.1
                .total_cmp(&right.1)
                .then_with(|| left.0.cmp(&right.0))
        });
        expected_nearest.truncate(3);
        let expected_nearest = expected_nearest
            .into_iter()
            .map(|(key, _)| key)
            .collect::<Vec<_>>();
        ensure_equal(
            &actual_nearest,
            &expected_nearest,
            "spatial nearest results",
        )?;
        let report = index
            .check_invariants(&engine, self.model.unified_generation)
            .map_err(display_error("check spatial index"))?;
        ensure(report.is_valid(), "spatial index diverged")
    }

    fn transaction_commit(&mut self, slot: u8, value: i64) -> Result<(), String> {
        let key = format!("{MARKER_PREFIX}{slot:02}");
        let mut transaction = self
            .store()?
            .begin()
            .map_err(display_error("begin committed transaction"))?;
        transaction
            .put(key.clone(), marker_data(value)?)
            .map_err(display_error("stage committed marker"))?;
        transaction
            .commit()
            .map_err(display_error("commit marker transaction"))?;
        self.model.markers.insert(key, value);
        Ok(())
    }

    fn transaction_abort(&self, slot: u8, value: i64) -> Result<(), String> {
        let key = format!("{MARKER_PREFIX}aborted-{slot:02}");
        let mut transaction = self
            .store()?
            .begin()
            .map_err(display_error("begin aborted transaction"))?;
        transaction
            .put(key, marker_data(value)?)
            .map_err(display_error("stage aborted marker"))?;
        transaction.abort();
        Ok(())
    }

    fn snapshot(&self) -> Result<(), String> {
        self.store()?
            .create_snapshot()
            .map_err(display_error("create durable snapshot"))?;
        Ok(())
    }

    fn reopen(&mut self) -> Result<(), String> {
        drop(self.store.take());
        let (store, _) = open_durable_store_validated(
            self.directory.path(),
            DurabilityLevel::Sync,
            &ValidationPolicy::all(),
        )
        .map_err(display_error("reopen and recover durable store"))?;
        self.store = Some(store);
        Ok(())
    }

    fn validate_and_compare(&self) -> Result<(), String> {
        let store = self.store()?;
        validate_store(&store, &ValidationPolicy::all())
            .map_err(display_error("validate whole store"))?;
        compare_model(&store, &self.model)
    }

    fn bump_relational_generation(&mut self) {
        self.model.relational_generation = self.model.relational_generation.saturating_add(1);
    }

    fn bump_vector_generation(&mut self) {
        self.model.vector_generation = self.model.vector_generation.saturating_add(1);
    }

    fn bump_unified_generation(&mut self) {
        self.model.unified_generation = self.model.unified_generation.saturating_add(1);
    }
}

fn compare_model(store: &DurableStore, model: &Model) -> Result<(), String> {
    compare_relational(store, model)?;
    compare_vectors(store, model)?;
    compare_entities(store, model)?;
    compare_markers(store, model)
}

fn compare_relational(store: &DurableStore, model: &Model) -> Result<(), String> {
    let engine = RelationalEngine::new(store.clone());
    let tables = engine
        .list_tables()
        .map_err(display_error("list relational tables"))?;
    let expected_tables = if model.table_created {
        vec![TABLE.to_owned()]
    } else {
        Vec::new()
    };
    ensure_equal(&tables, &expected_tables, "relational table list")?;
    if !model.table_created {
        return Ok(());
    }
    let actual = engine
        .select(TABLE, &Condition::True)
        .map_err(display_error("scan relational model"))?
        .into_iter()
        .map(|stored| {
            let value = stored
                .row()
                .get("value")
                .and_then(scalar_int)
                .ok_or_else(|| "relational row has no integer value".to_owned())?;
            ensure_equal(
                &stored.row().get("active"),
                &Some(&ScalarValue::Bool(true)),
                "relational active flag",
            )?;
            Ok((stored.id(), value))
        })
        .collect::<Result<BTreeMap<_, _>, String>>()?;
    ensure_equal(&actual, &model.rows, "relational authoritative model")
}

fn compare_vectors(store: &DurableStore, model: &Model) -> Result<(), String> {
    let engine = VectorEngine::new(store.clone());
    let collections = engine
        .list_collections()
        .map_err(display_error("list vector collections"))?;
    if !model.vector_collection_created {
        return ensure(collections.is_empty(), "unexpected vector collection");
    }
    ensure_equal(&collections.len(), &1, "vector collection count")?;
    ensure_equal(collections[0].name(), COLLECTION, "vector collection name")?;
    let actual_items = engine
        .items(COLLECTION)
        .map_err(display_error("list vector items"))?
        .into_iter()
        .map(|item| {
            ensure(item.metadata().is_empty(), "vector item metadata diverged")?;
            Ok((item.key().to_owned(), item.embedding().clone()))
        })
        .collect::<Result<BTreeMap<_, _>, String>>()?;
    let expected_items = model
        .vectors
        .iter()
        .map(|(key, values)| Ok((key.clone(), embedding(*values)?)))
        .collect::<Result<BTreeMap<_, _>, String>>()?;
    ensure_equal(&actual_items, &expected_items, "vector item model")?;
    let query = [1.0_f32, 0.5, -0.25];
    let actual = engine
        .search(COLLECTION, &embedding(query)?, model.vectors.len(), None)
        .map_err(display_error("compare exact vector model"))?
        .into_iter()
        .map(|result| result.key().to_owned())
        .collect::<Vec<_>>();
    ensure_equal(
        &actual,
        &exact_vector_keys(&model.vectors, query, model.vectors.len()),
        "vector ranking model",
    )
}

fn compare_entities(store: &DurableStore, model: &Model) -> Result<(), String> {
    let engine = UnifiedEngine::new(store.clone());
    let entities = engine
        .entities()
        .map_err(display_error("list unified entities"))?;
    let actual_keys = entities
        .iter()
        .map(|entity| entity.key().as_str().to_owned())
        .collect::<Vec<_>>();
    let expected_keys = model.entities.keys().cloned().collect::<Vec<_>>();
    ensure_equal(&actual_keys, &expected_keys, "unified entity keys")?;
    for entity in entities {
        let expected = model
            .entities
            .get(entity.key().as_str())
            .ok_or_else(|| "unified entity is absent from model".to_owned())?;
        ensure_equal(entity.label(), "item", "unified entity label")?;
        ensure_equal(
            entity.properties(),
            &properties(expected.value, expected.x, expected.y),
            "unified entity properties",
        )?;
        let expected_embedding = expected.embedding.map(embedding).transpose()?;
        ensure_equal(
            &entity.embedding(),
            &expected_embedding.as_ref(),
            "unified entity embedding",
        )?;
    }
    let report = engine
        .audit_invariants()
        .map_err(display_error("audit unified state"))?;
    ensure_equal(
        &report.entities(),
        &model.entities.len(),
        "unified entity count",
    )?;
    ensure_equal(&report.edges(), &model.edges.len(), "unified edge count")?;
    for (id, (from, to)) in &model.edges {
        let edge = engine
            .edge(*id)
            .map_err(display_error("read unified edge"))?
            .ok_or_else(|| "modeled edge is missing".to_owned())?;
        ensure_equal(edge.from().as_str(), from, "unified edge source")?;
        ensure_equal(edge.to().as_str(), to, "unified edge target")?;
        ensure_equal(edge.label(), "linked", "unified edge label")?;
        ensure(edge.is_directed(), "unified edge direction diverged")?;
    }
    Ok(())
}

fn compare_markers(store: &DurableStore, model: &Model) -> Result<(), String> {
    let actual = store
        .scan_prefix(MARKER_PREFIX)
        .map_err(display_error("scan durable markers"))?
        .into_iter()
        .map(|(key, data)| {
            let value = data
                .get("value")
                .and_then(tensor_int)
                .ok_or_else(|| "durable marker has no integer value".to_owned())?;
            Ok((key, value))
        })
        .collect::<Result<BTreeMap<_, _>, String>>()?;
    ensure_equal(&actual, &model.markers, "durable marker model")
}

fn mandatory_commands() -> Vec<Command> {
    vec![
        Command::CreateSchema,
        Command::RelationalInsert { value: 1 },
        Command::RelationalInsert { value: -2 },
        Command::RelationalUpdate {
            selector: 0,
            value: 3,
        },
        Command::RelationalQuery { threshold: 0 },
        Command::DerivedRebuildQuery,
        Command::RelationalDelete { selector: 1 },
        Command::CreateVectorCollection,
        Command::VectorUpsert {
            slot: 0,
            values: [3, 1, 0],
        },
        Command::VectorUpsert {
            slot: 1,
            values: [0, 2, 1],
        },
        Command::ExactVectorQuery,
        Command::ApproximateVectorQuery,
        Command::EntityCreate {
            slot: 0,
            value: 10,
            x: 1,
            y: 2,
        },
        Command::EntityCreate {
            slot: 1,
            value: 20,
            x: -2,
            y: 3,
        },
        Command::EntityProperties {
            selector: 0,
            value: 11,
            x: 2,
            y: 2,
        },
        Command::EntityEmbedding {
            selector: 0,
            values: [1, 2, 3],
        },
        Command::EntityConnect { left: 0, right: 1 },
        Command::SpatialRebuildQuery,
        Command::EntityClearEmbedding { selector: 0 },
        Command::EntityEmbedding {
            selector: 0,
            values: [2, 1, 3],
        },
        Command::EntityDelete { selector: 1 },
        Command::TransactionCommit { slot: 0, value: 7 },
        Command::TransactionAbort { slot: 1, value: 9 },
        Command::Snapshot,
        Command::Reopen,
    ]
}

fn generated_trace(seed: u64, count: usize) -> Vec<Command> {
    let mut commands = mandatory_commands();
    let mut generator = Generator::new(seed);
    commands.extend((0..count).map(|_| generator.command()));
    commands
}

struct Generator {
    state: u64,
}

impl Generator {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next(&mut self) -> u64 {
        self.state = self
            .state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.state
    }

    fn bounded(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn signed(&mut self) -> i64 {
        i64::try_from(self.bounded(21)).expect("bounded value fits in i64") - 10
    }

    fn selector(&mut self) -> usize {
        usize::try_from(self.bounded(16)).expect("bounded value fits in usize")
    }

    fn slot(&mut self) -> u8 {
        u8::try_from(self.bounded(8)).expect("bounded value fits in u8")
    }

    fn values(&mut self) -> [i16; 3] {
        [
            i16::try_from(self.signed()).expect("generated value fits in i16"),
            i16::try_from(self.signed()).expect("generated value fits in i16"),
            i16::try_from(self.signed()).expect("generated value fits in i16"),
        ]
    }

    fn command(&mut self) -> Command {
        match self.bounded(20) {
            0 => Command::RelationalInsert {
                value: self.signed(),
            },
            1 => Command::RelationalUpdate {
                selector: self.selector(),
                value: self.signed(),
            },
            2 => Command::RelationalDelete {
                selector: self.selector(),
            },
            3 => Command::RelationalQuery {
                threshold: self.signed(),
            },
            4 => Command::VectorUpsert {
                slot: self.slot(),
                values: self.values(),
            },
            5 => Command::VectorDelete {
                selector: self.selector(),
            },
            6 => Command::ExactVectorQuery,
            7 => Command::ApproximateVectorQuery,
            8 => Command::EntityCreate {
                slot: self.slot(),
                value: self.signed(),
                x: self.signed(),
                y: self.signed(),
            },
            9 => Command::EntityProperties {
                selector: self.selector(),
                value: self.signed(),
                x: self.signed(),
                y: self.signed(),
            },
            10 => Command::EntityEmbedding {
                selector: self.selector(),
                values: self.values(),
            },
            11 => Command::EntityClearEmbedding {
                selector: self.selector(),
            },
            12 => Command::EntityConnect {
                left: self.selector(),
                right: self.selector(),
            },
            13 => Command::EntityDelete {
                selector: self.selector(),
            },
            14 => Command::DerivedRebuildQuery,
            15 => Command::SpatialRebuildQuery,
            16 => Command::TransactionCommit {
                slot: self.slot(),
                value: self.signed(),
            },
            17 => Command::TransactionAbort {
                slot: self.slot(),
                value: self.signed(),
            },
            18 => Command::Snapshot,
            _ => Command::Reopen,
        }
    }
}

fn run_trace(commands: &[Command]) -> Result<(), String> {
    let mut harness = Harness::new()?;
    for (step, command) in commands.iter().enumerate() {
        harness
            .execute(command)
            .map_err(|error| format!("step {step} {command:?}: {error}"))?;
    }
    Ok(())
}

fn relational_row(value: i64) -> Result<Row, String> {
    let mut row = Row::new();
    row.insert("value", ScalarValue::Int(value))
        .map_err(display_error("build relational value"))?;
    row.insert("active", ScalarValue::Bool(true))
        .map_err(display_error("build relational active flag"))?;
    Ok(row)
}

fn properties(value: i64, x: i64, y: i64) -> Properties {
    BTreeMap::from([
        ("value".to_owned(), ScalarValue::Int(value)),
        ("x".to_owned(), ScalarValue::Int(x)),
        ("y".to_owned(), ScalarValue::Int(y)),
    ])
}

fn marker_data(value: i64) -> Result<TensorData, String> {
    let mut data = TensorData::new();
    data.insert("value", TensorValue::Scalar(ScalarValue::Int(value)))
        .map_err(display_error("build durable marker"))?;
    Ok(data)
}

fn embedding_values(values: [i16; 3]) -> [f32; 3] {
    values.map(f32::from)
}

fn embedding(values: [f32; 3]) -> Result<Embedding, String> {
    Embedding::from_dense_auto(values.to_vec()).map_err(display_error("build embedding"))
}

fn exact_vector_keys(
    vectors: &BTreeMap<String, [f32; 3]>,
    query: [f32; 3],
    limit: usize,
) -> Vec<String> {
    let mut ranked = vectors
        .iter()
        .map(|(key, values)| {
            let score = values
                .iter()
                .zip(query)
                .map(|(left, right)| f64::from(*left) * f64::from(right))
                .sum::<f64>();
            (key.clone(), score)
        })
        .collect::<Vec<_>>();
    ranked.sort_by(|left, right| {
        right
            .1
            .total_cmp(&left.1)
            .then_with(|| left.0.cmp(&right.0))
    });
    ranked.truncate(limit);
    ranked.into_iter().map(|(key, _)| key).collect()
}

fn select_key<'a, T>(keys: impl ExactSizeIterator<Item = &'a T>, selector: usize) -> Option<&'a T>
where
    T: 'a,
{
    let len = keys.len();
    (len != 0)
        .then(|| selector % len)
        .and_then(|position| keys.into_iter().nth(position))
}

fn scalar_int(value: &ScalarValue) -> Option<i64> {
    if let ScalarValue::Int(value) = value {
        Some(*value)
    } else {
        None
    }
}

fn tensor_int(value: &TensorValue) -> Option<i64> {
    if let TensorValue::Scalar(value) = value {
        scalar_int(value)
    } else {
        None
    }
}

fn display_error<E: Display>(context: &'static str) -> impl FnOnce(E) -> String {
    move |error| format!("{context}: {error}")
}

fn ensure(condition: bool, message: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(message.to_owned())
    }
}

fn ensure_equal<A, B>(actual: &A, expected: &B, context: &str) -> Result<(), String>
where
    A: PartialEq<B> + Debug + ?Sized,
    B: Debug + ?Sized,
{
    if actual == expected {
        Ok(())
    } else {
        Err(format!(
            "{context} diverged: actual={actual:?}, expected={expected:?}"
        ))
    }
}

fn configured_seed() -> Result<u64, String> {
    match env::var(SEED_ENV) {
        Ok(value) => value
            .parse()
            .map_err(|error| format!("invalid {SEED_ENV} value `{value}`: {error}")),
        Err(env::VarError::NotPresent) => Ok(SMOKE_SEED),
        Err(error) => Err(format!("cannot read {SEED_ENV}: {error}")),
    }
}

fn configured_command_count() -> Result<usize, String> {
    match env::var(COMMANDS_ENV) {
        Ok(value) => {
            let count = value
                .parse::<usize>()
                .map_err(|error| format!("invalid {COMMANDS_ENV} value `{value}`: {error}"))?;
            if count == 0 {
                Err(format!("{COMMANDS_ENV} must be greater than zero"))
            } else {
                Ok(count)
            }
        }
        Err(env::VarError::NotPresent) => Ok(GENERATED_COMMANDS),
        Err(error) => Err(format!("cannot read {COMMANDS_ENV}: {error}")),
    }
}

#[test]
fn fixed_seed_command_trace_matches_authoritative_model() {
    let seed = configured_seed().expect("valid state-model seed configuration");
    let count = configured_command_count().expect("valid state-model command configuration");
    let commands = generated_trace(seed, count);
    if let Err(error) = run_trace(&commands) {
        panic!(
            "state-model failure\nseed={seed}\ncount={count}\ncommands={commands:#?}\nerror={error}"
        );
    }
}

#[test]
fn oracle_rejects_deliberately_incorrect_model_value() {
    let mut harness = Harness::new().expect("create state-model harness");
    harness
        .execute(&Command::CreateSchema)
        .expect("create relational schema");
    harness
        .execute(&Command::RelationalInsert { value: 41 })
        .expect("insert relational row");

    let mut incorrect = harness.model.clone();
    let modeled_value = incorrect
        .rows
        .values_mut()
        .next()
        .expect("inserted row is present in model");
    *modeled_value = 42;
    let error = compare_model(&harness.store().expect("open durable store"), &incorrect)
        .expect_err("oracle must reject an incorrect model value");

    assert!(error.contains("relational authoritative model"));
}
