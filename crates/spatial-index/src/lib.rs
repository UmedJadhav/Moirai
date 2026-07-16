//! Deterministic spatial indexing over authoritative unified entities.

use std::{cmp::Ordering, collections::BTreeMap};

use moirai_core_types::{FiniteF64, ScalarValue};
use moirai_tensor_store::KeyValueStore;
use moirai_unified_engine::{Entity, EntityKey, UnifiedEngine, UnifiedError};
use thiserror::Error;

/// Maximum number of points in one spatial index.
pub const MAX_SPATIAL_POINTS: usize = 250_000;

/// Maximum number of point and bounding-box geometries in one spatial index.
pub const MAX_SPATIAL_GEOMETRIES: usize = MAX_SPATIAL_POINTS;

/// Stable categories reported when a spatial index diverges from its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpatialInvariantCode {
    /// The index was built from a different source generation.
    GenerationMismatch,
    /// A source point is absent from the index.
    MissingPoint,
    /// An indexed point has no source entity with complete coordinates.
    UnexpectedPoint,
    /// An indexed point differs from its source entity coordinates.
    PointMismatch,
    /// An entity key occurs more than once in the index.
    DuplicatePoint,
    /// A source bounding box is absent from the index.
    MissingBounds,
    /// An indexed bounding box has no matching source geometry.
    UnexpectedBounds,
    /// An indexed bounding box differs from its source entity coordinates.
    BoundsMismatch,
    /// An entity key occurs more than once in the bounding-box index.
    DuplicateBounds,
}

/// Structured context for one spatial-index invariant violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpatialInvariantViolation {
    code: SpatialInvariantCode,
    identifier: String,
    message: String,
}

impl SpatialInvariantViolation {
    fn new(
        code: SpatialInvariantCode,
        identifier: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            identifier: identifier.into(),
            message: message.into(),
        }
    }

    /// Returns the stable machine-readable invariant code.
    #[must_use]
    pub const fn code(&self) -> SpatialInvariantCode {
        self.code
    }

    /// Returns a safe entity key or logical index identifier.
    #[must_use]
    pub fn identifier(&self) -> &str {
        &self.identifier
    }

    /// Returns the diagnostic message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Deterministic result of checking a spatial index against its source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpatialInvariantReport {
    checked_points: usize,
    violations: Vec<SpatialInvariantViolation>,
}

impl SpatialInvariantReport {
    /// Reports whether all checked invariants hold.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.violations.is_empty()
    }

    /// Returns the number of point and box geometries checked in the existing index.
    #[must_use]
    pub const fn checked_points(&self) -> usize {
        self.checked_points
    }

    /// Returns the number of point and box geometries checked in the existing index.
    #[must_use]
    pub const fn checked_geometries(&self) -> usize {
        self.checked_points
    }

    /// Returns violations in stable check order.
    #[must_use]
    pub fn violations(&self) -> &[SpatialInvariantViolation] {
        &self.violations
    }
}

/// A finite point in a two-dimensional Cartesian coordinate system.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point2 {
    x: FiniteF64,
    y: FiniteF64,
}

impl Point2 {
    /// Creates a point from finite coordinates.
    ///
    /// # Errors
    ///
    /// Returns an error when either coordinate is not finite.
    pub fn new(x: f64, y: f64) -> Result<Self, SpatialError> {
        Ok(Self {
            x: FiniteF64::new(x).map_err(|_| SpatialError::NonFiniteCoordinate)?,
            y: FiniteF64::new(y).map_err(|_| SpatialError::NonFiniteCoordinate)?,
        })
    }

    /// Returns the horizontal coordinate.
    #[must_use]
    pub const fn x(self) -> f64 {
        self.x.get()
    }

    /// Returns the vertical coordinate.
    #[must_use]
    pub const fn y(self) -> f64 {
        self.y.get()
    }

    fn distance(self, other: Self) -> f64 {
        (self.x() - other.x()).hypot(self.y() - other.y())
    }
}

/// An inclusive, axis-aligned query rectangle.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BoundingBox {
    minimum: Point2,
    maximum: Point2,
}

impl BoundingBox {
    /// Creates a box whose minimum coordinates do not exceed its maximums.
    ///
    /// # Errors
    ///
    /// Returns an error for inverted or non-finite bounds.
    pub fn new(min_x: f64, min_y: f64, max_x: f64, max_y: f64) -> Result<Self, SpatialError> {
        let minimum = Point2::new(min_x, min_y)?;
        let maximum = Point2::new(max_x, max_y)?;
        if minimum.x() > maximum.x() || minimum.y() > maximum.y() {
            return Err(SpatialError::InvertedBounds);
        }
        Ok(Self { minimum, maximum })
    }

    /// Reports whether the point lies on or inside the rectangle.
    #[must_use]
    pub fn contains(self, point: Point2) -> bool {
        point.x() >= self.minimum.x()
            && point.x() <= self.maximum.x()
            && point.y() >= self.minimum.y()
            && point.y() <= self.maximum.y()
    }

    /// Returns the lower-left corner.
    #[must_use]
    pub const fn minimum(self) -> Point2 {
        self.minimum
    }

    /// Returns the upper-right corner.
    #[must_use]
    pub const fn maximum(self) -> Point2 {
        self.maximum
    }

    /// Reports whether two inclusive rectangles overlap or touch.
    #[must_use]
    pub fn intersects(self, other: Self) -> bool {
        self.minimum.x() <= other.maximum.x()
            && self.maximum.x() >= other.minimum.x()
            && self.minimum.y() <= other.maximum.y()
            && self.maximum.y() >= other.minimum.y()
    }

    fn distance(self, point: Point2) -> f64 {
        let dx = if point.x() < self.minimum.x() {
            self.minimum.x() - point.x()
        } else if point.x() > self.maximum.x() {
            point.x() - self.maximum.x()
        } else {
            0.0
        };
        let dy = if point.y() < self.minimum.y() {
            self.minimum.y() - point.y()
        } else if point.y() > self.maximum.y() {
            point.y() - self.maximum.y()
        } else {
            0.0
        };
        dx.hypot(dy)
    }
}

/// One authoritative Cartesian geometry.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum SpatialGeometry {
    /// A finite point.
    Point(Point2),
    /// An inclusive axis-aligned bounding box.
    Bounds(BoundingBox),
}

impl SpatialGeometry {
    fn distance(self, center: Point2) -> f64 {
        match self {
            Self::Point(point) => point.distance(center),
            Self::Bounds(bounds) => bounds.distance(center),
        }
    }
}

/// One deterministic mixed-geometry distance result.
#[derive(Debug, Clone, PartialEq)]
pub struct SpatialGeometryMatch {
    key: EntityKey,
    geometry: SpatialGeometry,
    distance: f64,
}

impl SpatialGeometryMatch {
    /// Returns the entity identifier.
    #[must_use]
    pub const fn key(&self) -> &EntityKey {
        &self.key
    }

    /// Returns the authoritative geometry.
    #[must_use]
    pub const fn geometry(&self) -> SpatialGeometry {
        self.geometry
    }

    /// Returns minimum Euclidean distance from the query point to the geometry.
    #[must_use]
    pub const fn distance(&self) -> f64 {
        self.distance
    }
}

/// One deterministic spatial result.
#[derive(Debug, Clone, PartialEq)]
pub struct SpatialMatch {
    key: EntityKey,
    point: Point2,
    distance: f64,
}

impl SpatialMatch {
    /// Returns the entity identifier.
    #[must_use]
    pub const fn key(&self) -> &EntityKey {
        &self.key
    }

    /// Returns the indexed point.
    #[must_use]
    pub const fn point(&self) -> Point2 {
        self.point
    }

    /// Returns Euclidean distance from the query point.
    #[must_use]
    pub const fn distance(&self) -> f64 {
        self.distance
    }
}

#[derive(Debug, Clone)]
struct IndexedPoint {
    key: EntityKey,
    point: Point2,
}

#[derive(Debug, Clone)]
struct IndexedBounds {
    key: EntityKey,
    bounds: BoundingBox,
}

/// A rebuildable x-ordered index sourced from unified entity properties.
#[derive(Debug, Clone)]
pub struct SpatialIndex {
    x_field: String,
    y_field: String,
    bounds_fields: Option<[String; 4]>,
    generation: u64,
    points: Vec<IndexedPoint>,
    bounds: Vec<IndexedBounds>,
}

impl SpatialIndex {
    /// Creates an empty index for the two named numeric properties.
    ///
    /// # Errors
    ///
    /// Returns an error when a field name is empty or both names are equal.
    pub fn new(
        x_field: impl Into<String>,
        y_field: impl Into<String>,
    ) -> Result<Self, SpatialError> {
        let x_field = x_field.into();
        let y_field = y_field.into();
        if x_field.is_empty() || y_field.is_empty() || x_field == y_field {
            return Err(SpatialError::InvalidFieldConfiguration);
        }
        Ok(Self {
            x_field,
            y_field,
            bounds_fields: None,
            generation: 0,
            points: Vec::new(),
            bounds: Vec::new(),
        })
    }

    /// Creates an index for mutually exclusive point and bounding-box fields.
    ///
    /// The bounding-box fields are ordered as minimum x, minimum y, maximum x,
    /// and maximum y. All six property names must be distinct and non-empty.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty or repeated property name.
    #[allow(
        clippy::similar_names,
        reason = "minimum and maximum x/y field names are the public geometry schema"
    )]
    pub fn with_geometry_fields(
        x_field: impl Into<String>,
        y_field: impl Into<String>,
        min_x_field: impl Into<String>,
        min_y_field: impl Into<String>,
        max_x_field: impl Into<String>,
        max_y_field: impl Into<String>,
    ) -> Result<Self, SpatialError> {
        let fields = [
            x_field.into(),
            y_field.into(),
            min_x_field.into(),
            min_y_field.into(),
            max_x_field.into(),
            max_y_field.into(),
        ];
        if fields.iter().any(String::is_empty)
            || fields
                .iter()
                .enumerate()
                .any(|(index, field)| fields[..index].contains(field))
        {
            return Err(SpatialError::InvalidFieldConfiguration);
        }
        Ok(Self {
            x_field: fields[0].clone(),
            y_field: fields[1].clone(),
            bounds_fields: Some([
                fields[2].clone(),
                fields[3].clone(),
                fields[4].clone(),
                fields[5].clone(),
            ]),
            generation: 0,
            points: Vec::new(),
            bounds: Vec::new(),
        })
    }

    /// Rebuilds the complete derived index from authoritative entities.
    ///
    /// Entities missing both configured properties are ignored. Supplying only
    /// one coordinate, or a non-numeric coordinate, is rejected.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed coordinates, exhausted point capacity,
    /// or source engine failures. A failure preserves the previously published
    /// index generation and points.
    pub fn rebuild<S: KeyValueStore>(
        &mut self,
        engine: &UnifiedEngine<S>,
        generation: u64,
    ) -> Result<(), SpatialError> {
        self.rebuild_with_cancellation(engine, generation, || false)
    }

    /// Rebuilds the complete derived index while observing cancellation.
    ///
    /// # Errors
    ///
    /// Returns [`SpatialError::ExecutionInterrupted`] on cancellation, or the
    /// same errors as [`Self::rebuild`]. A failure preserves the published
    /// generation and geometries.
    pub fn rebuild_with_cancellation<S: KeyValueStore>(
        &mut self,
        engine: &UnifiedEngine<S>,
        generation: u64,
        mut should_cancel: impl FnMut() -> bool,
    ) -> Result<(), SpatialError> {
        let entities = engine
            .entities_with_cancellation(&mut should_cancel)
            .map_err(map_unified_rebuild_error)?;
        let (points, bounds) = self.stage_entities(&entities, &mut should_cancel)?;
        let verification = engine
            .entities_with_cancellation(&mut should_cancel)
            .map_err(map_unified_rebuild_error)?;
        if entities != verification {
            return Err(SpatialError::SourceChangedDuringRebuild);
        }
        self.publish(points, bounds, generation);
        Ok(())
    }

    /// Rebuilds from one caller-owned authoritative entity snapshot.
    ///
    /// This entry point is intended for query paths that must materialize
    /// entities and derived geometry from exactly the same source view.
    ///
    /// # Errors
    ///
    /// Returns [`SpatialError::ExecutionInterrupted`] on cancellation, or a
    /// typed geometry or capacity error. A failure preserves the previously
    /// published generation and geometries.
    pub fn rebuild_from_entities_with_cancellation(
        &mut self,
        entities: &[Entity],
        generation: u64,
        mut should_cancel: impl FnMut() -> bool,
    ) -> Result<(), SpatialError> {
        let (points, bounds) = self.stage_entities(entities, &mut should_cancel)?;
        self.publish(points, bounds, generation);
        Ok(())
    }

    fn stage_entities(
        &self,
        entities: &[Entity],
        should_cancel: &mut impl FnMut() -> bool,
    ) -> Result<(Vec<IndexedPoint>, Vec<IndexedBounds>), SpatialError> {
        let mut points = Vec::new();
        let mut bounds = Vec::new();
        for entity in entities {
            if should_cancel() {
                return Err(SpatialError::ExecutionInterrupted);
            }
            if let Some(geometry) = self.geometry_from_entity(entity)? {
                ensure_spatial_capacity(points.len().saturating_add(bounds.len()))?;
                match geometry {
                    SpatialGeometry::Point(point) => points.push(IndexedPoint {
                        key: entity.key().clone(),
                        point,
                    }),
                    SpatialGeometry::Bounds(entity_bounds) => bounds.push(IndexedBounds {
                        key: entity.key().clone(),
                        bounds: entity_bounds,
                    }),
                }
            }
        }
        points.sort_by(compare_indexed_points);
        bounds.sort_by(compare_indexed_bounds);
        Ok((points, bounds))
    }

    fn publish(&mut self, points: Vec<IndexedPoint>, bounds: Vec<IndexedBounds>, generation: u64) {
        self.points = points;
        self.bounds = bounds;
        self.generation = generation;
    }

    /// Returns the source generation represented by this index.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the number of indexed entities.
    #[must_use]
    pub fn len(&self) -> usize {
        self.points.len().saturating_add(self.bounds.len())
    }

    /// Reports whether the index contains no points.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.points.is_empty() && self.bounds.is_empty()
    }

    /// Finds points in an inclusive rectangle in canonical key order.
    #[must_use]
    pub fn within(&self, bounds: BoundingBox) -> Vec<(EntityKey, Point2)> {
        let start = self
            .points
            .partition_point(|entry| entry.point.x() < bounds.minimum.x());
        let end = self
            .points
            .partition_point(|entry| entry.point.x() <= bounds.maximum.x());
        let mut matches = self.points[start..end]
            .iter()
            .filter(|entry| bounds.contains(entry.point))
            .map(|entry| (entry.key.clone(), entry.point))
            .collect::<Vec<_>>();
        matches.sort_by(|left, right| left.0.cmp(&right.0));
        matches
    }

    /// Finds point and box geometries that intersect an inclusive rectangle.
    ///
    /// Results are returned in canonical entity-key order. A point intersects
    /// when it is contained by the query rectangle. Bounding boxes intersect
    /// when their interiors overlap or their boundaries touch.
    #[must_use]
    pub fn intersecting(&self, query: BoundingBox) -> Vec<(EntityKey, SpatialGeometry)> {
        self.intersecting_limited(query, usize::MAX)
    }

    /// Finds at most `limit` intersecting geometries in canonical-key order.
    ///
    /// Candidate traversal remains bounded by [`MAX_SPATIAL_GEOMETRIES`], while
    /// retained result memory is bounded by `limit`.
    ///
    /// # Panics
    ///
    /// This convenience wrapper uses a callback that never requests
    /// cancellation; a panic would indicate an internal cancellation invariant
    /// violation.
    #[must_use]
    pub fn intersecting_limited(
        &self,
        query: BoundingBox,
        limit: usize,
    ) -> Vec<(EntityKey, SpatialGeometry)> {
        self.intersecting_limited_with_cancellation(query, limit, || false)
            .expect("non-cancelling spatial query cannot be interrupted")
    }

    /// Finds at most `limit` intersecting geometries while observing cancellation.
    ///
    /// # Errors
    ///
    /// Returns [`SpatialError::ExecutionInterrupted`] when cancellation is
    /// requested.
    pub fn intersecting_limited_with_cancellation(
        &self,
        query: BoundingBox,
        limit: usize,
        mut should_cancel: impl FnMut() -> bool,
    ) -> Result<Vec<(EntityKey, SpatialGeometry)>, SpatialError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut matches = BTreeMap::new();
        let start = self
            .points
            .partition_point(|entry| entry.point.x() < query.minimum().x());
        let end = self
            .points
            .partition_point(|entry| entry.point.x() <= query.maximum().x());
        for entry in &self.points[start..end] {
            if should_cancel() {
                return Err(SpatialError::ExecutionInterrupted);
            }
            if !query.contains(entry.point) {
                continue;
            }
            matches.insert(entry.key.clone(), SpatialGeometry::Point(entry.point));
            if matches.len() > limit {
                matches.pop_last();
            }
        }
        let end = self
            .bounds
            .partition_point(|entry| entry.bounds.minimum().x() <= query.maximum().x());
        for entry in &self.bounds[..end] {
            if should_cancel() {
                return Err(SpatialError::ExecutionInterrupted);
            }
            if !entry.bounds.intersects(query) {
                continue;
            }
            matches.insert(entry.key.clone(), SpatialGeometry::Bounds(entry.bounds));
            if matches.len() > limit {
                matches.pop_last();
            }
        }
        Ok(matches.into_iter().collect())
    }

    /// Finds point and box geometries at most `radius` units from `center`.
    ///
    /// Bounding-box distance is zero for a center on or inside the box and is
    /// otherwise the shortest Euclidean distance to its inclusive boundary.
    /// Results use ascending distance and canonical-key tie-breaking.
    ///
    /// # Errors
    ///
    /// Returns an error when the radius is negative or non-finite.
    pub fn geometries_within_radius(
        &self,
        center: Point2,
        radius: f64,
    ) -> Result<Vec<SpatialGeometryMatch>, SpatialError> {
        if !radius.is_finite() || radius < 0.0 {
            return Err(SpatialError::InvalidRadius);
        }
        let query = BoundingBox::new(
            saturated_lower(center.x(), radius),
            saturated_lower(center.y(), radius),
            saturated_upper(center.x(), radius),
            saturated_upper(center.y(), radius),
        )?;
        let mut matches = self
            .intersecting(query)
            .into_iter()
            .filter_map(|(key, geometry)| {
                let distance = geometry.distance(center);
                (distance <= radius).then_some(SpatialGeometryMatch {
                    key,
                    geometry,
                    distance,
                })
            })
            .collect::<Vec<_>>();
        matches.sort_by(compare_geometry_matches);
        Ok(matches)
    }

    /// Returns at most `limit` nearest point and box geometries.
    #[must_use]
    pub fn nearest_geometries(&self, center: Point2, limit: usize) -> Vec<SpatialGeometryMatch> {
        let mut matches = self
            .points
            .iter()
            .map(|entry| SpatialGeometryMatch {
                key: entry.key.clone(),
                geometry: SpatialGeometry::Point(entry.point),
                distance: entry.point.distance(center),
            })
            .chain(self.bounds.iter().map(|entry| SpatialGeometryMatch {
                key: entry.key.clone(),
                geometry: SpatialGeometry::Bounds(entry.bounds),
                distance: entry.bounds.distance(center),
            }))
            .collect::<Vec<_>>();
        matches.sort_by(compare_geometry_matches);
        matches.truncate(limit);
        matches
    }

    /// Finds points at most `radius` units from `center`.
    ///
    /// Results are ordered by distance and then canonical key.
    ///
    /// # Errors
    ///
    /// Returns an error when the radius is negative or non-finite.
    pub fn within_radius(
        &self,
        center: Point2,
        radius: f64,
    ) -> Result<Vec<SpatialMatch>, SpatialError> {
        if !radius.is_finite() || radius < 0.0 {
            return Err(SpatialError::InvalidRadius);
        }
        let bounds = BoundingBox::new(
            saturated_lower(center.x(), radius),
            saturated_lower(center.y(), radius),
            saturated_upper(center.x(), radius),
            saturated_upper(center.y(), radius),
        )?;
        let mut matches = self
            .within(bounds)
            .into_iter()
            .filter_map(|(key, point)| {
                let distance = point.distance(center);
                (distance <= radius).then_some(SpatialMatch {
                    key,
                    point,
                    distance,
                })
            })
            .collect::<Vec<_>>();
        matches.sort_by(compare_matches);
        Ok(matches)
    }

    /// Returns at most `limit` nearest points with deterministic ties.
    #[must_use]
    pub fn nearest(&self, center: Point2, limit: usize) -> Vec<SpatialMatch> {
        let mut matches = self
            .points
            .iter()
            .map(|entry| SpatialMatch {
                key: entry.key.clone(),
                point: entry.point,
                distance: entry.point.distance(center),
            })
            .collect::<Vec<_>>();
        matches.sort_by(compare_matches);
        matches.truncate(limit);
        matches
    }

    /// Checks generation and points against a fresh authoritative entity scan.
    ///
    /// Callers must prevent concurrent source mutations for the duration of the
    /// check so the entity scan represents one stable source state.
    ///
    /// # Errors
    ///
    /// Returns an error when the source cannot be scanned or contains malformed
    /// configured coordinates.
    #[allow(
        clippy::too_many_lines,
        reason = "stable point and box diagnostics are emitted in one deterministic order"
    )]
    pub fn check_invariants<S: KeyValueStore>(
        &self,
        engine: &UnifiedEngine<S>,
        current_generation: u64,
    ) -> Result<SpatialInvariantReport, SpatialError> {
        let mut expected = match &self.bounds_fields {
            Some(fields) => Self::with_geometry_fields(
                self.x_field.clone(),
                self.y_field.clone(),
                fields[0].clone(),
                fields[1].clone(),
                fields[2].clone(),
                fields[3].clone(),
            )?,
            None => Self::new(self.x_field.clone(), self.y_field.clone())?,
        };
        expected.rebuild(engine, current_generation)?;

        let mut report = SpatialInvariantReport {
            checked_points: self.len(),
            violations: Vec::new(),
        };
        if self.generation != current_generation {
            report.violations.push(SpatialInvariantViolation::new(
                SpatialInvariantCode::GenerationMismatch,
                format!("{}/{}", self.x_field, self.y_field),
                format!(
                    "index generation {} does not match source generation {current_generation}",
                    self.generation
                ),
            ));
        }

        let mut indexed = BTreeMap::new();
        for point in &self.points {
            if indexed.insert(point.key.clone(), point.point).is_some() {
                report.violations.push(SpatialInvariantViolation::new(
                    SpatialInvariantCode::DuplicatePoint,
                    point.key.as_str(),
                    "entity key occurs more than once in the spatial index",
                ));
            }
        }
        let expected_points = expected
            .points
            .into_iter()
            .map(|point| (point.key, point.point))
            .collect::<BTreeMap<_, _>>();
        let expected_bounds = expected
            .bounds
            .into_iter()
            .map(|entry| (entry.key, entry.bounds))
            .collect::<BTreeMap<_, _>>();

        for (key, expected_point) in &expected_points {
            match indexed.get(key) {
                None => report.violations.push(SpatialInvariantViolation::new(
                    SpatialInvariantCode::MissingPoint,
                    key.as_str(),
                    "source coordinates are absent from the spatial index",
                )),
                Some(indexed_point) if indexed_point != expected_point => {
                    report.violations.push(SpatialInvariantViolation::new(
                        SpatialInvariantCode::PointMismatch,
                        key.as_str(),
                        "indexed coordinates do not match the source entity",
                    ));
                }
                Some(_) => {}
            }
        }
        for key in indexed.keys() {
            if !expected_points.contains_key(key) {
                report.violations.push(SpatialInvariantViolation::new(
                    SpatialInvariantCode::UnexpectedPoint,
                    key.as_str(),
                    "indexed point has no matching source coordinates",
                ));
            }
        }
        let mut indexed_bounds = BTreeMap::new();
        for entry in &self.bounds {
            if indexed_bounds
                .insert(entry.key.clone(), entry.bounds)
                .is_some()
            {
                report.violations.push(SpatialInvariantViolation::new(
                    SpatialInvariantCode::DuplicateBounds,
                    entry.key.as_str(),
                    "entity key occurs more than once in the bounding-box index",
                ));
            }
        }
        for (key, expected_bounds) in &expected_bounds {
            match indexed_bounds.get(key) {
                None => report.violations.push(SpatialInvariantViolation::new(
                    SpatialInvariantCode::MissingBounds,
                    key.as_str(),
                    "source bounds are absent from the spatial index",
                )),
                Some(actual) if actual != expected_bounds => {
                    report.violations.push(SpatialInvariantViolation::new(
                        SpatialInvariantCode::BoundsMismatch,
                        key.as_str(),
                        "indexed bounds do not match the source entity",
                    ));
                }
                Some(_) => {}
            }
        }
        for key in indexed_bounds.keys() {
            if !expected_bounds.contains_key(key) {
                report.violations.push(SpatialInvariantViolation::new(
                    SpatialInvariantCode::UnexpectedBounds,
                    key.as_str(),
                    "indexed bounds have no matching source geometry",
                ));
            }
        }
        Ok(report)
    }

    fn geometry_from_entity(
        &self,
        entity: &Entity,
    ) -> Result<Option<SpatialGeometry>, SpatialError> {
        let x = entity.properties().get(&self.x_field);
        let y = entity.properties().get(&self.y_field);
        let point = match (x, y) {
            (None, None) => Ok(None),
            (Some(x), Some(y)) => Ok(Some(Point2::new(number(x)?, number(y)?)?)),
            _ => Err(SpatialError::IncompleteCoordinates(entity.key().clone())),
        }?;
        let Some(fields) = &self.bounds_fields else {
            return Ok(point.map(SpatialGeometry::Point));
        };
        let values = [
            entity.properties().get(&fields[0]),
            entity.properties().get(&fields[1]),
            entity.properties().get(&fields[2]),
            entity.properties().get(&fields[3]),
        ];
        let present = values.iter().filter(|value| value.is_some()).count();
        let bounds = match present {
            0 => None,
            4 => Some(BoundingBox::new(
                number(values[0].expect("all bounding fields are present"))?,
                number(values[1].expect("all bounding fields are present"))?,
                number(values[2].expect("all bounding fields are present"))?,
                number(values[3].expect("all bounding fields are present"))?,
            )?),
            _ => return Err(SpatialError::IncompleteBounds(entity.key().clone())),
        };
        match (point, bounds) {
            (None, None) => Ok(None),
            (Some(point), None) => Ok(Some(SpatialGeometry::Point(point))),
            (None, Some(bounds)) => Ok(Some(SpatialGeometry::Bounds(bounds))),
            (Some(_), Some(_)) => Err(SpatialError::AmbiguousGeometry(entity.key().clone())),
        }
    }
}

fn ensure_spatial_capacity(current: usize) -> Result<(), SpatialError> {
    if current >= MAX_SPATIAL_POINTS {
        Err(SpatialError::PointLimitExceeded {
            maximum: MAX_SPATIAL_POINTS,
        })
    } else {
        Ok(())
    }
}

fn saturated_lower(coordinate: f64, radius: f64) -> f64 {
    let value = coordinate - radius;
    if value.is_finite() { value } else { -f64::MAX }
}

fn saturated_upper(coordinate: f64, radius: f64) -> f64 {
    let value = coordinate + radius;
    if value.is_finite() { value } else { f64::MAX }
}

fn number(value: &ScalarValue) -> Result<f64, SpatialError> {
    match value {
        #[allow(clippy::cast_precision_loss)]
        ScalarValue::Int(value) => Ok(*value as f64),
        ScalarValue::Float(value) => Ok(value.get()),
        _ => Err(SpatialError::NonNumericCoordinate),
    }
}

fn compare_indexed_points(left: &IndexedPoint, right: &IndexedPoint) -> Ordering {
    left.point
        .x()
        .total_cmp(&right.point.x())
        .then_with(|| left.point.y().total_cmp(&right.point.y()))
        .then_with(|| left.key.cmp(&right.key))
}

fn compare_indexed_bounds(left: &IndexedBounds, right: &IndexedBounds) -> Ordering {
    left.bounds
        .minimum()
        .x()
        .total_cmp(&right.bounds.minimum().x())
        .then_with(|| {
            left.bounds
                .minimum()
                .y()
                .total_cmp(&right.bounds.minimum().y())
        })
        .then_with(|| {
            left.bounds
                .maximum()
                .x()
                .total_cmp(&right.bounds.maximum().x())
        })
        .then_with(|| {
            left.bounds
                .maximum()
                .y()
                .total_cmp(&right.bounds.maximum().y())
        })
        .then_with(|| left.key.cmp(&right.key))
}

fn compare_matches(left: &SpatialMatch, right: &SpatialMatch) -> Ordering {
    left.distance
        .total_cmp(&right.distance)
        .then_with(|| left.key.cmp(&right.key))
}

fn compare_geometry_matches(left: &SpatialGeometryMatch, right: &SpatialGeometryMatch) -> Ordering {
    left.distance
        .total_cmp(&right.distance)
        .then_with(|| left.key.cmp(&right.key))
}

/// Errors raised by spatial validation, rebuild, and queries.
#[derive(Debug, Error)]
pub enum SpatialError {
    /// A coordinate was NaN or infinite.
    #[error("coordinate must be finite")]
    NonFiniteCoordinate,
    /// A box minimum exceeded its maximum.
    #[error("bounding box minimum exceeds maximum")]
    InvertedBounds,
    /// Field names were empty or equal.
    #[error("coordinate property names must be distinct and non-empty")]
    InvalidFieldConfiguration,
    /// Exactly one coordinate was present on an entity.
    #[error("entity {0:?} has incomplete coordinates")]
    IncompleteCoordinates(EntityKey),
    /// Some but not all configured bounding-box coordinates were present.
    #[error("entity {0:?} has incomplete bounding-box coordinates")]
    IncompleteBounds(EntityKey),
    /// Both point and bounding-box coordinates were present on one entity.
    #[error("entity {0:?} has ambiguous point and bounding-box geometry")]
    AmbiguousGeometry(EntityKey),
    /// A configured coordinate property was not numeric.
    #[error("coordinate property must be an integer or finite float")]
    NonNumericCoordinate,
    /// Radius was negative, NaN, or infinite.
    #[error("radius must be finite and non-negative")]
    InvalidRadius,
    /// A rebuild or query was cooperatively interrupted.
    #[error("spatial execution interrupted")]
    ExecutionInterrupted,
    /// The authoritative source changed while a rebuild was in progress.
    #[error("authoritative spatial source changed during rebuild")]
    SourceChangedDuringRebuild,
    /// A rebuild contains more points than the supported maximum.
    #[error("spatial point limit of {maximum} has been exceeded")]
    PointLimitExceeded {
        /// Supported maximum point count.
        maximum: usize,
    },
    /// The authoritative entity engine failed.
    #[error(transparent)]
    Unified(#[from] UnifiedError),
}

fn map_unified_rebuild_error(error: UnifiedError) -> SpatialError {
    if matches!(error, UnifiedError::ExecutionInterrupted) {
        SpatialError::ExecutionInterrupted
    } else {
        SpatialError::Unified(error)
    }
}

#[cfg(test)]
mod invariant_tests {
    use super::*;

    use moirai_tensor_store::MemoryStore;

    fn coordinates(x: i64, y: i64) -> BTreeMap<String, ScalarValue> {
        BTreeMap::from([
            ("x".to_owned(), ScalarValue::Int(x)),
            ("y".to_owned(), ScalarValue::Int(y)),
        ])
    }

    fn bounds(min_x: i64, min_y: i64, max_x: i64, max_y: i64) -> BTreeMap<String, ScalarValue> {
        BTreeMap::from([
            ("min_x".to_owned(), ScalarValue::Int(min_x)),
            ("min_y".to_owned(), ScalarValue::Int(min_y)),
            ("max_x".to_owned(), ScalarValue::Int(max_x)),
            ("max_y".to_owned(), ScalarValue::Int(max_y)),
        ])
    }

    fn mixed_index() -> SpatialIndex {
        SpatialIndex::with_geometry_fields("x", "y", "min_x", "min_y", "max_x", "max_y")
            .expect("fields")
    }

    #[test]
    fn valid_empty_and_populated_reports_are_deterministic() {
        let empty_engine = UnifiedEngine::new(MemoryStore::new());
        let mut empty = SpatialIndex::new("x", "y").expect("index");
        empty.rebuild(&empty_engine, 3).expect("empty rebuild");
        let empty_report = empty
            .check_invariants(&empty_engine, 3)
            .expect("empty audit");
        assert!(empty_report.is_valid());
        assert_eq!(empty_report.checked_points(), 0);

        let engine = UnifiedEngine::new(MemoryStore::new());
        engine
            .create(
                EntityKey::new("place:a").expect("key"),
                "place",
                coordinates(1, 2),
                None,
                None,
            )
            .expect("entity");
        let mut index = SpatialIndex::new("x", "y").expect("index");
        index.rebuild(&engine, 4).expect("rebuild");
        let first = index.check_invariants(&engine, 4).expect("audit");
        assert!(first.is_valid());
        assert_eq!(first.checked_points(), 1);
        assert_eq!(index.check_invariants(&engine, 4).expect("repeat"), first);
    }

    #[test]
    fn spatial_point_capacity_boundary_is_exact() {
        assert!(ensure_spatial_capacity(MAX_SPATIAL_POINTS - 1).is_ok());
        assert!(matches!(
            ensure_spatial_capacity(MAX_SPATIAL_POINTS),
            Err(SpatialError::PointLimitExceeded {
                maximum: MAX_SPATIAL_POINTS,
            })
        ));
    }

    #[test]
    fn injected_stale_and_mismatched_points_have_stable_diagnostics() {
        let engine = UnifiedEngine::new(MemoryStore::new());
        engine
            .create(
                EntityKey::new("place:a").expect("key"),
                "place",
                coordinates(1, 2),
                None,
                None,
            )
            .expect("entity");
        let mut index = SpatialIndex::new("x", "y").expect("index");
        index.rebuild(&engine, 7).expect("rebuild");
        index.points[0].point = Point2::new(9.0, 9.0).expect("point");
        index.points.push(index.points[0].clone());

        let report = index.check_invariants(&engine, 8).expect("audit");
        assert_eq!(
            report
                .violations()
                .iter()
                .map(SpatialInvariantViolation::code)
                .collect::<Vec<_>>(),
            vec![
                SpatialInvariantCode::GenerationMismatch,
                SpatialInvariantCode::DuplicatePoint,
                SpatialInvariantCode::PointMismatch,
            ]
        );
        assert_eq!(report.violations()[1].identifier(), "place:a");
        assert!(report.violations()[0].message().contains("generation 7"));
        assert_eq!(
            index.check_invariants(&engine, 8).expect("repeat audit"),
            report
        );
    }

    #[test]
    fn source_changes_report_missing_and_unexpected_points() {
        let engine = UnifiedEngine::new(MemoryStore::new());
        engine
            .create(
                EntityKey::new("place:a").expect("key"),
                "place",
                coordinates(1, 2),
                None,
                None,
            )
            .expect("entity");
        let mut index = SpatialIndex::new("x", "y").expect("index");
        index.rebuild(&engine, 1).expect("rebuild");
        engine
            .delete(&EntityKey::new("place:a").expect("key"))
            .expect("delete");
        engine
            .create(
                EntityKey::new("place:b").expect("key"),
                "place",
                coordinates(3, 4),
                None,
                None,
            )
            .expect("entity");

        let report = index.check_invariants(&engine, 1).expect("audit");
        assert_eq!(
            report
                .violations()
                .iter()
                .map(SpatialInvariantViolation::code)
                .collect::<Vec<_>>(),
            vec![
                SpatialInvariantCode::MissingPoint,
                SpatialInvariantCode::UnexpectedPoint,
            ]
        );
        assert_eq!(report.violations()[0].identifier(), "place:b");
        assert_eq!(report.violations()[1].identifier(), "place:a");
    }

    #[test]
    fn bounding_box_invariants_detect_duplicate_mismatch_and_source_changes() {
        let engine = UnifiedEngine::new(MemoryStore::new());
        engine
            .create(
                EntityKey::new("shape:a").expect("key"),
                "shape",
                bounds(0, 0, 2, 2),
                None,
                None,
            )
            .expect("entity");
        let mut index = mixed_index();
        index.rebuild(&engine, 3).expect("rebuild");
        index.bounds[0].bounds = BoundingBox::new(0.0, 0.0, 3.0, 3.0).expect("bounds");
        index.bounds.push(index.bounds[0].clone());
        let report = index.check_invariants(&engine, 3).expect("audit");
        assert_eq!(
            report
                .violations()
                .iter()
                .map(SpatialInvariantViolation::code)
                .collect::<Vec<_>>(),
            vec![
                SpatialInvariantCode::DuplicateBounds,
                SpatialInvariantCode::BoundsMismatch,
            ]
        );

        engine
            .delete(&EntityKey::new("shape:a").expect("key"))
            .expect("delete");
        engine
            .create(
                EntityKey::new("shape:b").expect("key"),
                "shape",
                bounds(4, 4, 5, 5),
                None,
                None,
            )
            .expect("replacement");
        let mut stale = mixed_index();
        stale.bounds = vec![IndexedBounds {
            key: EntityKey::new("shape:a").expect("key"),
            bounds: BoundingBox::new(0.0, 0.0, 2.0, 2.0).expect("bounds"),
        }];
        let report = stale.check_invariants(&engine, 0).expect("audit");
        assert_eq!(
            report
                .violations()
                .iter()
                .map(SpatialInvariantViolation::code)
                .collect::<Vec<_>>(),
            vec![
                SpatialInvariantCode::MissingBounds,
                SpatialInvariantCode::UnexpectedBounds,
            ]
        );
    }
}
