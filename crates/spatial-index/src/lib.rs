//! Deterministic spatial indexing over authoritative unified entities.

use moirai_core_types::FiniteF64;
use moirai_unified_engine::{EntityKey, UnifiedError};
use thiserror::Error;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_points_and_boxes_reject_non_finite_and_inverted_input() {
        assert!(matches!(
            Point2::new(f64::NAN, 0.0),
            Err(SpatialError::NonFiniteCoordinate)
        ));
        assert!(matches!(
            Point2::new(0.0, f64::INFINITY),
            Err(SpatialError::NonFiniteCoordinate)
        ));
        assert!(matches!(
            BoundingBox::new(1.0, 0.0, 0.0, 1.0),
            Err(SpatialError::InvertedBounds)
        ));
        assert!(matches!(
            BoundingBox::new(0.0, 1.0, 1.0, 0.0),
            Err(SpatialError::InvertedBounds)
        ));
        let degenerate = BoundingBox::new(2.0, 3.0, 2.0, 3.0).expect("a point-sized box is valid");
        assert_eq!(degenerate.minimum(), degenerate.maximum());
        assert_eq!(degenerate.minimum().x().to_bits(), 2.0_f64.to_bits());
        assert_eq!(degenerate.minimum().y().to_bits(), 3.0_f64.to_bits());
    }

    #[test]
    fn stage_containment_and_intersection_are_inclusive() {
        let unit = BoundingBox::new(0.0, 0.0, 1.0, 1.0).expect("unit box");
        for (x, y) in [(0.0, 0.0), (1.0, 1.0), (0.5, 1.0), (0.0, 0.5)] {
            assert!(unit.contains(Point2::new(x, y).expect("point")), "{x},{y}");
        }
        for (x, y) in [(-0.1, 0.5), (1.1, 0.5), (0.5, -0.1), (0.5, 1.1)] {
            assert!(!unit.contains(Point2::new(x, y).expect("point")), "{x},{y}");
        }
        let touching = BoundingBox::new(1.0, 1.0, 2.0, 2.0).expect("corner box");
        let apart = BoundingBox::new(1.5, 0.0, 2.0, 1.0).expect("disjoint box");
        assert!(unit.intersects(touching) && touching.intersects(unit));
        assert!(!unit.intersects(apart) && !apart.intersects(unit));
        assert!(unit.intersects(unit));
    }
}
