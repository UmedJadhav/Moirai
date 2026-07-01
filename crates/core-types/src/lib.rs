//! Validated values and exact vector mathematics used by Moirai storage layers.

mod vector;

pub use vector::{
    DenseVector, SparseVector, VectorError, VectorRef, cosine_similarity, dot_product,
    euclidean_distance,
};
