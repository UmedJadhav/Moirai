//! Validated values and exact vector mathematics used by Moirai storage layers.

mod data;
mod vector;

pub use data::{
    FiniteF64, MAX_TENSOR_FIELDS, ScalarValue, TensorData, TensorDataError, TensorValue,
};
pub use vector::{
    DenseVector, SparseVector, VectorError, VectorRef, cosine_similarity, dot_product,
    euclidean_distance,
};
