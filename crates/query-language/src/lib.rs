//! A span-aware handwritten lexer and parser for Moirai queries.

/// A zero-based byte position in UTF-8 source text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BytePos(pub usize);

/// A half-open byte range in source text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Span {
    /// First included byte.
    pub start: BytePos,
    /// First excluded byte.
    pub end: BytePos,
}

impl Span {
    /// Creates a span from byte offsets.
    #[must_use]
    pub const fn new(start: usize, end: usize) -> Self {
        Self {
            start: BytePos(start),
            end: BytePos(end),
        }
    }

    /// Covers both input spans.
    #[must_use]
    pub const fn join(self, other: Self) -> Self {
        Self {
            start: self.start,
            end: other.end,
        }
    }
}

/// One lexical token and its source range.
#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    /// Token category and decoded value.
    pub kind: TokenKind,
    /// Source byte range.
    pub span: Span,
}

/// Lexical categories recognized by the language.
#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    /// A non-keyword name.
    Identifier(String),
    /// An integer literal.
    Integer(i64),
    /// A finite floating-point literal.
    Float(f64),
    /// A quoted UTF-8 string.
    String(String),
    /// `CREATE`.
    Create,
    /// `TABLE`.
    Table,
    /// `INSERT`.
    Insert,
    /// `INTO`.
    Into,
    /// `VALUES`.
    Values,
    /// `SELECT`.
    Select,
    /// `FROM`.
    From,
    /// `WHERE`.
    Where,
    /// `NODE`.
    Node,
    /// `EDGE`.
    Edge,
    /// `LABEL`.
    Label,
    /// `NEIGHBORS`.
    Neighbors,
    /// `EMBED`.
    Embed,
    /// `STORE`.
    Store,
    /// `SIMILAR`.
    Similar,
    /// `TOP`.
    Top,
    /// `FIND`.
    Find,
    /// `SPATIAL`.
    Spatial,
    /// `INTERSECTS`.
    Intersects,
    /// `USING`.
    Using,
    /// `BOUNDS`.
    Bounds,
    /// `TO`.
    To,
    /// `CONNECTED`.
    Connected,
    /// `LIMIT`.
    Limit,
    /// `EXPLAIN`.
    Explain,
    /// `SET`.
    Set,
    /// `DIRECTED`.
    Directed,
    /// `UNDIRECTED`.
    Undirected,
    /// `AND`.
    And,
    /// `OR`.
    Or,
    /// `NOT`.
    Not,
    /// `TRUE`.
    True,
    /// `FALSE`.
    False,
    /// `NULL`.
    Null,
    /// `INTEGER` type.
    IntegerType,
    /// `FLOAT` type.
    FloatType,
    /// `STRING` type.
    StringType,
    /// `BOOL` type.
    BoolType,
    /// `BYTES` type.
    BytesType,
    /// `(`.
    LeftParen,
    /// `)`.
    RightParen,
    /// `[`.
    LeftBracket,
    /// `]`.
    RightBracket,
    /// `,`.
    Comma,
    /// `*`.
    Star,
    /// `=`.
    Equal,
    /// `<`.
    Less,
    /// `<=`.
    LessEqual,
    /// `>`.
    Greater,
    /// `>=`.
    GreaterEqual,
    /// `-`.
    Minus,
    /// End of input.
    Eof,
}

/// A literal and its exact source range.
#[derive(Debug, Clone, PartialEq)]
pub struct Literal {
    /// Decoded literal value.
    pub kind: LiteralKind,
    /// Literal source span, including a leading numeric minus.
    pub span: Span,
}

/// Literal values independent of execution-layer types.
#[derive(Debug, Clone, PartialEq)]
pub enum LiteralKind {
    /// Null.
    Null,
    /// Boolean.
    Bool(bool),
    /// Signed integer.
    Integer(i64),
    /// Finite floating-point number.
    Float(f64),
    /// UTF-8 string.
    String(String),
}

/// An expression and its complete source range.
#[derive(Debug, Clone, PartialEq)]
pub struct Expr {
    /// Expression form.
    pub kind: ExprKind,
    /// Complete expression span.
    pub span: Span,
}

/// Expression forms with conventional Boolean precedence.
#[derive(Debug, Clone, PartialEq)]
pub enum ExprKind {
    /// A property or column reference.
    Identifier(String),
    /// A literal value.
    Literal(Literal),
    /// A prefix operator.
    Unary {
        /// Operator.
        op: UnaryOp,
        /// Operand.
        expr: Box<Expr>,
    },
    /// A binary operator.
    Binary {
        /// Left operand.
        left: Box<Expr>,
        /// Operator.
        op: BinaryOp,
        /// Right operand.
        right: Box<Expr>,
    },
}

/// Prefix operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    /// Boolean negation.
    Not,
    /// Numeric negation.
    Negate,
}

/// Binary operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    /// Equality.
    Equal,
    /// Strict less-than.
    Less,
    /// Inclusive less-than.
    LessEqual,
    /// Strict greater-than.
    Greater,
    /// Inclusive greater-than.
    GreaterEqual,
    /// Boolean conjunction.
    And,
    /// Boolean disjunction.
    Or,
}
