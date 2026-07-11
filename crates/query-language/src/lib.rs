//! A span-aware handwritten lexer and parser for Moirai queries.

use std::fmt::{self, Write as _};

use thiserror::Error;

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

impl TokenKind {
    fn name(&self) -> &'static str {
        match self {
            Self::Identifier(_) => "identifier",
            Self::Integer(_) => "integer",
            Self::Float(_) => "float",
            Self::String(_) => "string",
            Self::Create => "CREATE",
            Self::Table => "TABLE",
            Self::Insert => "INSERT",
            Self::Into => "INTO",
            Self::Values => "VALUES",
            Self::Select => "SELECT",
            Self::From => "FROM",
            Self::Where => "WHERE",
            Self::Node => "NODE",
            Self::Edge => "EDGE",
            Self::Label => "LABEL",
            Self::Neighbors => "NEIGHBORS",
            Self::Embed => "EMBED",
            Self::Store => "STORE",
            Self::Similar => "SIMILAR",
            Self::Top => "TOP",
            Self::Find => "FIND",
            Self::Spatial => "SPATIAL",
            Self::Intersects => "INTERSECTS",
            Self::Using => "USING",
            Self::Bounds => "BOUNDS",
            Self::To => "TO",
            Self::Connected => "CONNECTED",
            Self::Limit => "LIMIT",
            Self::Explain => "EXPLAIN",
            Self::Set => "SET",
            Self::Directed => "DIRECTED",
            Self::Undirected => "UNDIRECTED",
            Self::And => "AND",
            Self::Or => "OR",
            Self::Not => "NOT",
            Self::True => "TRUE",
            Self::False => "FALSE",
            Self::Null => "NULL",
            Self::IntegerType => "INTEGER",
            Self::FloatType => "FLOAT",
            Self::StringType => "STRING",
            Self::BoolType => "BOOL",
            Self::BytesType => "BYTES",
            Self::LeftParen => "(",
            Self::RightParen => ")",
            Self::LeftBracket => "[",
            Self::RightBracket => "]",
            Self::Comma => ",",
            Self::Star => "*",
            Self::Equal => "=",
            Self::Less => "<",
            Self::LessEqual => "<=",
            Self::Greater => ">",
            Self::GreaterEqual => ">=",
            Self::Minus => "-",
            Self::Eof => "end of input",
        }
    }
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

impl Literal {
    const fn new(kind: LiteralKind, span: Span) -> Self {
        Self { kind, span }
    }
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

/// A schema column declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnDef {
    /// Column name.
    pub name: String,
    /// Column data type.
    pub kind: AstColumnType,
    /// Whether null is accepted.
    pub nullable: bool,
    /// Declaration span.
    pub span: Span,
}

/// Schema types understood by the parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AstColumnType {
    /// Signed integer.
    Integer,
    /// Finite float.
    Float,
    /// UTF-8 string.
    String,
    /// Boolean.
    Bool,
    /// Bytes represented textually.
    Bytes,
}

/// A named literal assignment.
#[derive(Debug, Clone, PartialEq)]
pub struct Assignment {
    /// Target name.
    pub name: String,
    /// Assigned literal.
    pub value: Literal,
    /// Assignment span.
    pub span: Span,
}

/// One parsed statement and its complete source range.
#[derive(Debug, Clone, PartialEq)]
pub struct Statement {
    /// Statement form.
    pub kind: StatementKind,
    /// Complete statement span.
    pub span: Span,
}

/// Supported statement forms.
#[derive(Debug, Clone, PartialEq)]
pub enum StatementKind {
    /// Defines a relational table.
    CreateTable {
        /// Table name.
        name: String,
        /// Ordered columns.
        columns: Vec<ColumnDef>,
    },
    /// Inserts one relational row.
    Insert {
        /// Table name.
        table: String,
        /// Column names.
        columns: Vec<String>,
        /// Literal values.
        values: Vec<Literal>,
    },
    /// Selects relational rows.
    Select {
        /// Table name.
        table: String,
        /// Optional predicate.
        filter: Option<Expr>,
    },
    /// Creates an authoritative entity.
    NodeCreate {
        /// Canonical key.
        key: String,
        /// Entity label.
        label: String,
        /// Structured properties.
        properties: Vec<Assignment>,
    },
    /// Creates an entity edge.
    EdgeCreate {
        /// Source key.
        from: String,
        /// Destination key.
        to: String,
        /// Edge label.
        label: String,
        /// Whether traversal is directional.
        directed: bool,
    },
    /// Lists adjacent entities.
    Neighbors {
        /// Canonical entity key.
        key: String,
    },
    /// Stores a dense embedding on an entity.
    EmbedStore {
        /// Canonical entity key.
        key: String,
        /// Vector elements.
        values: Vec<f32>,
    },
    /// Searches globally by an entity's embedding.
    Similar {
        /// Reference entity key.
        key: String,
        /// Result count.
        top: usize,
    },
    /// Finds authoritative point and bounding-box geometries intersecting a rectangle.
    SpatialIntersects {
        /// Point x, point y, minimum x, minimum y, maximum x, and maximum y fields.
        fields: [String; 6],
        /// Inclusive minimum x, minimum y, maximum x, and maximum y query bounds.
        bounds: [f64; 4],
        /// Maximum result count.
        limit: usize,
    },
    /// Executes a structured, vector, and graph query.
    FindNode {
        /// Required label.
        label: String,
        /// Structured predicate.
        filter: Expr,
        /// Vector reference key.
        similar_to: String,
        /// Required adjacent entity key.
        connected_to: String,
        /// Result count.
        limit: usize,
    },
    /// Returns a plan without executing the nested statement.
    Explain(Box<Statement>),
}

/// Lexes source into tokens, including one final EOF token.
///
/// # Errors
///
/// Returns a span-aware diagnostic for invalid characters, numbers, or strings.
pub fn lex(source: &str) -> Result<Vec<Token>, Diagnostic> {
    Lexer::new(source).lex_all()
}

/// A source diagnostic with stable location information.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message} at line {line}, column {column}: expected {expected}")]
pub struct Diagnostic {
    source_text: String,
    span: Span,
    message: String,
    expected: String,
    line: usize,
    column: usize,
}

impl Diagnostic {
    fn new(
        source: String,
        span: Span,
        message: impl Into<String>,
        expected: impl Into<String>,
    ) -> Self {
        let (line, column) = line_column(&source, span.start.0);
        Self {
            source_text: source,
            span,
            message: message.into(),
            expected: expected.into(),
            line,
            column,
        }
    }

    /// Returns the failing byte range.
    #[must_use]
    pub const fn span(&self) -> Span {
        self.span
    }

    /// Returns the one-based line.
    #[must_use]
    pub const fn line(&self) -> usize {
        self.line
    }

    /// Returns the one-based Unicode-scalar column.
    #[must_use]
    pub const fn column(&self) -> usize {
        self.column
    }

    /// Returns the expected syntax description.
    #[must_use]
    pub fn expected(&self) -> &str {
        &self.expected
    }

    /// Renders the source line and a caret range.
    #[must_use]
    pub fn render(&self) -> String {
        let line_start = self.source_text[..self.span.start.0.min(self.source_text.len())]
            .rfind('\n')
            .map_or(0, |index| index + 1);
        let line_end = self.source_text[self.span.start.0.min(self.source_text.len())..]
            .find('\n')
            .map_or(self.source_text.len(), |offset| self.span.start.0 + offset);
        let line_text = &self.source_text[line_start..line_end];
        let prefix_width = self.source_text[line_start..self.span.start.0.min(line_end)]
            .chars()
            .count();
        let width = self.source_text
            [self.span.start.0.min(line_end)..self.span.end.0.min(line_end)]
            .chars()
            .count()
            .max(1);
        format!(
            "{}\n{}{} {} (expected {})",
            line_text,
            " ".repeat(prefix_width),
            "^".repeat(width),
            self.message,
            self.expected
        )
    }
}

fn line_column(source: &str, position: usize) -> (usize, usize) {
    let prefix = &source[..position.min(source.len())];
    let line = prefix.bytes().filter(|byte| *byte == b'\n').count() + 1;
    let column = prefix
        .rsplit_once('\n')
        .map_or(prefix, |(_, tail)| tail)
        .chars()
        .count()
        + 1;
    (line, column)
}

struct Lexer<'a> {
    source: &'a str,
    offset: usize,
}

impl<'a> Lexer<'a> {
    const fn new(source: &'a str) -> Self {
        Self { source, offset: 0 }
    }

    fn lex_all(mut self) -> Result<Vec<Token>, Diagnostic> {
        let mut tokens = Vec::new();
        while self.offset < self.source.len() {
            let character = self.current_char().ok_or_else(|| {
                self.error(
                    Span::new(self.offset, self.offset),
                    "unexpected end",
                    "token",
                )
            })?;
            if character.is_whitespace() {
                self.offset += character.len_utf8();
                continue;
            }
            let start = self.offset;
            let kind = if is_identifier_start(character) {
                self.identifier()
            } else if character.is_ascii_digit() {
                self.number(start)?
            } else {
                self.offset += character.len_utf8();
                match character {
                    '\'' | '"' => self.string(start, character)?,
                    '(' => TokenKind::LeftParen,
                    ')' => TokenKind::RightParen,
                    '[' => TokenKind::LeftBracket,
                    ']' => TokenKind::RightBracket,
                    ',' => TokenKind::Comma,
                    '*' => TokenKind::Star,
                    '=' => TokenKind::Equal,
                    '-' => TokenKind::Minus,
                    '<' if self.consume_char('=') => TokenKind::LessEqual,
                    '<' => TokenKind::Less,
                    '>' if self.consume_char('=') => TokenKind::GreaterEqual,
                    '>' => TokenKind::Greater,
                    _ => {
                        return Err(self.error(
                            Span::new(start, self.offset),
                            format!("unexpected character {character:?}"),
                            "query token",
                        ));
                    }
                }
            };
            tokens.push(Token {
                kind,
                span: Span::new(start, self.offset),
            });
        }
        tokens.push(Token {
            kind: TokenKind::Eof,
            span: Span::new(self.offset, self.offset),
        });
        Ok(tokens)
    }

    fn current_char(&self) -> Option<char> {
        self.source[self.offset..].chars().next()
    }

    fn consume_char(&mut self, expected: char) -> bool {
        if self.current_char() == Some(expected) {
            self.offset += expected.len_utf8();
            true
        } else {
            false
        }
    }

    fn identifier(&mut self) -> TokenKind {
        let start = self.offset;
        while let Some(character) = self.current_char() {
            if !is_identifier_continue(character) {
                break;
            }
            self.offset += character.len_utf8();
        }
        let value = &self.source[start..self.offset];
        keyword(value).unwrap_or_else(|| TokenKind::Identifier(value.to_owned()))
    }

    fn number(&mut self, start: usize) -> Result<TokenKind, Diagnostic> {
        while self
            .current_char()
            .is_some_and(|value| value.is_ascii_digit())
        {
            self.offset += 1;
        }
        let is_float = self.current_char() == Some('.')
            && self.source[self.offset + 1..]
                .chars()
                .next()
                .is_some_and(|value| value.is_ascii_digit());
        if is_float {
            self.offset += 1;
            while self
                .current_char()
                .is_some_and(|value| value.is_ascii_digit())
            {
                self.offset += 1;
            }
        }
        let text = &self.source[start..self.offset];
        if is_float {
            let value = text.parse::<f64>().map_err(|_| {
                self.error(
                    Span::new(start, self.offset),
                    "invalid float",
                    "finite float",
                )
            })?;
            if !value.is_finite() {
                return Err(self.error(
                    Span::new(start, self.offset),
                    "non-finite float",
                    "finite float",
                ));
            }
            Ok(TokenKind::Float(value))
        } else {
            text.parse::<i64>().map(TokenKind::Integer).map_err(|_| {
                self.error(
                    Span::new(start, self.offset),
                    "integer is out of range",
                    "signed 64-bit integer",
                )
            })
        }
    }

    fn string(&mut self, start: usize, quote: char) -> Result<TokenKind, Diagnostic> {
        let mut value = String::new();
        while let Some(character) = self.current_char() {
            self.offset += character.len_utf8();
            if character == quote {
                if self.current_char() == Some(quote) {
                    self.offset += quote.len_utf8();
                    value.push(quote);
                } else {
                    return Ok(TokenKind::String(value));
                }
            } else {
                value.push(character);
            }
        }
        Err(self.error(
            Span::new(start, self.offset),
            "unterminated string",
            format!("closing {quote}"),
        ))
    }

    fn error(
        &self,
        span: Span,
        message: impl Into<String>,
        expected: impl Into<String>,
    ) -> Diagnostic {
        Diagnostic::new(self.source.to_owned(), span, message, expected)
    }
}

fn is_identifier_start(character: char) -> bool {
    character == '_' || character.is_alphabetic()
}

fn is_identifier_continue(character: char) -> bool {
    is_identifier_start(character) || character.is_ascii_digit()
}

fn keyword(value: &str) -> Option<TokenKind> {
    Some(match value.to_ascii_uppercase().as_str() {
        "CREATE" => TokenKind::Create,
        "TABLE" => TokenKind::Table,
        "INSERT" => TokenKind::Insert,
        "INTO" => TokenKind::Into,
        "VALUES" => TokenKind::Values,
        "SELECT" => TokenKind::Select,
        "FROM" => TokenKind::From,
        "WHERE" => TokenKind::Where,
        "NODE" => TokenKind::Node,
        "EDGE" => TokenKind::Edge,
        "LABEL" => TokenKind::Label,
        "NEIGHBORS" => TokenKind::Neighbors,
        "EMBED" => TokenKind::Embed,
        "STORE" => TokenKind::Store,
        "SIMILAR" => TokenKind::Similar,
        "TOP" => TokenKind::Top,
        "FIND" => TokenKind::Find,
        "SPATIAL" => TokenKind::Spatial,
        "INTERSECTS" => TokenKind::Intersects,
        "USING" => TokenKind::Using,
        "BOUNDS" => TokenKind::Bounds,
        "TO" => TokenKind::To,
        "CONNECTED" => TokenKind::Connected,
        "LIMIT" => TokenKind::Limit,
        "EXPLAIN" => TokenKind::Explain,
        "SET" => TokenKind::Set,
        "DIRECTED" => TokenKind::Directed,
        "UNDIRECTED" => TokenKind::Undirected,
        "AND" => TokenKind::And,
        "OR" => TokenKind::Or,
        "NOT" => TokenKind::Not,
        "TRUE" => TokenKind::True,
        "FALSE" => TokenKind::False,
        "NULL" => TokenKind::Null,
        "INTEGER" => TokenKind::IntegerType,
        "FLOAT" => TokenKind::FloatType,
        "STRING" => TokenKind::StringType,
        "BOOL" | "BOOLEAN" => TokenKind::BoolType,
        "BYTES" => TokenKind::BytesType,
        _ => return None,
    })
}

/// Parses exactly one statement.
///
/// # Errors
///
/// Returns a span-aware diagnostic for malformed input or trailing tokens.
pub fn parse(source: &str) -> Result<Statement, Diagnostic> {
    let tokens = lex(source)?;
    Parser::new(source, tokens).parse_statement_complete()
}

/// Parses UTF-8 bytes without panicking on arbitrary input.
///
/// # Errors
///
/// Returns a diagnostic for invalid UTF-8 or invalid query syntax.
pub fn parse_bytes(source: &[u8]) -> Result<Statement, Diagnostic> {
    match std::str::from_utf8(source) {
        Ok(source) => parse(source),
        Err(error) => {
            let start = error.valid_up_to();
            Err(Diagnostic::new(
                String::from_utf8_lossy(source).into_owned(),
                Span::new(start, start.saturating_add(1).min(source.len())),
                "invalid UTF-8",
                "valid UTF-8 query text",
            ))
        }
    }
}

/// Parses one standalone expression for this course checkpoint.
///
/// # Errors
///
/// Returns a diagnostic for malformed expressions or trailing tokens.
/// This temporary exercise entry point is removed at statement closure.
pub fn parse_expression(source: &str) -> Result<Expr, Diagnostic> {
    let mut parser = Parser::new(source, lex(source)?);
    let expression = parser.expression(0)?;
    parser.expect(|kind| matches!(kind, TokenKind::Eof), "end of input")?;
    Ok(expression)
}

struct Parser<'a> {
    source: &'a str,
    tokens: Vec<Token>,
    current: usize,
}

impl<'a> Parser<'a> {
    const fn new(source: &'a str, tokens: Vec<Token>) -> Self {
        Self {
            source,
            tokens,
            current: 0,
        }
    }

    fn parse_statement_complete(mut self) -> Result<Statement, Diagnostic> {
        let statement = self.statement()?;
        self.expect(|kind| matches!(kind, TokenKind::Eof), "end of input")?;
        Ok(statement)
    }

    fn node_create(&mut self) -> Result<StatementKind, Diagnostic> {
        self.advance();
        self.expect(|kind| matches!(kind, TokenKind::Create), "CREATE")?;
        let key = self.string_value()?;
        self.expect(|kind| matches!(kind, TokenKind::Label), "LABEL")?;
        let label = self.name_or_string()?;
        let properties = if matches!(self.peek().kind, TokenKind::Set) {
            self.advance();
            self.assignments()?
        } else {
            Vec::new()
        };
        Ok(StatementKind::NodeCreate {
            key,
            label,
            properties,
        })
    }

    fn edge_create(&mut self) -> Result<StatementKind, Diagnostic> {
        self.advance();
        self.expect(|kind| matches!(kind, TokenKind::Create), "CREATE")?;
        let from = self.string_value()?;
        self.expect(|kind| matches!(kind, TokenKind::To), "TO")?;
        let to = self.string_value()?;
        self.expect(|kind| matches!(kind, TokenKind::Label), "LABEL")?;
        let label = self.name_or_string()?;
        let directed = if matches!(self.peek().kind, TokenKind::Undirected) {
            self.advance();
            false
        } else {
            if matches!(self.peek().kind, TokenKind::Directed) {
                self.advance();
            }
            true
        };
        Ok(StatementKind::EdgeCreate {
            from,
            to,
            label,
            directed,
        })
    }

    fn neighbors(&mut self) -> Result<StatementKind, Diagnostic> {
        self.advance();
        Ok(StatementKind::Neighbors {
            key: self.string_value()?,
        })
    }

    fn assignments(&mut self) -> Result<Vec<Assignment>, Diagnostic> {
        let mut values = Vec::new();
        loop {
            let start = self.peek().span;
            let name = self.identifier()?;
            self.expect(|kind| matches!(kind, TokenKind::Equal), "=")?;
            let value = self.literal()?;
            values.push(Assignment {
                name,
                value,
                span: start.join(self.previous().span),
            });
            if !matches!(self.peek().kind, TokenKind::Comma) {
                break;
            }
            self.advance();
        }
        Ok(values)
    }

    fn string_value(&mut self) -> Result<String, Diagnostic> {
        match self.advance().kind.clone() {
            TokenKind::String(value) => Ok(value),
            _ => Err(self.error_at_previous("string")),
        }
    }

    fn name_or_string(&mut self) -> Result<String, Diagnostic> {
        match self.advance().kind.clone() {
            TokenKind::Identifier(value) | TokenKind::String(value) => Ok(value),
            _ => Err(self.error_at_previous("identifier or string")),
        }
    }

    fn embed_store(&mut self) -> Result<StatementKind, Diagnostic> {
        self.advance();
        self.expect(|kind| matches!(kind, TokenKind::Store), "STORE")?;
        let key = self.string_value()?;
        self.expect(|kind| matches!(kind, TokenKind::LeftBracket), "[")?;
        let mut values = Vec::new();
        if !matches!(self.peek().kind, TokenKind::RightBracket) {
            loop {
                let negative = if matches!(self.peek().kind, TokenKind::Minus) {
                    self.advance();
                    true
                } else {
                    false
                };
                let value = match self.advance().kind {
                    TokenKind::Integer(value) => value.to_string().parse::<f32>(),
                    TokenKind::Float(value) => value.to_string().parse::<f32>(),
                    _ => return Err(self.error_at_previous("number")),
                }
                .map_err(|_| self.error_at_previous("finite 32-bit float"))?;
                let value = if negative { -value } else { value };
                if !value.is_finite() {
                    return Err(self.error_at_previous("finite 32-bit float"));
                }
                values.push(value);
                if !matches!(self.peek().kind, TokenKind::Comma) {
                    break;
                }
                self.advance();
            }
        }
        self.expect(|kind| matches!(kind, TokenKind::RightBracket), "]")?;
        Ok(StatementKind::EmbedStore { key, values })
    }

    fn similar(&mut self) -> Result<StatementKind, Diagnostic> {
        self.advance();
        let key = self.string_value()?;
        self.expect(|kind| matches!(kind, TokenKind::Top), "TOP")?;
        let top = self.usize_value()?;
        Ok(StatementKind::Similar { key, top })
    }

    fn usize_value(&mut self) -> Result<usize, Diagnostic> {
        match self.advance().kind {
            TokenKind::Integer(value) => usize::try_from(value)
                .map_err(|_| self.error_at_previous("non-negative platform-sized integer")),
            _ => Err(self.error_at_previous("non-negative integer")),
        }
    }

    fn find_node(&mut self) -> Result<StatementKind, Diagnostic> {
        self.advance();
        self.expect(|kind| matches!(kind, TokenKind::Node), "NODE")?;
        let label = self.name_or_string()?;
        self.expect(|kind| matches!(kind, TokenKind::Where), "WHERE")?;
        let filter = self.expression(0)?;
        self.expect(|kind| matches!(kind, TokenKind::Similar), "SIMILAR")?;
        self.expect(|kind| matches!(kind, TokenKind::To), "TO")?;
        let similar_to = self.string_value()?;
        self.expect(|kind| matches!(kind, TokenKind::Connected), "CONNECTED")?;
        self.expect(|kind| matches!(kind, TokenKind::To), "TO")?;
        let connected_to = self.string_value()?;
        self.expect(|kind| matches!(kind, TokenKind::Limit), "LIMIT")?;
        let limit = self.usize_value()?;
        Ok(StatementKind::FindNode {
            label,
            filter,
            similar_to,
            connected_to,
            limit,
        })
    }

    fn spatial_intersects(&mut self) -> Result<StatementKind, Diagnostic> {
        self.advance();
        self.expect(|kind| matches!(kind, TokenKind::Intersects), "INTERSECTS")?;
        self.expect(|kind| matches!(kind, TokenKind::Using), "USING")?;
        let fields = self.identifier_array::<6>()?;
        self.expect(|kind| matches!(kind, TokenKind::Bounds), "BOUNDS")?;
        self.expect(|kind| matches!(kind, TokenKind::LeftBracket), "[")?;
        let bounds = self.number_array::<4>()?;
        self.expect(|kind| matches!(kind, TokenKind::RightBracket), "]")?;
        self.expect(|kind| matches!(kind, TokenKind::Limit), "LIMIT")?;
        let limit = self.usize_value()?;
        Ok(StatementKind::SpatialIntersects {
            fields,
            bounds,
            limit,
        })
    }

    fn identifier_array<const N: usize>(&mut self) -> Result<[String; N], Diagnostic> {
        let mut values = Vec::with_capacity(N);
        for index in 0..N {
            values.push(self.identifier()?);
            if index + 1 < N {
                self.expect(|kind| matches!(kind, TokenKind::Comma), ",")?;
            }
        }
        values
            .try_into()
            .map_err(|_| self.unexpected("fixed identifier list"))
    }

    fn number_array<const N: usize>(&mut self) -> Result<[f64; N], Diagnostic> {
        let mut values = Vec::with_capacity(N);
        for index in 0..N {
            let negative = if matches!(self.peek().kind, TokenKind::Minus) {
                self.advance();
                true
            } else {
                false
            };
            let value = match self.advance().kind {
                #[allow(clippy::cast_precision_loss)]
                TokenKind::Integer(value) => value as f64,
                TokenKind::Float(value) => value,
                _ => return Err(self.error_at_previous("finite number")),
            };
            values.push(if negative { -value } else { value });
            if index + 1 < N {
                self.expect(|kind| matches!(kind, TokenKind::Comma), ",")?;
            }
        }
        values
            .try_into()
            .map_err(|_| self.unexpected("fixed numeric list"))
    }

    fn create_table(&mut self) -> Result<StatementKind, Diagnostic> {
        self.advance();
        self.expect(|kind| matches!(kind, TokenKind::Table), "TABLE")?;
        let name = self.identifier()?;
        self.expect(|kind| matches!(kind, TokenKind::LeftParen), "(")?;
        let mut columns = Vec::new();
        loop {
            let start = self.peek().span;
            let column_name = self.identifier()?;
            let kind = match self.advance().kind {
                TokenKind::IntegerType => AstColumnType::Integer,
                TokenKind::FloatType => AstColumnType::Float,
                TokenKind::StringType => AstColumnType::String,
                TokenKind::BoolType => AstColumnType::Bool,
                TokenKind::BytesType => AstColumnType::Bytes,
                _ => return Err(self.error_at_previous("column type")),
            };
            let nullable = if matches!(self.peek().kind, TokenKind::Null) {
                self.advance();
                true
            } else if matches!(self.peek().kind, TokenKind::Not) {
                self.advance();
                self.expect(|token| matches!(token, TokenKind::Null), "NULL")?;
                false
            } else {
                false
            };
            columns.push(ColumnDef {
                name: column_name,
                kind,
                nullable,
                span: start.join(self.previous().span),
            });
            if !matches!(self.peek().kind, TokenKind::Comma) {
                break;
            }
            self.advance();
        }
        self.expect(|kind| matches!(kind, TokenKind::RightParen), ")")?;
        Ok(StatementKind::CreateTable { name, columns })
    }

    fn insert(&mut self) -> Result<StatementKind, Diagnostic> {
        self.advance();
        self.expect(|kind| matches!(kind, TokenKind::Into), "INTO")?;
        let table = self.identifier()?;
        self.expect(|kind| matches!(kind, TokenKind::LeftParen), "(")?;
        let columns = self.comma_identifiers(&TokenKind::RightParen)?;
        self.expect(|kind| matches!(kind, TokenKind::Values), "VALUES")?;
        self.expect(|kind| matches!(kind, TokenKind::LeftParen), "(")?;
        let values = self.comma_literals(&TokenKind::RightParen)?;
        Ok(StatementKind::Insert {
            table,
            columns,
            values,
        })
    }

    fn select(&mut self) -> Result<StatementKind, Diagnostic> {
        self.advance();
        self.expect(|kind| matches!(kind, TokenKind::Star), "*")?;
        self.expect(|kind| matches!(kind, TokenKind::From), "FROM")?;
        let table = self.identifier()?;
        let filter = if matches!(self.peek().kind, TokenKind::Where) {
            self.advance();
            Some(self.expression(0)?)
        } else {
            None
        };
        Ok(StatementKind::Select { table, filter })
    }

    fn comma_identifiers(&mut self, closing: &TokenKind) -> Result<Vec<String>, Diagnostic> {
        let mut values = Vec::new();
        loop {
            values.push(self.identifier()?);
            if !matches!(self.peek().kind, TokenKind::Comma) {
                break;
            }
            self.advance();
        }
        self.expect(|kind| same_variant(kind, closing), closing.name())?;
        Ok(values)
    }

    fn comma_literals(&mut self, closing: &TokenKind) -> Result<Vec<Literal>, Diagnostic> {
        let mut values = Vec::new();
        loop {
            values.push(self.literal()?);
            if !matches!(self.peek().kind, TokenKind::Comma) {
                break;
            }
            self.advance();
        }
        self.expect(|kind| same_variant(kind, closing), closing.name())?;
        Ok(values)
    }

    fn literal(&mut self) -> Result<Literal, Diagnostic> {
        let minus = if matches!(self.peek().kind, TokenKind::Minus) {
            Some(self.advance().span)
        } else {
            None
        };
        let negative = minus.is_some();
        let token = self.advance().clone();
        let kind = match token.kind {
            TokenKind::Null if !negative => LiteralKind::Null,
            TokenKind::True if !negative => LiteralKind::Bool(true),
            TokenKind::False if !negative => LiteralKind::Bool(false),
            TokenKind::String(value) if !negative => LiteralKind::String(value),
            TokenKind::Integer(value) => {
                if negative {
                    LiteralKind::Integer(
                        value
                            .checked_neg()
                            .ok_or_else(|| self.error_at_previous("signed 64-bit integer"))?,
                    )
                } else {
                    LiteralKind::Integer(value)
                }
            }
            TokenKind::Float(value) => LiteralKind::Float(if negative { -value } else { value }),
            _ => return Err(self.error_at_previous("literal")),
        };
        Ok(Literal::new(
            kind,
            minus.map_or(token.span, |start| start.join(token.span)),
        ))
    }

    fn identifier(&mut self) -> Result<String, Diagnostic> {
        match self.advance().kind.clone() {
            TokenKind::Identifier(value) => Ok(value),
            _ => Err(self.error_at_previous("identifier")),
        }
    }

    fn previous(&self) -> &Token {
        &self.tokens[self.current.saturating_sub(1)]
    }

    fn error_at_previous(&self, expected: &str) -> Diagnostic {
        self.make_error(
            self.previous().span,
            format!("found {}", self.previous().kind.name()),
            expected,
        )
    }

    fn statement(&mut self) -> Result<Statement, Diagnostic> {
        let start = self.peek().span;
        let kind = match &self.peek().kind {
            TokenKind::Create => self.create_table()?,
            TokenKind::Insert => self.insert()?,
            TokenKind::Select => self.select()?,
            TokenKind::Node => self.node_create()?,
            TokenKind::Edge => self.edge_create()?,
            TokenKind::Neighbors => self.neighbors()?,
            TokenKind::Embed => self.embed_store()?,
            TokenKind::Similar => self.similar()?,
            TokenKind::Find => self.find_node()?,
            TokenKind::Spatial => self.spatial_intersects()?,
            TokenKind::Explain => {
                self.advance();
                StatementKind::Explain(Box::new(self.statement()?))
            }
            _ => return Err(self.unexpected("statement keyword")),
        };
        let end = self.previous().span;
        Ok(Statement {
            kind,
            span: start.join(end),
        })
    }

    fn expression(&mut self, minimum_binding_power: u8) -> Result<Expr, Diagnostic> {
        let mut left = self.prefix()?;
        while let Some((left_power, right_power, operator)) = infix_binding_power(&self.peek().kind)
        {
            if left_power < minimum_binding_power {
                break;
            }
            self.advance();
            let right = self.expression(right_power)?;
            let span = left.span.join(right.span);
            left = Expr {
                kind: ExprKind::Binary {
                    left: Box::new(left),
                    op: operator,
                    right: Box::new(right),
                },
                span,
            };
        }
        Ok(left)
    }

    fn prefix(&mut self) -> Result<Expr, Diagnostic> {
        let token = self.advance().clone();
        match token.kind {
            TokenKind::Identifier(value) => Ok(Expr {
                kind: ExprKind::Identifier(value),
                span: token.span,
            }),
            TokenKind::Integer(value) => Ok(literal_expr(LiteralKind::Integer(value), token.span)),
            TokenKind::Float(value) => Ok(literal_expr(LiteralKind::Float(value), token.span)),
            TokenKind::String(value) => Ok(literal_expr(LiteralKind::String(value), token.span)),
            TokenKind::True => Ok(literal_expr(LiteralKind::Bool(true), token.span)),
            TokenKind::False => Ok(literal_expr(LiteralKind::Bool(false), token.span)),
            TokenKind::Null => Ok(literal_expr(LiteralKind::Null, token.span)),
            TokenKind::Not | TokenKind::Minus => {
                let op = if matches!(token.kind, TokenKind::Not) {
                    UnaryOp::Not
                } else {
                    UnaryOp::Negate
                };
                let binding_power = if matches!(op, UnaryOp::Not) { 5 } else { 7 };
                let expr = self.expression(binding_power)?;
                let span = token.span.join(expr.span);
                Ok(Expr {
                    kind: ExprKind::Unary {
                        op,
                        expr: Box::new(expr),
                    },
                    span,
                })
            }
            TokenKind::LeftParen => {
                let mut expression = self.expression(0)?;
                let close = self.expect(|kind| matches!(kind, TokenKind::RightParen), ")")?;
                expression.span = token.span.join(close.span);
                Ok(expression)
            }
            _ => Err(self.syntax_error(token.span, "expression")),
        }
    }

    fn expect(
        &mut self,
        predicate: impl FnOnce(&TokenKind) -> bool,
        expected: &str,
    ) -> Result<Token, Diagnostic> {
        if predicate(&self.peek().kind) {
            Ok(self.advance().clone())
        } else {
            Err(self.unexpected(expected))
        }
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.current]
    }

    fn advance(&mut self) -> &Token {
        let index = self.current;
        if !matches!(self.tokens[index].kind, TokenKind::Eof) {
            self.current += 1;
        }
        &self.tokens[index]
    }

    fn unexpected(&self, expected: &str) -> Diagnostic {
        self.make_error(
            self.peek().span,
            format!("found {}", self.peek().kind.name()),
            expected,
        )
    }

    fn syntax_error(&self, span: Span, expected: &str) -> Diagnostic {
        self.make_error(span, "invalid syntax", expected)
    }

    fn make_error(
        &self,
        span: Span,
        message: impl Into<String>,
        expected: impl Into<String>,
    ) -> Diagnostic {
        Diagnostic::new(self.source.to_owned(), span, message, expected)
    }
}

fn same_variant(left: &TokenKind, right: &TokenKind) -> bool {
    std::mem::discriminant(left) == std::mem::discriminant(right)
}

fn literal_expr(kind: LiteralKind, span: Span) -> Expr {
    Expr {
        kind: ExprKind::Literal(Literal::new(kind, span)),
        span,
    }
}

fn infix_binding_power(kind: &TokenKind) -> Option<(u8, u8, BinaryOp)> {
    Some(match kind {
        TokenKind::Or => (1, 2, BinaryOp::Or),
        TokenKind::And => (3, 4, BinaryOp::And),
        TokenKind::Equal => (5, 6, BinaryOp::Equal),
        TokenKind::Less => (5, 6, BinaryOp::Less),
        TokenKind::LessEqual => (5, 6, BinaryOp::LessEqual),
        TokenKind::Greater => (5, 6, BinaryOp::Greater),
        TokenKind::GreaterEqual => (5, 6, BinaryOp::GreaterEqual),
        _ => return None,
    })
}

impl fmt::Display for Statement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            StatementKind::CreateTable { name, columns } => {
                write_create_table(formatter, name, columns)
            }
            StatementKind::Insert {
                table,
                columns,
                values,
            } => {
                write!(
                    formatter,
                    "INSERT INTO {table} ({}) VALUES (",
                    columns.join(", ")
                )?;
                write_literals(formatter, values)?;
                formatter.write_char(')')
            }
            StatementKind::Select { table, filter } => {
                write!(formatter, "SELECT * FROM {table}")?;
                if let Some(filter) = filter {
                    write!(formatter, " WHERE {filter}")?;
                }
                Ok(())
            }
            StatementKind::NodeCreate {
                key,
                label,
                properties,
            } => {
                write!(formatter, "NODE CREATE {} LABEL {label}", quote(key))?;
                if !properties.is_empty() {
                    formatter.write_str(" SET ")?;
                    for (index, assignment) in properties.iter().enumerate() {
                        if index > 0 {
                            formatter.write_str(", ")?;
                        }
                        write!(
                            formatter,
                            "{} = {}",
                            assignment.name,
                            DisplayLiteral(&assignment.value)
                        )?;
                    }
                }
                Ok(())
            }
            StatementKind::EdgeCreate {
                from,
                to,
                label,
                directed,
            } => write!(
                formatter,
                "EDGE CREATE {} TO {} LABEL {label} {}",
                quote(from),
                quote(to),
                if *directed { "DIRECTED" } else { "UNDIRECTED" }
            ),
            StatementKind::Neighbors { key } => write!(formatter, "NEIGHBORS {}", quote(key)),
            StatementKind::EmbedStore { key, values } => {
                write!(formatter, "EMBED STORE {} [", quote(key))?;
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str(", ")?;
                    }
                    write!(formatter, "{value}")?;
                }
                formatter.write_char(']')
            }
            StatementKind::Similar { key, top } => {
                write!(formatter, "SIMILAR {} TOP {top}", quote(key))
            }
            StatementKind::SpatialIntersects {
                fields,
                bounds,
                limit,
            } => write!(
                formatter,
                "SPATIAL INTERSECTS USING {} BOUNDS [{:?}, {:?}, {:?}, {:?}] LIMIT {limit}",
                fields.join(", "),
                bounds[0],
                bounds[1],
                bounds[2],
                bounds[3]
            ),
            StatementKind::FindNode {
                label,
                filter,
                similar_to,
                connected_to,
                limit,
            } => write!(
                formatter,
                "FIND NODE {label} WHERE {filter} SIMILAR TO {} CONNECTED TO {} LIMIT {limit}",
                quote(similar_to),
                quote(connected_to)
            ),
            StatementKind::Explain(statement) => write!(formatter, "EXPLAIN {statement}"),
        }
    }
}

fn write_create_table(
    formatter: &mut fmt::Formatter<'_>,
    name: &str,
    columns: &[ColumnDef],
) -> fmt::Result {
    write!(formatter, "CREATE TABLE {name} (")?;
    for (index, column) in columns.iter().enumerate() {
        if index > 0 {
            formatter.write_str(", ")?;
        }
        write!(
            formatter,
            "{} {}",
            column.name,
            column_type_name(column.kind)
        )?;
        formatter.write_str(if column.nullable {
            " NULL"
        } else {
            " NOT NULL"
        })?;
    }
    formatter.write_char(')')
}

impl fmt::Display for Expr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ExprKind::Identifier(value) => formatter.write_str(value),
            ExprKind::Literal(value) => write!(formatter, "{}", DisplayLiteral(value)),
            ExprKind::Unary { op, expr } => match op {
                UnaryOp::Not => write!(formatter, "NOT ({expr})"),
                UnaryOp::Negate => write!(formatter, "-({expr})"),
            },
            ExprKind::Binary { left, op, right } => {
                write!(formatter, "({left} {} {right})", binary_name(*op))
            }
        }
    }
}

struct DisplayLiteral<'a>(&'a Literal);

impl fmt::Display for DisplayLiteral<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0.kind {
            LiteralKind::Null => formatter.write_str("NULL"),
            LiteralKind::Bool(value) => formatter.write_str(if *value { "TRUE" } else { "FALSE" }),
            LiteralKind::Integer(value) => write!(formatter, "{value}"),
            LiteralKind::Float(value) => write!(formatter, "{value:?}"),
            LiteralKind::String(value) => formatter.write_str(&quote(value)),
        }
    }
}

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn write_literals(formatter: &mut fmt::Formatter<'_>, values: &[Literal]) -> fmt::Result {
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            formatter.write_str(", ")?;
        }
        write!(formatter, "{}", DisplayLiteral(value))?;
    }
    Ok(())
}

const fn column_type_name(kind: AstColumnType) -> &'static str {
    match kind {
        AstColumnType::Integer => "INTEGER",
        AstColumnType::Float => "FLOAT",
        AstColumnType::String => "STRING",
        AstColumnType::Bool => "BOOL",
        AstColumnType::Bytes => "BYTES",
    }
}

const fn binary_name(operator: BinaryOp) -> &'static str {
    match operator {
        BinaryOp::Equal => "=",
        BinaryOp::Less => "<",
        BinaryOp::LessEqual => "<=",
        BinaryOp::Greater => ">",
        BinaryOp::GreaterEqual => ">=",
        BinaryOp::And => "AND",
        BinaryOp::Or => "OR",
    }
}
