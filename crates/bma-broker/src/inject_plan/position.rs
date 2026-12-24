//! [`Position`]: a place in the request a rule fills.

use std::fmt;

/// A place in the request a rule fills. Two rules never fill the same one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Position {
    /// A header, lowercase.
    Header(String),
    /// A query parameter.
    Query(String),
    /// A path segment by index.
    Path(u16),
    /// A JSON body pointer.
    Json(String),
    /// A form body field.
    Form(String),
    /// The SQL login.
    SqlLogin,
}

impl Position {
    /// True for a place in the request body.
    #[must_use]
    pub const fn in_body(&self) -> bool {
        matches!(self, Position::Json(_) | Position::Form(_))
    }

    /// True when filling one would overwrite the other: the same place, or JSON pointers where
    /// one is inside the other.
    #[must_use]
    pub fn overlaps(&self, other: &Position) -> bool {
        match (self, other) {
            (Position::Json(a), Position::Json(b)) => inside(a, b) || inside(b, a),
            _ => self == other,
        }
    }
}

fn inside(outer: &str, inner: &str) -> bool {
    inner == outer
        || inner
            .strip_prefix(outer)
            .is_some_and(|r| r.starts_with('/'))
}

/// `header:authorization`, `query:api_key`, `path:0`, `json:/auth/token`, `form:password`,
/// `sql_login`: the text a refusal's `meta.allowed` carries.
impl fmt::Display for Position {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Position::Header(name) => write!(f, "header:{name}"),
            Position::Query(name) => write!(f, "query:{name}"),
            Position::Path(index) => write!(f, "path:{index}"),
            Position::Json(pointer) => write!(f, "json:{pointer}"),
            Position::Form(name) => write!(f, "form:{name}"),
            Position::SqlLogin => f.write_str("sql_login"),
        }
    }
}
