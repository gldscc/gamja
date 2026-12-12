//! Compiled AST types for DynamoDB-compatible condition, filter, key, and update expressions.

use contracts::table::KeyScalar;
use std::fmt;

/// Single segment of an attribute document path (`a.b[0].c`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathSegment {
    Attr(String),
    Index(usize),
}

/// Validated document path starting at a top-level attribute name.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AttrPath(pub Vec<PathSegment>);

impl AttrPath {
    /// Returns the top-level attribute name of this path.
    pub fn top_attr(&self) -> Option<&str> {
        match self.0.first() {
            Some(PathSegment::Attr(name)) => Some(name.as_str()),
            _ => None,
        }
    }

    /// Returns `true` if `self` is a prefix of (or equal to) `other`.
    pub fn is_prefix_of(&self, other: &Self) -> bool {
        self.0.len() <= other.0.len() && self.0.iter().zip(&other.0).all(|(a, b)| a == b)
    }

    /// Returns `true` if `self` and `other` refer to overlapping document locations.
    pub fn overlaps(&self, other: &Self) -> bool {
        self.is_prefix_of(other) || other.is_prefix_of(self)
    }
}

impl fmt::Display for AttrPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (idx, seg) in self.0.iter().enumerate() {
            match seg {
                PathSegment::Attr(name) => {
                    if idx > 0 {
                        f.write_str(".")?;
                    }
                    f.write_str(name)?;
                }
                PathSegment::Index(i) => write!(f, "[{i}]")?,
            }
        }
        Ok(())
    }
}

/// Expression operand appearing in comparisons, `BETWEEN`, `IN`, or function arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    Path(AttrPath),
    Value(String),
    Size(AttrPath),
}

/// Binary comparison operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Comparator {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Comparator {
    pub const fn flip(self) -> Self {
        match self {
            Self::Eq => Self::Eq,
            Self::Ne => Self::Ne,
            Self::Lt => Self::Gt,
            Self::Le => Self::Ge,
            Self::Gt => Self::Lt,
            Self::Ge => Self::Le,
        }
    }
}

/// Boolean condition AST node for `ConditionExpression`, `FilterExpression`, and `KeyCondition`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConditionNode {
    Compare {
        lhs: Operand,
        op: Comparator,
        rhs: Operand,
    },
    Between {
        operand: Operand,
        low: Operand,
        high: Operand,
    },
    In {
        operand: Operand,
        list: Vec<Operand>,
    },
    AttrExists(AttrPath),
    AttrNotExists(AttrPath),
    AttrType {
        path: AttrPath,
        kind: Operand,
    },
    BeginsWith {
        path: AttrPath,
        prefix: Operand,
    },
    Contains {
        path: AttrPath,
        operand: Operand,
    },
    And(Box<ConditionNode>, Box<ConditionNode>),
    Or(Box<ConditionNode>, Box<ConditionNode>),
    Not(Box<ConditionNode>),
}

/// Right-hand-side expression inside a `SET` update action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateValueExpr {
    Path(AttrPath),
    Value(String),
    IfNotExists {
        path: AttrPath,
        fallback: Box<UpdateValueExpr>,
    },
    ListAppend {
        first: Box<UpdateValueExpr>,
        second: Box<UpdateValueExpr>,
    },
    Plus(Box<UpdateValueExpr>, Box<UpdateValueExpr>),
    Minus(Box<UpdateValueExpr>, Box<UpdateValueExpr>),
}

/// `SET path = value` action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetAction {
    pub path: AttrPath,
    pub value: UpdateValueExpr,
}

/// `ADD path :value` action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddAction {
    pub path: AttrPath,
    pub value: String,
}

/// `DELETE path :subset` action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteAction {
    pub path: AttrPath,
    pub value: String,
}

/// Compiled `UpdateExpression` clauses validated for non-overlapping mutated paths.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct UpdatePlan {
    pub sets: Vec<SetAction>,
    pub removes: Vec<AttrPath>,
    pub adds: Vec<AddAction>,
    pub deletes: Vec<DeleteAction>,
}

impl UpdatePlan {
    /// Borrows the target paths of all update actions.
    pub fn paths(&self) -> impl Iterator<Item = &AttrPath> {
        self.sets
            .iter()
            .map(|action| &action.path)
            .chain(&self.removes)
            .chain(self.adds.iter().map(|action| &action.path))
            .chain(self.deletes.iter().map(|action| &action.path))
    }
}

/// Extracted sort-key predicate from a `KeyConditionExpression`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SortKeyCondition {
    Eq(KeyScalar),
    Lt(KeyScalar),
    Le(KeyScalar),
    Gt(KeyScalar),
    Ge(KeyScalar),
    Between { low: KeyScalar, high: KeyScalar },
    BeginsWith(KeyScalar),
}

/// Extracted primary + optional sort key condition for `QueryReq` index scans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedKeyCondition {
    pub pk: KeyScalar,
    pub sk: Option<SortKeyCondition>,
}
