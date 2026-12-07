//! Pure-Rust SQL lexer, AST, and recursive-descent parser (zero external parser crates).

pub mod ast;
pub mod parser;
pub mod token;

pub use ast::Statement;
pub use parser::{parse_expr_str, parse_sql};
