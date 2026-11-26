//! Lexical scanner for DynamoDB-compatible expressions.

use contracts::table::MAX_EXPR_BYTES;
use model::{Error, Result};

/// Token kind produced by [`tokenize`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    AttrName(String),
    AttrValue(String),
    Int(usize),
    Dot,
    Comma,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Plus,
    Minus,
}

/// Lexed token with byte offset in the source expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub pos: usize,
}

/// Tokenizes a DynamoDB-compatible expression string.
pub fn tokenize(input: &str) -> Result<Vec<Token>> {
    if input.is_empty() || input.len() > MAX_EXPR_BYTES {
        return Err(Error::InvalidArgument(
            "expression string must be 1..=4096 UTF-8 bytes",
        ));
    }
    let bytes = input.as_bytes();
    let mut tokens = Vec::new();
    let mut idx = 0usize;

    while idx < bytes.len() {
        let b = bytes[idx];
        if b.is_ascii_whitespace() {
            idx += 1;
            continue;
        }
        let pos = idx;
        match b {
            b'.' => {
                tokens.push(Token {
                    kind: TokenKind::Dot,
                    pos,
                });
                idx += 1;
            }
            b',' => {
                tokens.push(Token {
                    kind: TokenKind::Comma,
                    pos,
                });
                idx += 1;
            }
            b'(' => {
                tokens.push(Token {
                    kind: TokenKind::LParen,
                    pos,
                });
                idx += 1;
            }
            b')' => {
                tokens.push(Token {
                    kind: TokenKind::RParen,
                    pos,
                });
                idx += 1;
            }
            b'[' => {
                tokens.push(Token {
                    kind: TokenKind::LBracket,
                    pos,
                });
                idx += 1;
            }
            b']' => {
                tokens.push(Token {
                    kind: TokenKind::RBracket,
                    pos,
                });
                idx += 1;
            }
            b'+' => {
                tokens.push(Token {
                    kind: TokenKind::Plus,
                    pos,
                });
                idx += 1;
            }
            b'-' => {
                tokens.push(Token {
                    kind: TokenKind::Minus,
                    pos,
                });
                idx += 1;
            }
            b'=' => {
                tokens.push(Token {
                    kind: TokenKind::Eq,
                    pos,
                });
                idx += 1;
            }
            b'<' => {
                if bytes.get(idx + 1) == Some(&b'=') {
                    tokens.push(Token {
                        kind: TokenKind::Le,
                        pos,
                    });
                    idx += 2;
                } else if bytes.get(idx + 1) == Some(&b'>') {
                    tokens.push(Token {
                        kind: TokenKind::Ne,
                        pos,
                    });
                    idx += 2;
                } else {
                    tokens.push(Token {
                        kind: TokenKind::Lt,
                        pos,
                    });
                    idx += 1;
                }
            }
            b'>' => {
                if bytes.get(idx + 1) == Some(&b'=') {
                    tokens.push(Token {
                        kind: TokenKind::Ge,
                        pos,
                    });
                    idx += 2;
                } else {
                    tokens.push(Token {
                        kind: TokenKind::Gt,
                        pos,
                    });
                    idx += 1;
                }
            }
            b'#' | b':' => {
                let is_name = b == b'#';
                idx += 1;
                let start = idx;
                while idx < bytes.len() && is_ident_continue(bytes[idx]) {
                    idx += 1;
                }
                if idx == start {
                    return Err(Error::InvalidArgument(
                        "empty expression attribute placeholder",
                    ));
                }
                let full = input[pos..idx].to_owned();
                tokens.push(Token {
                    kind: if is_name {
                        TokenKind::AttrName(full)
                    } else {
                        TokenKind::AttrValue(full)
                    },
                    pos,
                });
            }
            b'0'..=b'9' => {
                let start = idx;
                while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                    idx += 1;
                }
                if idx < bytes.len() && is_ident_continue(bytes[idx]) {
                    return Err(Error::InvalidArgument(
                        "identifier cannot start with an ASCII digit",
                    ));
                }
                let val = input[start..idx]
                    .parse::<usize>()
                    .map_err(|_| Error::InvalidArgument("invalid list index integer"))?;
                tokens.push(Token {
                    kind: TokenKind::Int(val),
                    pos,
                });
            }
            _ if is_ident_start(b) => {
                let start = idx;
                idx += 1;
                while idx < bytes.len() && is_ident_continue(bytes[idx]) {
                    idx += 1;
                }
                tokens.push(Token {
                    kind: TokenKind::Ident(input[start..idx].to_owned()),
                    pos,
                });
            }
            _ => {
                return Err(Error::InvalidArgument("unexpected character in expression"));
            }
        }
    }

    if tokens.is_empty() {
        return Err(Error::InvalidArgument("expression contains no tokens"));
    }
    Ok(tokens)
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
