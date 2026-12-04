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
            "expression string must be 1..=4096 UTF-8 bytes".into(),
        ));
    }
    let mut lexer = Lexer::new(input);
    let mut tokens = Vec::new();
    while let Some(token) = lexer.next_token()? {
        tokens.push(token);
    }
    if tokens.is_empty() {
        return Err(Error::InvalidArgument(
            "expression contains no tokens".into(),
        ));
    }
    Ok(tokens)
}

struct Lexer<'a> {
    input: &'a str,
    bytes: &'a [u8],
    idx: usize,
}

impl<'a> Lexer<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            idx: 0,
        }
    }

    fn skip_whitespace(&mut self) {
        while self.idx < self.bytes.len() && self.bytes[self.idx].is_ascii_whitespace() {
            self.idx += 1;
        }
    }

    fn next_token(&mut self) -> Result<Option<Token>> {
        self.skip_whitespace();
        if self.idx >= self.bytes.len() {
            return Ok(None);
        }
        let pos = self.idx;
        let b = self.bytes[pos];
        if let Some(kind) = single_char_token(b) {
            self.idx += 1;
            return Ok(Some(Token { kind, pos }));
        }
        let kind = match b {
            b'<' => self.scan_lt(),
            b'>' => self.scan_gt(),
            b'#' | b':' => self.scan_placeholder(b == b'#')?,
            b'0'..=b'9' => self.scan_integer()?,
            _ if is_ident_start(b) => self.scan_ident(),
            _ => {
                return Err(Error::InvalidArgument(
                    "unexpected character in expression".into(),
                ));
            }
        };
        Ok(Some(Token { kind, pos }))
    }

    fn scan_lt(&mut self) -> TokenKind {
        match self.bytes.get(self.idx + 1) {
            Some(&b'=') => {
                self.idx += 2;
                TokenKind::Le
            }
            Some(&b'>') => {
                self.idx += 2;
                TokenKind::Ne
            }
            _ => {
                self.idx += 1;
                TokenKind::Lt
            }
        }
    }

    fn scan_gt(&mut self) -> TokenKind {
        if self.bytes.get(self.idx + 1) == Some(&b'=') {
            self.idx += 2;
            TokenKind::Ge
        } else {
            self.idx += 1;
            TokenKind::Gt
        }
    }

    fn scan_placeholder(&mut self, is_name: bool) -> Result<TokenKind> {
        let pos = self.idx;
        self.idx += 1;
        let start = self.idx;
        while self.idx < self.bytes.len() && is_ident_continue(self.bytes[self.idx]) {
            self.idx += 1;
        }
        if self.idx == start {
            return Err(Error::InvalidArgument(
                "empty expression attribute placeholder".into(),
            ));
        }
        let full = self.input[pos..self.idx].to_owned();
        Ok(if is_name {
            TokenKind::AttrName(full)
        } else {
            TokenKind::AttrValue(full)
        })
    }

    fn scan_integer(&mut self) -> Result<TokenKind> {
        let start = self.idx;
        while self.idx < self.bytes.len() && self.bytes[self.idx].is_ascii_digit() {
            self.idx += 1;
        }
        if self.idx < self.bytes.len() && is_ident_continue(self.bytes[self.idx]) {
            return Err(Error::InvalidArgument(
                "identifier cannot start with an ASCII digit".into(),
            ));
        }
        let val = self.input[start..self.idx]
            .parse::<usize>()
            .map_err(|_| Error::InvalidArgument("invalid list index integer".into()))?;
        Ok(TokenKind::Int(val))
    }

    fn scan_ident(&mut self) -> TokenKind {
        let start = self.idx;
        self.idx += 1;
        while self.idx < self.bytes.len() && is_ident_continue(self.bytes[self.idx]) {
            self.idx += 1;
        }
        TokenKind::Ident(self.input[start..self.idx].to_owned())
    }
}

const fn single_char_token(b: u8) -> Option<TokenKind> {
    match b {
        b'.' => Some(TokenKind::Dot),
        b',' => Some(TokenKind::Comma),
        b'(' => Some(TokenKind::LParen),
        b')' => Some(TokenKind::RParen),
        b'[' => Some(TokenKind::LBracket),
        b']' => Some(TokenKind::RBracket),
        b'+' => Some(TokenKind::Plus),
        b'-' => Some(TokenKind::Minus),
        b'=' => Some(TokenKind::Eq),
        _ => None,
    }
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
