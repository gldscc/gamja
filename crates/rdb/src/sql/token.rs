//! Pure-Rust SQL lexer supporting PostgreSQL syntax, `$N` parameters, `::` casts,
//! JSONB `->`/`->>`, `pgvector` `<->`/`<=>`/`<#>`, string concat `||`, and comments.

use contracts::rdb::{RdbError, RdbResult};

/// Lexical token produced by [`tokenize`].
#[derive(Clone, Debug, PartialEq)]
pub enum Token {
    Ident(String),
    QuotedIdent(String),
    StringLit(String),
    IntLit(i64),
    FloatLit(f64),
    Param(usize),
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semicolon,
    Dot,
    Star,
    Plus,
    Minus,
    Slash,
    Percent,
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    DoubleColon,
    Concat,
    Arrow,
    ArrowText,
    VecL2,
    VecCosine,
    VecInner,
    Eof,
}

impl Token {
    pub fn is_kw(&self, kw: &str) -> bool {
        matches!(self, Self::Ident(s) if s.eq_ignore_ascii_case(kw))
    }

    pub fn as_ident(&self) -> Option<&str> {
        match self {
            Self::Ident(s) | Self::QuotedIdent(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn to_sql(&self) -> String {
        match self {
            Self::Ident(s) => s.clone(),
            Self::QuotedIdent(s) => format!("\"{s}\""),
            Self::StringLit(s) => format!("'{}'", s.replace('\'', "''")),
            Self::IntLit(n) => n.to_string(),
            Self::FloatLit(f) => f.to_string(),
            Self::Param(i) => format!("${i}"),
            Self::LParen => "(".into(),
            Self::RParen => ")".into(),
            Self::LBracket => "[".into(),
            Self::RBracket => "]".into(),
            Self::Comma => ",".into(),
            Self::Dot => ".".into(),
            Self::Star => "*".into(),
            Self::Plus => "+".into(),
            Self::Minus => "-".into(),
            Self::Slash => "/".into(),
            Self::Percent => "%".into(),
            Self::Eq => "=".into(),
            Self::NotEq => "!=".into(),
            Self::Lt => "<".into(),
            Self::LtEq => "<=".into(),
            Self::Gt => ">".into(),
            Self::GtEq => ">=".into(),
            Self::DoubleColon => "::".into(),
            Self::Concat => "||".into(),
            Self::Arrow => "->".into(),
            Self::ArrowText => "->>".into(),
            Self::VecL2 => "<->".into(),
            Self::VecCosine => "<=>".into(),
            Self::VecInner => "<#>".into(),
            Self::Semicolon => ";".into(),
            Self::Eof => String::new(),
        }
    }
}

/// Tokenize a PostgreSQL SQL string into a flat token stream ending with [`Token::Eof`].
pub fn tokenize(sql: &str) -> RdbResult<Vec<Token>> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut tokens = Vec::with_capacity(32);

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment `-- ...`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < len && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                return Err(RdbError::syntax("unterminated block comment"));
            }
            continue;
        }

        // Single-quoted string literal (supports '' escape and E'...' backslash escapes)
        if b == b'\'' || ((b == b'E' || b == b'e') && i + 1 < len && bytes[i + 1] == b'\'') {
            let escaped_mode = b != b'\'';
            if escaped_mode {
                i += 1;
            }
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < len {
                if escaped_mode && bytes[i] == b'\\' && i + 1 < len {
                    i += 1;
                    match bytes[i] {
                        b'n' => s.push('\n'),
                        b'r' => s.push('\r'),
                        b't' => s.push('\t'),
                        b'\\' => s.push('\\'),
                        b'\'' => s.push('\''),
                        other => {
                            s.push('\\');
                            s.push(other as char);
                        }
                    }
                    i += 1;
                    continue;
                }
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        s.push('\'');
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    let ch = sql[i..].chars().next().unwrap_or('\0');
                    s.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err(RdbError::syntax("unterminated string literal"));
            }
            tokens.push(Token::StringLit(s));
            continue;
        }

        // Double-quoted identifier
        if b == b'"' {
            i += 1;
            let mut ident = String::new();
            let mut closed = false;
            while i < len {
                if bytes[i] == b'"' {
                    if i + 1 < len && bytes[i + 1] == b'"' {
                        ident.push('"');
                        i += 2;
                    } else {
                        i += 1;
                        closed = true;
                        break;
                    }
                } else {
                    let ch = sql[i..].chars().next().unwrap_or('\0');
                    ident.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err(RdbError::syntax("unterminated quoted identifier"));
            }
            tokens.push(Token::QuotedIdent(ident));
            continue;
        }

        // Dollar-quoted string `$$...$$` or positional parameter `$1`
        if b == b'$' {
            if i + 1 < len && bytes[i + 1] == b'$' {
                i += 2;
                let start = i;
                let mut found = None;
                while i + 1 < len {
                    if bytes[i] == b'$' && bytes[i + 1] == b'$' {
                        found = Some(i);
                        break;
                    }
                    i += 1;
                }
                let end = found
                    .ok_or_else(|| RdbError::syntax("unterminated $$ dollar-quoted string"))?;
                tokens.push(Token::StringLit(sql[start..end].to_owned()));
                i = end + 2;
                continue;
            }
            if i + 1 < len && bytes[i + 1].is_ascii_digit() {
                i += 1;
                let start = i;
                while i < len && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let idx = sql[start..i]
                    .parse::<usize>()
                    .map_err(|_| RdbError::syntax("invalid parameter placeholder"))?;
                if idx == 0 {
                    return Err(RdbError::syntax("parameter placeholders start at $1"));
                }
                tokens.push(Token::Param(idx));
                continue;
            }
            return Err(RdbError::syntax("unexpected '$' in SQL"));
        }

        // Numeric literal
        if b.is_ascii_digit() {
            let start = i;
            let mut is_float = false;
            while i < len && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i < len && bytes[i] == b'.' && (i + 1 < len && bytes[i + 1].is_ascii_digit()) {
                is_float = true;
                i += 1;
                while i < len && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            if i < len && (bytes[i] == b'e' || bytes[i] == b'E') {
                is_float = true;
                i += 1;
                if i < len && (bytes[i] == b'+' || bytes[i] == b'-') {
                    i += 1;
                }
                while i < len && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let raw = &sql[start..i];
            if is_float {
                let v = raw
                    .parse::<f64>()
                    .map_err(|_| RdbError::syntax(format!("invalid float literal '{raw}'")))?;
                tokens.push(Token::FloatLit(v));
            } else {
                let v = raw
                    .parse::<i64>()
                    .map_err(|_| RdbError::syntax(format!("invalid integer literal '{raw}'")))?;
                tokens.push(Token::IntLit(v));
            }
            continue;
        }

        // Unquoted identifier or keyword
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            tokens.push(Token::Ident(sql[start..i].to_owned()));
            continue;
        }

        // Multi-character operators
        if i + 2 < len {
            match &bytes[i..i + 3] {
                b"<->" => {
                    tokens.push(Token::VecL2);
                    i += 3;
                    continue;
                }
                b"<=>" => {
                    tokens.push(Token::VecCosine);
                    i += 3;
                    continue;
                }
                b"<#>" => {
                    tokens.push(Token::VecInner);
                    i += 3;
                    continue;
                }
                b"->>" => {
                    tokens.push(Token::ArrowText);
                    i += 3;
                    continue;
                }
                _ => {}
            }
        }
        if i + 1 < len {
            match &bytes[i..i + 2] {
                b"::" => {
                    tokens.push(Token::DoubleColon);
                    i += 2;
                    continue;
                }
                b"||" => {
                    tokens.push(Token::Concat);
                    i += 2;
                    continue;
                }
                b"->" => {
                    tokens.push(Token::Arrow);
                    i += 2;
                    continue;
                }
                b"!=" | b"<>" => {
                    tokens.push(Token::NotEq);
                    i += 2;
                    continue;
                }
                b"<=" => {
                    tokens.push(Token::LtEq);
                    i += 2;
                    continue;
                }
                b">=" => {
                    tokens.push(Token::GtEq);
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }

        // Single-character punctuation/operators
        let tok = match b {
            b'(' => Token::LParen,
            b')' => Token::RParen,
            b'[' => Token::LBracket,
            b']' => Token::RBracket,
            b',' => Token::Comma,
            b';' => Token::Semicolon,
            b'.' => Token::Dot,
            b'*' => Token::Star,
            b'+' => Token::Plus,
            b'-' => Token::Minus,
            b'/' => Token::Slash,
            b'%' => Token::Percent,
            b'=' => Token::Eq,
            b'<' => Token::Lt,
            b'>' => Token::Gt,
            other => {
                return Err(RdbError::syntax(format!(
                    "unexpected character '{}' in SQL",
                    other as char
                )));
            }
        };
        tokens.push(tok);
        i += 1;
    }

    tokens.push(Token::Eof);
    Ok(tokens)
}
