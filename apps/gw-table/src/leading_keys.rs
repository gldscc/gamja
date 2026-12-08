//! Lazy `dynamodb:LeadingKeys` partition-key extraction for DynamoDB JSON 1.0 requests.

use crate::{
    coordinator_2pc::PartitionExecutor,
    mapper::{TableOpSpec, TargetOp},
};
use contracts::table::{
    AttributeType, KeyAttribute, KeyScalar, MAX_EXPR_BYTES, TableSchema,
    json_codec::decode_attr_value,
};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Extract deduplicated partition key string values for `table_name` under `op`.
pub(crate) fn extract_for_table(
    op: TargetOp,
    table_name: &str,
    body: &Value,
    executor: &dyn PartitionExecutor,
) -> model::Result<Vec<String>> {
    let schema = match executor.resolve_schema(table_name) {
        Ok(s) => s,
        Err(err) if op == TargetOp::Query => {
            return Err(model::Error::invalid_input(
                "query leading key schema resolution",
                format!("table '{table_name}': {}", err.message),
            ));
        }
        Err(_) => return Ok(Vec::new()),
    };
    let Some(obj) = body.as_object() else {
        if op == TargetOp::Query {
            return Err(model::Error::invalid_input(
                "query leading key extraction",
                "Query request body must be a JSON object",
            ));
        }
        return Ok(Vec::new());
    };
    let mut keys = BTreeSet::new();
    TableOpSpec::for_op(op).extract_leading_keys(obj, table_name, &schema, &mut keys)?;
    Ok(keys.into_iter().collect())
}

pub(crate) fn no_leading_keys(
    _: &Map<String, Value>,
    _: &str,
    _: &TableSchema,
    _: &mut BTreeSet<String>,
) -> model::Result<()> {
    Ok(())
}

pub(crate) fn extract_put_keys(
    obj: &Map<String, Value>,
    _: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) -> model::Result<()> {
    if let Some(item) = obj.get("Item").and_then(Value::as_object) {
        collect_pk(item, &schema.key_schema.partition_key.name, out);
    }
    Ok(())
}

pub(crate) fn extract_key_attr_pk(
    obj: &Map<String, Value>,
    _: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) -> model::Result<()> {
    if let Some(key) = obj.get("Key").and_then(Value::as_object) {
        collect_pk(key, &schema.key_schema.partition_key.name, out);
    }
    Ok(())
}

pub(crate) fn extract_query_op_keys(
    obj: &Map<String, Value>,
    _: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) -> model::Result<()> {
    let pk_val = resolve_query_partition_key(obj, schema)?;
    out.insert(pk_val);
    Ok(())
}

fn collect_pk(map: &Map<String, Value>, pk_name: &str, out: &mut BTreeSet<String>) {
    if let Some(val) = map.get(pk_name)
        && let Some((_, scalar)) = attr_json_to_typed_key(val)
    {
        out.insert(scalar.to_owned());
    }
}

fn attr_json_to_typed_key(val: &Value) -> Option<(&str, &str)> {
    let obj = val.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    let (tag, inner) = obj.iter().next()?;
    if matches!(tag.as_str(), "S" | "N" | "B") {
        return inner.as_str().map(|s| (tag.as_str(), s));
    }
    None
}

const MAX_KEY_COND_PAREN_DEPTH: usize = 16;

fn effective_pk_attr<'a>(
    schema: &'a TableSchema,
    index_name: Option<&str>,
) -> Option<&'a KeyAttribute> {
    match index_name {
        Some(idx) if schema.lsis.iter().any(|l| l.name == idx) => {
            Some(&schema.key_schema.partition_key)
        }
        Some(idx) => schema
            .gsis
            .iter()
            .find(|g| g.name == idx)
            .map(|g| &g.key_schema.partition_key),
        None => Some(&schema.key_schema.partition_key),
    }
}

fn decode_key_scalar(
    val: &Value,
    expected_kind: AttributeType,
    op: &'static str,
) -> model::Result<KeyScalar> {
    let attr = decode_attr_value(val).map_err(|e| model::Error::invalid_input(op, e))?;
    attr.as_key_scalar(expected_kind)
        .map_err(|e| model::Error::invalid_input(op, e))
}

/// Resolve the effective Query partition key from `KeyConditionExpression` alone,
/// and separately validate that any supplied `ExclusiveStartKey` agrees with it.
pub(crate) fn resolve_query_partition_key(
    obj: &Map<String, Value>,
    schema: &TableSchema,
) -> model::Result<String> {
    let index_name = match obj.get("IndexName") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => {
            return Err(model::Error::invalid_input(
                "query leading key extraction",
                "Query IndexName must be a string",
            ));
        }
    };
    let Some(pk_attr) = effective_pk_attr(schema, index_name) else {
        return Err(model::Error::invalid_input(
            "query leading key extraction",
            "unknown Query IndexName",
        ));
    };
    let Some(pk_json_val) = extract_query_expr_pk(obj, &pk_attr.name) else {
        return Err(model::Error::invalid_input(
            "query leading key extraction",
            "unable to resolve Query partition key equality predicate",
        ));
    };
    let pk_scalar = decode_key_scalar(pk_json_val, pk_attr.kind, "query leading key extraction")?;
    let Some((_, pk_auth_key)) = attr_json_to_typed_key(pk_json_val) else {
        return Err(model::Error::invalid_input(
            "query leading key extraction",
            "unable to resolve Query partition key equality predicate",
        ));
    };
    validate_query_cursor_partition(obj, pk_attr, &pk_scalar)?;
    Ok(pk_auth_key.to_owned())
}

fn validate_query_cursor_partition(
    obj: &Map<String, Value>,
    pk_attr: &KeyAttribute,
    expected_pk: &KeyScalar,
) -> model::Result<()> {
    let Some(start_key_val) = obj.get("ExclusiveStartKey") else {
        return Ok(());
    };
    let Some(start_key) = start_key_val.as_object() else {
        return Err(model::Error::invalid_input(
            "query cursor validation",
            "ExclusiveStartKey must be a JSON object",
        ));
    };
    let Some(cursor_json_val) = start_key.get(&pk_attr.name) else {
        return Err(model::Error::invalid_input(
            "query cursor validation",
            format!(
                "ExclusiveStartKey is missing partition key '{}'",
                pk_attr.name
            ),
        ));
    };
    let cursor_scalar =
        decode_key_scalar(cursor_json_val, pk_attr.kind, "query cursor validation")?;
    if !cursor_scalar
        .eq_canonical(expected_pk)
        .map_err(|e| model::Error::invalid_input("query cursor validation", e))?
    {
        return Err(model::Error::invalid_input(
            "query cursor validation",
            "ExclusiveStartKey partition key does not match KeyConditionExpression",
        ));
    }
    Ok(())
}

fn extract_query_expr_pk<'a>(obj: &'a Map<String, Value>, pk_name: &str) -> Option<&'a Value> {
    let expr = obj.get("KeyConditionExpression").and_then(Value::as_str)?;
    let values = obj
        .get("ExpressionAttributeValues")
        .and_then(Value::as_object)?;
    let names = obj
        .get("ExpressionAttributeNames")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.as_str(), s)))
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();

    let tokens = tokenize_key_condition(expr)?;
    let mut parser = KeyCondParser {
        tokens: &tokens,
        pos: 0,
        names: &names,
        pk_name,
    };
    let mut clauses = Vec::with_capacity(2);
    parser.parse_expr(&mut clauses, 0)?;
    if parser.pos != parser.tokens.len() || clauses.len() > 2 {
        return None;
    }

    let mut pk_value_token = None;
    for clause in clauses {
        if let KeyClause::PkEq(val_token) = clause {
            if pk_value_token.is_some() {
                return None;
            }
            pk_value_token = Some(val_token);
        }
    }

    let val_token = pk_value_token?;
    values.get(val_token)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token<'a> {
    Ident(&'a str),
    AttrName(&'a str),
    AttrValue(&'a str),
    Eq,
    Cmp,
    LParen,
    RParen,
    Comma,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyClause<'a> {
    PkEq(&'a str),
    Other,
}

fn tokenize_key_condition(input: &str) -> Option<Vec<Token<'_>>> {
    if input.is_empty() || input.len() > MAX_EXPR_BYTES {
        return None;
    }
    let bytes = input.as_bytes();
    let mut idx = 0;
    let mut tokens = Vec::new();
    while idx < bytes.len() {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }
        let b = bytes[idx];
        let token = match b {
            b'(' => {
                idx += 1;
                Token::LParen
            }
            b')' => {
                idx += 1;
                Token::RParen
            }
            b',' => {
                idx += 1;
                Token::Comma
            }
            b'=' => {
                if bytes.get(idx + 1) == Some(&b'=') {
                    return None;
                }
                idx += 1;
                Token::Eq
            }
            b'<' => {
                idx += if matches!(bytes.get(idx + 1), Some(b'=' | b'>')) {
                    2
                } else {
                    1
                };
                Token::Cmp
            }
            b'>' => {
                idx += if bytes.get(idx + 1) == Some(&b'=') {
                    2
                } else {
                    1
                };
                Token::Cmp
            }
            b'#' | b':' => {
                let start = idx;
                idx += 1;
                let body_start = idx;
                while idx < bytes.len() && is_ident_continue(bytes[idx]) {
                    idx += 1;
                }
                if idx == body_start {
                    return None;
                }
                let slice = &input[start..idx];
                if b == b'#' {
                    Token::AttrName(slice)
                } else {
                    Token::AttrValue(slice)
                }
            }
            _ if is_ident_start(b) => {
                let start = idx;
                idx += 1;
                while idx < bytes.len() && is_ident_continue(bytes[idx]) {
                    idx += 1;
                }
                Token::Ident(&input[start..idx])
            }
            _ => return None,
        };
        tokens.push(token);
    }
    (!tokens.is_empty()).then_some(tokens)
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_reserved_keyword(ident: &str) -> bool {
    ident.eq_ignore_ascii_case("AND")
        || ident.eq_ignore_ascii_case("OR")
        || ident.eq_ignore_ascii_case("NOT")
        || ident.eq_ignore_ascii_case("BETWEEN")
}

struct KeyCondParser<'a> {
    tokens: &'a [Token<'a>],
    pos: usize,
    names: &'a BTreeMap<&'a str, &'a str>,
    pk_name: &'a str,
}

impl<'a> KeyCondParser<'a> {
    fn peek(&self) -> Option<Token<'a>> {
        self.tokens.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<Token<'a>> {
        let tok = self.peek()?;
        self.pos += 1;
        Some(tok)
    }

    fn eat_keyword(&mut self, kw: &str) -> bool {
        if let Some(Token::Ident(ident)) = self.peek()
            && ident.eq_ignore_ascii_case(kw)
        {
            self.pos += 1;
            return true;
        }
        false
    }

    fn resolve_attr_ref(&mut self) -> Option<&'a str> {
        match self.next()? {
            Token::AttrName(alias) => self.names.get(alias).copied(),
            Token::Ident(ident) if !is_reserved_keyword(ident) => Some(ident),
            _ => None,
        }
    }

    fn expect_attr_value(&mut self) -> Option<&'a str> {
        match self.next()? {
            Token::AttrValue(val) => Some(val),
            _ => None,
        }
    }

    fn parse_expr(&mut self, out: &mut Vec<KeyClause<'a>>, depth: usize) -> Option<()> {
        if depth > MAX_KEY_COND_PAREN_DEPTH {
            return None;
        }
        self.parse_clause(out, depth)?;
        while self.eat_keyword("AND") {
            self.parse_clause(out, depth)?;
        }
        Some(())
    }

    fn parse_clause(&mut self, out: &mut Vec<KeyClause<'a>>, depth: usize) -> Option<()> {
        match self.peek()? {
            Token::LParen => {
                self.pos += 1;
                self.parse_expr(out, depth + 1)?;
                if self.next() != Some(Token::RParen) {
                    return None;
                }
                Some(())
            }
            Token::Ident(fn_name)
                if fn_name.eq_ignore_ascii_case("begins_with")
                    && self.tokens.get(self.pos + 1) == Some(&Token::LParen) =>
            {
                self.pos += 2;
                let attr = self.resolve_attr_ref()?;
                if self.next() != Some(Token::Comma) {
                    return None;
                }
                let _prefix = self.expect_attr_value()?;
                if self.next() != Some(Token::RParen) {
                    return None;
                }
                if attr == self.pk_name {
                    return None;
                }
                out.push(KeyClause::Other);
                Some(())
            }
            Token::AttrValue(val_token) => {
                self.pos += 1;
                let is_eq = match self.next()? {
                    Token::Eq => true,
                    Token::Cmp => false,
                    _ => return None,
                };
                let attr = self.resolve_attr_ref()?;
                out.push(self.classify_compare(attr, is_eq, val_token)?);
                Some(())
            }
            Token::AttrName(_) | Token::Ident(_) => {
                let attr = self.resolve_attr_ref()?;
                if self.eat_keyword("BETWEEN") {
                    let _low = self.expect_attr_value()?;
                    if !self.eat_keyword("AND") {
                        return None;
                    }
                    let _high = self.expect_attr_value()?;
                    if attr == self.pk_name {
                        return None;
                    }
                    out.push(KeyClause::Other);
                    return Some(());
                }
                let is_eq = match self.next()? {
                    Token::Eq => true,
                    Token::Cmp => false,
                    _ => return None,
                };
                let val_token = self.expect_attr_value()?;
                out.push(self.classify_compare(attr, is_eq, val_token)?);
                Some(())
            }
            _ => None,
        }
    }

    fn classify_compare(
        &self,
        attr: &str,
        is_eq: bool,
        val_token: &'a str,
    ) -> Option<KeyClause<'a>> {
        if attr == self.pk_name {
            is_eq.then_some(KeyClause::PkEq(val_token))
        } else {
            Some(KeyClause::Other)
        }
    }
}

pub(crate) fn extract_batch_get_keys(
    obj: &Map<String, Value>,
    table_name: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) -> model::Result<()> {
    let Some(keys) = obj
        .get("RequestItems")
        .and_then(|ri| ri.get(table_name))
        .and_then(|entry| entry.get("Keys"))
        .and_then(Value::as_array)
    else {
        return Ok(());
    };
    let pk_name = &schema.key_schema.partition_key.name;
    for key in keys {
        if let Some(map) = key.as_object() {
            collect_pk(map, pk_name, out);
        }
    }
    Ok(())
}

pub(crate) fn extract_batch_write_keys(
    obj: &Map<String, Value>,
    table_name: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) -> model::Result<()> {
    let Some(ops) = obj
        .get("RequestItems")
        .and_then(|ri| ri.get(table_name))
        .and_then(Value::as_array)
    else {
        return Ok(());
    };
    let pk_name = &schema.key_schema.partition_key.name;
    for entry in ops {
        if let Some(item) = entry
            .get("PutRequest")
            .and_then(|r| r.get("Item"))
            .and_then(Value::as_object)
        {
            collect_pk(item, pk_name, out);
        }
        if let Some(key) = entry
            .get("DeleteRequest")
            .and_then(|r| r.get("Key"))
            .and_then(Value::as_object)
        {
            collect_pk(key, pk_name, out);
        }
    }
    Ok(())
}

pub(crate) fn extract_transact_get_keys(
    obj: &Map<String, Value>,
    table_name: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) -> model::Result<()> {
    let Some(items) = obj.get("TransactItems").and_then(Value::as_array) else {
        return Ok(());
    };
    let pk_name = &schema.key_schema.partition_key.name;
    for item in items {
        let Some(get) = item.get("Get").and_then(Value::as_object) else {
            continue;
        };
        if get.get("TableName").and_then(Value::as_str) == Some(table_name)
            && let Some(key) = get.get("Key").and_then(Value::as_object)
        {
            collect_pk(key, pk_name, out);
        }
    }
    Ok(())
}

pub(crate) fn extract_transact_write_keys(
    obj: &Map<String, Value>,
    table_name: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) -> model::Result<()> {
    let Some(items) = obj.get("TransactItems").and_then(Value::as_array) else {
        return Ok(());
    };
    let pk_name = &schema.key_schema.partition_key.name;
    for entry in items {
        let Some(map) = entry.as_object() else {
            continue;
        };
        for (kind, inner) in map {
            let Some(inner_obj) = inner.as_object() else {
                continue;
            };
            if inner_obj.get("TableName").and_then(Value::as_str) != Some(table_name) {
                continue;
            }
            let attr_field = if kind == "Put" { "Item" } else { "Key" };
            if let Some(attrs) = inner_obj.get(attr_field).and_then(Value::as_object) {
                collect_pk(attrs, pk_name, out);
            }
        }
    }
    Ok(())
}
