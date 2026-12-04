//! Recursive-descent parser for condition, filter, key, projection, and update expressions.

use super::{
    ast::{
        AddAction, AttrPath, Comparator, ConditionNode, DeleteAction, Operand, PathSegment,
        SetAction, UpdatePlan, UpdateValueExpr,
    },
    lexer::{Token, TokenKind, tokenize},
};
use contracts::table::{AttributeValue, MAX_ATTRIBUTE_DEPTH};
use model::{Error, Result};
use std::collections::BTreeMap;

const MAX_AST_DEPTH: usize = 64;
const MAX_IN_OPERANDS: usize = 100;

/// Parses a `ConditionExpression`, `FilterExpression`, or `KeyConditionExpression`.
pub fn parse_condition(
    expr: &str,
    names: &BTreeMap<String, String>,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<ConditionNode> {
    let tokens = tokenize(expr)?;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        names,
        values,
        depth: 0,
    };
    let node = parser.parse_or()?;
    parser.expect_eof()?;
    Ok(node)
}

/// Parses an `UpdateExpression` (`SET`, `REMOVE`, `ADD`, `DELETE`) and validates path disjointness.
pub fn parse_update(
    expr: &str,
    names: &BTreeMap<String, String>,
    values: &BTreeMap<String, AttributeValue>,
) -> Result<UpdatePlan> {
    let tokens = tokenize(expr)?;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        names,
        values,
        depth: 0,
    };
    let plan = parser.parse_update_plan()?;
    parser.expect_eof()?;
    validate_disjoint_update_paths(&plan)?;
    Ok(plan)
}

/// Parses a `ProjectionExpression` (`path1, path2, ...`).
pub fn parse_projection(expr: &str, names: &BTreeMap<String, String>) -> Result<Vec<AttrPath>> {
    let empty_values = BTreeMap::new();
    let tokens = tokenize(expr)?;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        names,
        values: &empty_values,
        depth: 0,
    };
    let mut paths = Vec::new();
    loop {
        paths.push(parser.parse_attr_path()?);
        if parser.eat_kind(&TokenKind::Comma) {
            continue;
        }
        break;
    }
    parser.expect_eof()?;
    Ok(paths)
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    names: &'a BTreeMap<String, String>,
    values: &'a BTreeMap<String, AttributeValue>,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn peek_next(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos + 1)
    }

    fn next(&mut self) -> Option<&'a Token> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    fn expect_eof(&self) -> Result<()> {
        if self.pos < self.tokens.len() {
            return Err(Error::InvalidArgument(
                "unexpected trailing tokens in expression".into(),
            ));
        }
        Ok(())
    }

    fn enter(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > MAX_AST_DEPTH {
            return Err(Error::InvalidArgument(
                "expression nesting exceeds max depth of 64".into(),
            ));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth -= 1;
    }

    fn eat_kind(&mut self, expected: &TokenKind) -> bool {
        if self.peek().is_some_and(|t| &t.kind == expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_kind(&mut self, expected: &TokenKind, msg: &'static str) -> Result<()> {
        if self.eat_kind(expected) {
            Ok(())
        } else {
            Err(Error::InvalidArgument(msg.into()))
        }
    }

    fn peek_keyword(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Token { kind: TokenKind::Ident(s), .. }) if s.eq_ignore_ascii_case(kw))
    }

    fn eat_keyword(&mut self, kw: &str) -> bool {
        if self.peek_keyword(kw) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn peek_func_call(&self, name: &str) -> bool {
        matches!(
            (self.peek(), self.peek_next()),
            (
                Some(Token { kind: TokenKind::Ident(s), .. }),
                Some(Token { kind: TokenKind::LParen, .. })
            ) if s.eq_ignore_ascii_case(name)
        )
    }

    fn resolve_attr_name(&self, placeholder: &str) -> Result<String> {
        self.names
            .get(placeholder)
            .cloned()
            .ok_or(Error::InvalidArgument(
                "expression attribute name placeholder not found".into(),
            ))
    }

    fn check_attr_value(&self, placeholder: &str) -> Result<String> {
        if !self.values.contains_key(placeholder) {
            return Err(Error::InvalidArgument(
                "expression attribute value placeholder not found".into(),
            ));
        }
        Ok(placeholder.to_owned())
    }

    fn parse_or(&mut self) -> Result<ConditionNode> {
        let mut lhs = self.parse_and()?;
        while self.eat_keyword("OR") {
            let rhs = self.parse_and()?;
            lhs = ConditionNode::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<ConditionNode> {
        let mut lhs = self.parse_not()?;
        while self.eat_keyword("AND") {
            let rhs = self.parse_not()?;
            lhs = ConditionNode::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_not(&mut self) -> Result<ConditionNode> {
        self.enter()?;
        let res = if self.eat_keyword("NOT") {
            let inner = self.parse_not()?;
            Ok(ConditionNode::Not(Box::new(inner)))
        } else {
            self.parse_primary()
        };
        self.leave();
        res
    }

    fn parse_primary(&mut self) -> Result<ConditionNode> {
        if self.eat_kind(&TokenKind::LParen) {
            let inner = self.parse_or()?;
            self.expect_kind(&TokenKind::RParen, "missing closing ')' in expression")?;
            return Ok(inner);
        }

        if self.peek_func_call("attribute_exists") {
            self.pos += 2;
            let path = self.parse_attr_path()?;
            self.expect_kind(&TokenKind::RParen, "expected ')' after attribute_exists")?;
            return Ok(ConditionNode::AttrExists(path));
        }
        if self.peek_func_call("attribute_not_exists") {
            self.pos += 2;
            let path = self.parse_attr_path()?;
            self.expect_kind(
                &TokenKind::RParen,
                "expected ')' after attribute_not_exists",
            )?;
            return Ok(ConditionNode::AttrNotExists(path));
        }
        if self.peek_func_call("attribute_type") {
            self.pos += 2;
            let path = self.parse_attr_path()?;
            self.expect_kind(&TokenKind::Comma, "expected ',' in attribute_type")?;
            let kind = self.parse_operand()?;
            self.expect_kind(&TokenKind::RParen, "expected ')' after attribute_type")?;
            return Ok(ConditionNode::AttrType { path, kind });
        }
        if self.peek_func_call("begins_with") {
            self.pos += 2;
            let path = self.parse_attr_path()?;
            self.expect_kind(&TokenKind::Comma, "expected ',' in begins_with")?;
            let prefix = self.parse_operand()?;
            self.expect_kind(&TokenKind::RParen, "expected ')' after begins_with")?;
            return Ok(ConditionNode::BeginsWith { path, prefix });
        }
        if self.peek_func_call("contains") {
            self.pos += 2;
            let path = self.parse_attr_path()?;
            self.expect_kind(&TokenKind::Comma, "expected ',' in contains")?;
            let operand = self.parse_operand()?;
            self.expect_kind(&TokenKind::RParen, "expected ')' after contains")?;
            return Ok(ConditionNode::Contains { path, operand });
        }

        let lhs = self.parse_operand()?;
        if let Some(op) = self.eat_comparator() {
            let rhs = self.parse_operand()?;
            return Ok(ConditionNode::Compare { lhs, op, rhs });
        }
        if self.eat_keyword("BETWEEN") {
            let low = self.parse_operand()?;
            if !self.eat_keyword("AND") {
                return Err(Error::InvalidArgument(
                    "expected AND in BETWEEN expression".into(),
                ));
            }
            let high = self.parse_operand()?;
            return Ok(ConditionNode::Between {
                operand: lhs,
                low,
                high,
            });
        }
        if self.eat_keyword("IN") {
            self.expect_kind(&TokenKind::LParen, "expected '(' after IN")?;
            let mut list = Vec::new();
            loop {
                if list.len() >= MAX_IN_OPERANDS {
                    return Err(Error::InvalidArgument(
                        "IN list exceeds maximum of 100 operands".into(),
                    ));
                }
                list.push(self.parse_operand()?);
                if self.eat_kind(&TokenKind::Comma) {
                    continue;
                }
                break;
            }
            self.expect_kind(&TokenKind::RParen, "expected ')' after IN list")?;
            return Ok(ConditionNode::In { operand: lhs, list });
        }

        Err(Error::InvalidArgument(
            "expected comparator, BETWEEN, or IN after operand".into(),
        ))
    }

    fn eat_comparator(&mut self) -> Option<Comparator> {
        let op = match &self.peek()?.kind {
            TokenKind::Eq => Comparator::Eq,
            TokenKind::Ne => Comparator::Ne,
            TokenKind::Lt => Comparator::Lt,
            TokenKind::Le => Comparator::Le,
            TokenKind::Gt => Comparator::Gt,
            TokenKind::Ge => Comparator::Ge,
            _ => return None,
        };
        self.pos += 1;
        Some(op)
    }

    fn parse_operand(&mut self) -> Result<Operand> {
        if self.peek_func_call("size") {
            self.pos += 2;
            let path = self.parse_attr_path()?;
            self.expect_kind(&TokenKind::RParen, "expected ')' after size")?;
            return Ok(Operand::Size(path));
        }
        if let Some(Token {
            kind: TokenKind::AttrValue(v),
            ..
        }) = self.peek()
        {
            self.pos += 1;
            return Ok(Operand::Value(self.check_attr_value(v)?));
        }
        Ok(Operand::Path(self.parse_attr_path()?))
    }

    fn parse_attr_path(&mut self) -> Result<AttrPath> {
        let first = self.parse_attr_name_segment()?;
        let mut segments = vec![PathSegment::Attr(first)];
        loop {
            if self.eat_kind(&TokenKind::Dot) {
                let name = self.parse_attr_name_segment()?;
                segments.push(PathSegment::Attr(name));
            } else if self.eat_kind(&TokenKind::LBracket) {
                let idx = match self.next() {
                    Some(Token {
                        kind: TokenKind::Int(i),
                        ..
                    }) => *i,
                    _ => {
                        return Err(Error::InvalidArgument(
                            "expected non-negative integer list index".into(),
                        ));
                    }
                };
                self.expect_kind(&TokenKind::RBracket, "expected ']' after list index")?;
                segments.push(PathSegment::Index(idx));
            } else {
                break;
            }
            if segments.len() > MAX_ATTRIBUTE_DEPTH {
                return Err(Error::InvalidArgument(
                    "attribute path exceeds max nesting depth of 32".into(),
                ));
            }
        }
        Ok(AttrPath(segments))
    }

    fn parse_attr_name_segment(&mut self) -> Result<String> {
        let tok = self.next().ok_or(Error::InvalidArgument(
            "expected attribute name in path".into(),
        ))?;
        match &tok.kind {
            TokenKind::AttrName(placeholder) => self.resolve_attr_name(placeholder),
            TokenKind::Ident(ident) => {
                if is_reserved_clause_keyword(ident) {
                    return Err(Error::InvalidArgument(
                        "reserved keyword used as unescaped attribute name".into(),
                    ));
                }
                Ok(ident.clone())
            }
            _ => Err(Error::InvalidArgument(
                "expected attribute name in path".into(),
            )),
        }
    }

    fn parse_update_plan(&mut self) -> Result<UpdatePlan> {
        let mut plan = UpdatePlan::default();
        let (mut has_set, mut has_remove, mut has_add, mut has_delete) =
            (false, false, false, false);

        while self.peek().is_some() {
            if self.eat_keyword("SET") {
                if has_set {
                    return Err(Error::InvalidArgument(
                        "duplicate SET clause in update".into(),
                    ));
                }
                has_set = true;
                loop {
                    let path = self.parse_attr_path()?;
                    self.expect_kind(&TokenKind::Eq, "expected '=' in SET action")?;
                    let value = self.parse_update_value_expr()?;
                    plan.sets.push(SetAction { path, value });
                    if !self.eat_kind(&TokenKind::Comma) {
                        break;
                    }
                }
            } else if self.eat_keyword("REMOVE") {
                if has_remove {
                    return Err(Error::InvalidArgument(
                        "duplicate REMOVE clause in update".into(),
                    ));
                }
                has_remove = true;
                loop {
                    plan.removes.push(self.parse_attr_path()?);
                    if !self.eat_kind(&TokenKind::Comma) {
                        break;
                    }
                }
            } else if self.eat_keyword("ADD") {
                if has_add {
                    return Err(Error::InvalidArgument(
                        "duplicate ADD clause in update".into(),
                    ));
                }
                has_add = true;
                loop {
                    let path = self.parse_attr_path()?;
                    let value = self.expect_attr_value("expected :value in ADD action")?;
                    plan.adds.push(AddAction { path, value });
                    if !self.eat_kind(&TokenKind::Comma) {
                        break;
                    }
                }
            } else if self.eat_keyword("DELETE") {
                if has_delete {
                    return Err(Error::InvalidArgument(
                        "duplicate DELETE clause in update".into(),
                    ));
                }
                has_delete = true;
                loop {
                    let path = self.parse_attr_path()?;
                    let value = self.expect_attr_value("expected :value in DELETE action")?;
                    plan.deletes.push(DeleteAction { path, value });
                    if !self.eat_kind(&TokenKind::Comma) {
                        break;
                    }
                }
            } else {
                return Err(Error::InvalidArgument(
                    "expected SET, REMOVE, ADD, or DELETE clause in update expression".into(),
                ));
            }
        }
        if !has_set && !has_remove && !has_add && !has_delete {
            return Err(Error::InvalidArgument("empty update expression".into()));
        }
        Ok(plan)
    }

    fn expect_attr_value(&mut self, msg: &'static str) -> Result<String> {
        match self.next() {
            Some(Token {
                kind: TokenKind::AttrValue(v),
                ..
            }) => self.check_attr_value(v),
            _ => Err(Error::InvalidArgument(msg.into())),
        }
    }

    fn parse_update_value_expr(&mut self) -> Result<UpdateValueExpr> {
        let lhs = self.parse_update_operand()?;
        if self.eat_kind(&TokenKind::Plus) {
            let rhs = self.parse_update_operand()?;
            Ok(UpdateValueExpr::Plus(Box::new(lhs), Box::new(rhs)))
        } else if self.eat_kind(&TokenKind::Minus) {
            let rhs = self.parse_update_operand()?;
            Ok(UpdateValueExpr::Minus(Box::new(lhs), Box::new(rhs)))
        } else {
            Ok(lhs)
        }
    }

    fn parse_update_operand(&mut self) -> Result<UpdateValueExpr> {
        self.enter()?;
        let res = if self.peek_func_call("if_not_exists") {
            self.pos += 2;
            let path = self.parse_attr_path()?;
            self.expect_kind(&TokenKind::Comma, "expected ',' in if_not_exists")?;
            let fallback = self.parse_update_operand()?;
            self.expect_kind(&TokenKind::RParen, "expected ')' after if_not_exists")?;
            Ok(UpdateValueExpr::IfNotExists {
                path,
                fallback: Box::new(fallback),
            })
        } else if self.peek_func_call("list_append") {
            self.pos += 2;
            let first = self.parse_update_operand()?;
            self.expect_kind(&TokenKind::Comma, "expected ',' in list_append")?;
            let second = self.parse_update_operand()?;
            self.expect_kind(&TokenKind::RParen, "expected ')' after list_append")?;
            Ok(UpdateValueExpr::ListAppend {
                first: Box::new(first),
                second: Box::new(second),
            })
        } else if let Some(Token {
            kind: TokenKind::AttrValue(v),
            ..
        }) = self.peek()
        {
            self.pos += 1;
            Ok(UpdateValueExpr::Value(self.check_attr_value(v)?))
        } else {
            Ok(UpdateValueExpr::Path(self.parse_attr_path()?))
        };
        self.leave();
        res
    }
}

fn is_reserved_clause_keyword(ident: &str) -> bool {
    ident.eq_ignore_ascii_case("AND")
        || ident.eq_ignore_ascii_case("OR")
        || ident.eq_ignore_ascii_case("NOT")
        || ident.eq_ignore_ascii_case("BETWEEN")
        || ident.eq_ignore_ascii_case("IN")
        || ident.eq_ignore_ascii_case("SET")
        || ident.eq_ignore_ascii_case("REMOVE")
        || ident.eq_ignore_ascii_case("ADD")
        || ident.eq_ignore_ascii_case("DELETE")
}

fn validate_disjoint_update_paths(plan: &UpdatePlan) -> Result<()> {
    let mut paths: Vec<&AttrPath> = Vec::with_capacity(
        plan.sets.len() + plan.removes.len() + plan.adds.len() + plan.deletes.len(),
    );
    paths.extend(plan.sets.iter().map(|s| &s.path));
    paths.extend(plan.removes.iter());
    paths.extend(plan.adds.iter().map(|a| &a.path));
    paths.extend(plan.deletes.iter().map(|d| &d.path));

    for i in 0..paths.len() {
        for j in (i + 1)..paths.len() {
            if paths[i].overlaps(paths[j]) {
                return Err(Error::InvalidArgument(
                    "two document paths overlap in a single update expression".into(),
                ));
            }
        }
    }
    Ok(())
}
