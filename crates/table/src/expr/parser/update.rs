//! Update expression (`SET`, `REMOVE`, `ADD`, `DELETE`) parsing and path-disjointness validation.

use super::Parser;
use crate::expr::{
    ast::{AddAction, AttrPath, DeleteAction, SetAction, UpdatePlan, UpdateValueExpr},
    lexer::{Token, TokenKind},
};
use model::{Error, Result};

impl<'a> Parser<'a> {
    pub(super) fn parse_update_plan(&mut self) -> Result<UpdatePlan> {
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

pub(super) fn validate_disjoint_update_paths(plan: &UpdatePlan) -> Result<()> {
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
