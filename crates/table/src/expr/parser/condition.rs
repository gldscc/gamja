//! Condition, filter, and key-condition recursive-descent parsing.

use super::Parser;
use crate::expr::{
    ast::{Comparator, ConditionNode, Operand},
    lexer::{Token, TokenKind},
};
use model::{Error, Result};

const MAX_IN_OPERANDS: usize = 100;

impl<'a> Parser<'a> {
    pub(super) fn parse_or(&mut self) -> Result<ConditionNode> {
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
}
