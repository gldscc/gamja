//! Extended Query (`Parse`, `Bind`, `Describe`, `Execute`, `Close`) statement & portal state.

use super::{codec::resolve_format, sql_util::count_positional_params, types::decode_pg_param};
use contracts::rdb::{RdbError, RdbQueryResult, RdbResult, RdbValue};
use std::collections::HashMap;

/// Named or unnamed prepared SQL statement.
#[derive(Clone, Debug)]
pub struct PreparedStmt {
    pub sql: String,
    pub param_oids: Vec<u32>,
}

/// Bound portal ready for `Describe` / `Execute`.
#[derive(Clone, Debug)]
pub struct BoundPortal {
    pub sql: String,
    pub params: Vec<RdbValue>,
    pub result_formats: Vec<i16>,
    pub buffered: Option<RdbQueryResult>,
    pub cursor: usize,
}

/// Per-session prepared statements and bound portals registry.
#[derive(Default)]
pub struct ExtendedState {
    statements: HashMap<String, PreparedStmt>,
    portals: HashMap<String, BoundPortal>,
}

impl ExtendedState {
    pub fn parse(&mut self, name: String, sql: String, mut param_oids: Vec<u32>) {
        let n = count_positional_params(&sql);
        if param_oids.len() < n {
            param_oids.resize(n, 0);
        }
        self.statements
            .insert(name, PreparedStmt { sql, param_oids });
    }

    pub fn bind(
        &mut self,
        portal: String,
        statement: &str,
        param_formats: &[i16],
        raw_params: &[Option<Vec<u8>>],
        result_formats: Vec<i16>,
    ) -> RdbResult<()> {
        let stmt = self.statements.get(statement).ok_or_else(|| {
            RdbError::undefined_object(format!("prepared statement \"{statement}\" does not exist"))
        })?;
        let mut params = Vec::with_capacity(raw_params.len());
        for (idx, raw) in raw_params.iter().enumerate() {
            let oid = stmt.param_oids.get(idx).copied().unwrap_or(0);
            let fmt = resolve_format(param_formats, idx);
            params.push(decode_pg_param(raw.as_deref(), oid, fmt)?);
        }
        self.portals.insert(
            portal,
            BoundPortal {
                sql: stmt.sql.clone(),
                params,
                result_formats,
                buffered: None,
                cursor: 0,
            },
        );
        Ok(())
    }

    pub fn get_stmt(&self, name: &str) -> RdbResult<&PreparedStmt> {
        self.statements.get(name).ok_or_else(|| {
            RdbError::undefined_object(format!("prepared statement \"{name}\" does not exist"))
        })
    }

    pub fn get_portal(&self, name: &str) -> RdbResult<&BoundPortal> {
        self.portals
            .get(name)
            .ok_or_else(|| RdbError::undefined_object(format!("portal \"{name}\" does not exist")))
    }

    pub fn set_portal_buffered(&mut self, name: &str, result: RdbQueryResult) {
        if let Some(p) = self.portals.get_mut(name) {
            p.buffered = Some(result);
        }
    }

    pub fn take_portal(&mut self, name: &str) -> RdbResult<BoundPortal> {
        self.portals
            .remove(name)
            .ok_or_else(|| RdbError::undefined_object(format!("portal \"{name}\" does not exist")))
    }

    pub fn put_portal(&mut self, name: String, portal: BoundPortal) {
        self.portals.insert(name, portal);
    }

    pub fn close(&mut self, kind: u8, name: &str) {
        match kind {
            b'S' => {
                self.statements.remove(name);
            }
            b'P' => {
                self.portals.remove(name);
            }
            _ => {}
        }
    }
}
