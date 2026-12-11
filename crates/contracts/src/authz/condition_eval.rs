//! Runtime condition predicate evaluation (String, ARN, Numeric, Date, Bool, IPv4/IPv6 CIDR, Null).

use super::{
    condition::{
        BaseOp, CidrBlock, CompiledCondition, CompiledConditionValue, SetQualifier, parse_bool,
        parse_date_secs, parse_finite_f64,
    },
    principal::Principal,
    vars::{MAX_EXPANSIONS_PER_STMT, ResolveOutcome, match_arn_tokens, match_tokens},
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Result of evaluating a single [`CompiledCondition`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionOutcome {
    Matched,
    NotMatched,
    UnresolvedVar,
}

/// Evaluate one [`CompiledCondition`] against resolved context values for `key`.
pub fn evaluate_condition(
    cond: &CompiledCondition,
    ctx_vals: &[&str],
    principal: &Principal,
    target_role_name: Option<&str>,
) -> ConditionOutcome {
    if cond.op.base == BaseOp::Null {
        let expect_null = matches!(
            cond.values.first(),
            Some(CompiledConditionValue::Bool(true))
        );
        let is_null = ctx_vals.is_empty();
        return if is_null == expect_null {
            ConditionOutcome::Matched
        } else {
            ConditionOutcome::NotMatched
        };
    }

    if ctx_vals.is_empty() {
        return if cond.op.if_exists {
            ConditionOutcome::Matched
        } else {
            ConditionOutcome::NotMatched
        };
    }

    match cond.op.set {
        SetQualifier::Single => {
            if cond.op.base.is_negated() {
                for &cv in ctx_vals {
                    match value_matches_list(cond, cv, principal, target_role_name) {
                        ConditionOutcome::Matched => {}
                        other => return other,
                    }
                }
                ConditionOutcome::Matched
            } else {
                let mut saw_unresolved = false;
                for &cv in ctx_vals {
                    match value_matches_list(cond, cv, principal, target_role_name) {
                        ConditionOutcome::Matched => return ConditionOutcome::Matched,
                        ConditionOutcome::UnresolvedVar => saw_unresolved = true,
                        ConditionOutcome::NotMatched => {}
                    }
                }
                if saw_unresolved {
                    ConditionOutcome::UnresolvedVar
                } else {
                    ConditionOutcome::NotMatched
                }
            }
        }
        SetQualifier::ForAnyValue => {
            let mut saw_unresolved = false;
            for &cv in ctx_vals {
                match value_matches_list(cond, cv, principal, target_role_name) {
                    ConditionOutcome::Matched => return ConditionOutcome::Matched,
                    ConditionOutcome::UnresolvedVar => saw_unresolved = true,
                    ConditionOutcome::NotMatched => {}
                }
            }
            if saw_unresolved {
                ConditionOutcome::UnresolvedVar
            } else {
                ConditionOutcome::NotMatched
            }
        }
        SetQualifier::ForAllValues => {
            for &cv in ctx_vals {
                match value_matches_list(cond, cv, principal, target_role_name) {
                    ConditionOutcome::Matched => {}
                    other => return other,
                }
            }
            ConditionOutcome::Matched
        }
    }
}

fn value_matches_list(
    cond: &CompiledCondition,
    ctx_val: &str,
    principal: &Principal,
    target_role_name: Option<&str>,
) -> ConditionOutcome {
    let negated = cond.op.base.is_negated();
    for pol_val in &cond.values {
        match match_single_value(cond.op.base, pol_val, ctx_val, principal, target_role_name) {
            Some(true) => {
                if !negated {
                    return ConditionOutcome::Matched;
                }
            }
            Some(false) => {
                if negated {
                    return ConditionOutcome::NotMatched;
                }
            }
            None => return ConditionOutcome::UnresolvedVar,
        }
    }
    if negated {
        ConditionOutcome::Matched
    } else {
        ConditionOutcome::NotMatched
    }
}

fn match_single_value(
    base: BaseOp,
    pol_val: &CompiledConditionValue,
    ctx_val: &str,
    principal: &Principal,
    target_role_name: Option<&str>,
) -> Option<bool> {
    match (base, pol_val) {
        (
            BaseOp::StringEquals
            | BaseOp::StringNotEquals
            | BaseOp::StringEqualsIgnoreCase
            | BaseOp::StringNotEqualsIgnoreCase
            | BaseOp::StringLike
            | BaseOp::StringNotLike
            | BaseOp::ArnEquals
            | BaseOp::ArnNotEquals
            | BaseOp::ArnLike
            | BaseOp::ArnNotLike,
            CompiledConditionValue::Template(tpl),
        ) => {
            let ResolveOutcome::Resolved(variants) =
                tpl.resolve(principal, target_role_name, MAX_EXPANSIONS_PER_STMT)
            else {
                return None;
            };
            let allow_wildcards = matches!(
                base,
                BaseOp::StringLike | BaseOp::StringNotLike | BaseOp::ArnLike | BaseOp::ArnNotLike
            );
            let ignore_case = matches!(
                base,
                BaseOp::StringEqualsIgnoreCase | BaseOp::StringNotEqualsIgnoreCase
            );
            let is_arn = matches!(
                base,
                BaseOp::ArnEquals | BaseOp::ArnNotEquals | BaseOp::ArnLike | BaseOp::ArnNotLike
            );
            let positive_match = variants.iter().any(|toks| {
                if is_arn {
                    match_arn_tokens(toks, ctx_val, allow_wildcards)
                } else {
                    match_tokens(toks, ctx_val, allow_wildcards, ignore_case)
                }
            });
            Some(if base.is_negated() {
                !positive_match
            } else {
                positive_match
            })
        }
        (
            BaseOp::NumericEquals
            | BaseOp::NumericNotEquals
            | BaseOp::NumericLessThan
            | BaseOp::NumericLessThanEquals
            | BaseOp::NumericGreaterThan
            | BaseOp::NumericGreaterThanEquals,
            CompiledConditionValue::Number(rhs),
        ) => {
            let Ok(lhs) = parse_finite_f64(ctx_val) else {
                return Some(false);
            };
            Some(cmp_f64(base, lhs, *rhs))
        }
        (
            BaseOp::NumericEquals
            | BaseOp::NumericNotEquals
            | BaseOp::NumericLessThan
            | BaseOp::NumericLessThanEquals
            | BaseOp::NumericGreaterThan
            | BaseOp::NumericGreaterThanEquals,
            CompiledConditionValue::Template(tpl),
        ) => {
            let rhs_list =
                tpl.resolve_strings(principal, target_role_name, MAX_EXPANSIONS_PER_STMT)?;
            let Ok(lhs) = parse_finite_f64(ctx_val) else {
                return Some(false);
            };
            let positive = rhs_list.iter().any(|r| {
                parse_finite_f64(r).is_ok_and(|rhs| {
                    let eq_op = if base == BaseOp::NumericNotEquals {
                        BaseOp::NumericEquals
                    } else {
                        base
                    };
                    cmp_f64(eq_op, lhs, rhs)
                })
            });
            Some(if base == BaseOp::NumericNotEquals {
                !positive
            } else {
                positive
            })
        }
        (
            BaseOp::DateEquals
            | BaseOp::DateNotEquals
            | BaseOp::DateLessThan
            | BaseOp::DateLessThanEquals
            | BaseOp::DateGreaterThan
            | BaseOp::DateGreaterThanEquals,
            CompiledConditionValue::DateEpochSecs(rhs),
        ) => {
            let Ok(lhs) = parse_date_secs(ctx_val) else {
                return Some(false);
            };
            Some(cmp_date(base, lhs, *rhs))
        }
        (
            BaseOp::DateEquals
            | BaseOp::DateNotEquals
            | BaseOp::DateLessThan
            | BaseOp::DateLessThanEquals
            | BaseOp::DateGreaterThan
            | BaseOp::DateGreaterThanEquals,
            CompiledConditionValue::Template(tpl),
        ) => {
            let rhs_list =
                tpl.resolve_strings(principal, target_role_name, MAX_EXPANSIONS_PER_STMT)?;
            let Ok(lhs) = parse_date_secs(ctx_val) else {
                return Some(false);
            };
            let positive = rhs_list.iter().any(|r| {
                parse_date_secs(r).is_ok_and(|rhs| {
                    let eq_op = if base == BaseOp::DateNotEquals {
                        BaseOp::DateEquals
                    } else {
                        base
                    };
                    cmp_date(eq_op, lhs, rhs)
                })
            });
            Some(if base == BaseOp::DateNotEquals {
                !positive
            } else {
                positive
            })
        }
        (BaseOp::Bool, CompiledConditionValue::Bool(rhs)) => {
            Some(parse_bool(ctx_val).is_ok_and(|lhs| lhs == *rhs))
        }
        (BaseOp::IpAddress | BaseOp::NotIpAddress, CompiledConditionValue::Cidr(cidr)) => {
            let Ok(ip) = ctx_val.parse::<IpAddr>() else {
                return Some(false);
            };
            let in_cidr = cidr.contains(ip);
            Some(if base == BaseOp::NotIpAddress {
                !in_cidr
            } else {
                in_cidr
            })
        }
        (BaseOp::IpAddress | BaseOp::NotIpAddress, CompiledConditionValue::Template(tpl)) => {
            let rhs_list =
                tpl.resolve_strings(principal, target_role_name, MAX_EXPANSIONS_PER_STMT)?;
            let Ok(ip) = ctx_val.parse::<IpAddr>() else {
                return Some(false);
            };
            let matched = rhs_list
                .iter()
                .any(|r| CidrBlock::parse(r).is_ok_and(|cidr| cidr.contains(ip)));
            Some(if base == BaseOp::NotIpAddress {
                !matched
            } else {
                matched
            })
        }
        _ => Some(false),
    }
}

fn cmp_f64(base: BaseOp, lhs: f64, rhs: f64) -> bool {
    match base {
        BaseOp::NumericEquals => lhs == rhs,
        BaseOp::NumericNotEquals => lhs != rhs,
        BaseOp::NumericLessThan => lhs < rhs,
        BaseOp::NumericLessThanEquals => lhs <= rhs,
        BaseOp::NumericGreaterThan => lhs > rhs,
        BaseOp::NumericGreaterThanEquals => lhs >= rhs,
        _ => false,
    }
}

fn cmp_date(base: BaseOp, lhs: u64, rhs: u64) -> bool {
    match base {
        BaseOp::DateEquals => lhs == rhs,
        BaseOp::DateNotEquals => lhs != rhs,
        BaseOp::DateLessThan => lhs < rhs,
        BaseOp::DateLessThanEquals => lhs <= rhs,
        BaseOp::DateGreaterThan => lhs > rhs,
        BaseOp::DateGreaterThanEquals => lhs >= rhs,
        _ => false,
    }
}
