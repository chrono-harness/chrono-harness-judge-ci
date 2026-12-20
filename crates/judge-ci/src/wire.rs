//! The scoped CI request and profile accepted by this command.
#[cfg(not(verus_keep_ghost))]
use crate::observed::CommandSpec;
#[cfg(not(verus_keep_ghost))]
use serde::{Deserialize, Serialize};
#[cfg(not(verus_keep_ghost))]
use serde_json::Value;
#[cfg(not(verus_keep_ghost))]
use std::path::PathBuf;

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    #[serde(default)]
    pub observations: Value,
    pub protocol: String,
    pub request_id: String,
    pub host_root: PathBuf,
    pub config_path: String,
    pub config_sha256: String,
    pub base: Option<String>,
    pub candidate: String,
    pub initial: bool,
}

/// Only an admitted first registration has a Git base without a previous registry.
#[cfg(not(verus_keep_ghost))]
// verus-boundary 33aa08582e2ebbc3296cec80d13778130abbb4df3f4ab62bf614bed0a8e2a39c Serialize the base selected by adoption_source and the profile into a route request.
pub fn source_adoption(
    bound: bool,
    first: bool,
    base: Option<&str>,
    profile: &str,
) -> Option<Value> {
    adoption_source(bound, first, base)
        .map(|base| serde_json::json!({"base":base, "profile":profile}))
}

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CheckConfig {
    pub schema: String,
    pub judge: CommandSpec,
    pub policy: Value,
    pub report_path: String,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Unit {
    pub tests: Vec<String>,
    pub report_path: String,
}

#[cfg(verus_keep_ghost)]
use super::{unit_protocol::selected_protocol, verified_text::equal_text};
#[cfg(not(verus_keep_ghost))]
use crate::{units::selected_protocol, verified_collection::verified_text::equal_text};

use vstd::prelude::*;
verus! {
pub const PROTOCOL: &'static str = "chrono-ci-judge/v1";
#[cfg_attr(not(verus_keep_ghost), derive(Debug, serde::Deserialize, serde::Serialize))]
#[derive(Clone,PartialEq,Eq)]
#[cfg_attr(not(verus_keep_ghost), serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields))]
pub enum Scope {
    Unit { unit: String },
    Collect { manifest: String },
}

pub enum Evaluation<'a> {
    Collect(&'a str),
    Reject,
    Execute { unit: Option<&'a str>, prepare: bool },
}

pub fn evaluation(scope: &Option<Scope>, blocked: usize) -> (route: Evaluation<'_>)
    ensures match (scope, route) {
        (Some(Scope::Collect { manifest }), Evaluation::Collect(path)) => blocked == 0 && path@ == manifest@,
        (Some(Scope::Collect { .. }), Evaluation::Reject) => blocked > 0,
        (Some(Scope::Unit { unit }), Evaluation::Execute { unit: Some(name), prepare }) =>
            unit@ == name@ && prepare == (blocked == 0),
        (None, Evaluation::Execute { unit: None, prepare }) => prepare == (blocked == 0),
        _ => false,
    },
{
    match scope {
        Some(Scope::Collect { manifest }) => if blocked == 0 { Evaluation::Collect(manifest.as_str()) }
            else { Evaluation::Reject },
        Some(Scope::Unit { unit }) => Evaluation::Execute { unit: Some(unit.as_str()), prepare: blocked == 0 },
        None => Evaluation::Execute { unit: None, prepare: blocked == 0 },
    }
}

pub open spec fn scopes_equal(left: &Option<Scope>, right: &Option<Scope>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(Scope::Unit { unit: a }), Some(Scope::Unit { unit: b })) => a@ == b@,
        (Some(Scope::Collect { manifest: a }), Some(Scope::Collect { manifest: b })) => a@ == b@,
        _ => false,
    }
}

pub fn scope_matches(left: &Option<Scope>, right: &Option<Scope>) -> (matches: bool)
    ensures matches == scopes_equal(left, right),
{
    match (left, right) {
        (None, None) => true,
        (Some(Scope::Unit { unit: a }), Some(Scope::Unit { unit: b })) => equal_text(a.as_str(), b.as_str()),
        (Some(Scope::Collect { manifest: a }), Some(Scope::Collect { manifest: b })) =>
            equal_text(a.as_str(), b.as_str()),
        _ => false,
    }
}

pub fn adoption_source(bound: bool, first: bool, base: Option<&str>) -> (selected: Option<&str>)
    ensures selected == if bound && first { base } else { None },
{
    if bound && first { base } else { None }
}

/// Resolve which baseline can be read before any endpoint-specific work.
pub fn scoped_base(initial: bool, base: Option<&str>) -> (result: Result<Option<&str>, &'static str>)
    ensures result == match (initial, base) {
        (true, Some(_)) => Err("initial cannot have base"),
        (false, None) => Err("base required"),
        _ => Ok(base),
    },
{
    match (initial, base) {
        (true, Some(_)) => Err("initial cannot have base"),
        (false, None) => Err("base required"),
        _ => Ok(base),
    }
}

pub fn initial_parent_allowed(parents: &[String]) -> (allowed: bool)
    ensures allowed == (parents@.len() == 0),
{
    parents.len() == 0
}

pub fn adopted_base_matches(declared: Option<&str>, observed: &str) -> (matches: bool)
    ensures matches == match declared {
        Some(base) => base@ == observed@,
        None => false,
    },
{
    match declared {
        Some(base) => equal_text(base, observed),
        None => false,
    }
}

/// Only the admitted endpoint with no historical declarations starts a new inventory.
pub fn first_registration(has_profile: bool, any_registry: bool, declared: Option<&str>, base: &str)
    -> (first: bool)
    ensures first == (!has_profile && !any_registry && match declared {
        Some(exact) => exact@ == base@,
        None => false,
    }),
{
    !has_profile && !any_registry && adopted_base_matches(declared, base)
}

pub fn request_header(scope: &Option<Scope>, protocol: &str, id: &str) -> (valid: bool)
    ensures valid == (id@ != ""@ && protocol@ == if scope.is_some() { "chrono-ci-judge/v2"@ } else { "chrono-ci-judge/v1"@ }),
{
    equal_text(protocol,selected_protocol(scope,PROTOCOL)) && !equal_text(id,"")
}
}
