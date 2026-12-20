//! Collect only the original reports requested by registration's historical conversion.
#[cfg(not(verus_keep_ghost))]
use crate::originals::FullManifest;
#[cfg(not(verus_keep_ghost))]
use crate::scheduling_git::Reader;
#[cfg(not(verus_keep_ghost))]
use crate::{
    FullPlanning,
    impact_query::Query,
    source_observations::{self, GitEvidence},
};
#[cfg(not(verus_keep_ghost))]
use serde::Deserialize;
#[cfg(not(verus_keep_ghost))]
use serde_json::{Value, json};
#[cfg(not(verus_keep_ghost))]
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

/// Coordinates consumed locally after the installed runner verifies the complete original.
#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
pub(super) struct Coordinates {
    pub request_id: String,
    pub config_path: String,
    pub scope: Value,
    pub base: Endpoint,
    pub candidate: Endpoint,
    pub runner: Executable,
}
#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
pub(super) struct Endpoint {
    pub commit: String,
    pub root: PathBuf,
}
#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
pub(super) struct Executable {
    pub path: String,
    pub sha256: String,
    pub version: String,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    request_id: String,
    commits: [String; 2],
    #[serde(default)]
    git_facts: Value,
    outcome: Outcome<FullPlanning>,
}

verus! {
#[cfg_attr(not(verus_keep_ghost), derive(Deserialize))]
#[cfg_attr(not(verus_keep_ghost), serde(rename_all = "snake_case"))]
pub enum Outcome<T> {
    Ready(T),
    Needed(Vec<String>),
    Error(String),
}

pub fn final_projection<T>(outcome: Outcome<T>) -> (result: Result<T, String>)
    ensures match outcome {
        Outcome::Ready(plan) => result == Ok(plan),
        Outcome::Error(message) => result == Err(message),
        Outcome::Needed(_) => result matches Err(error) && error@ == "E_COLLECTION_INPUT: repeated migration request"@,
    },
{
    match outcome {
        Outcome::Ready(plans) => Ok(plans),
        Outcome::Error(error) => Err(error),
        Outcome::Needed(_) => Err("E_COLLECTION_INPUT: repeated migration request".to_string()),
    }
}
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 98edba540ccaef2e0df9fe7d6a1b74cc89d36854a5723d51aa5c1ad128195c14 Read both Git snapshots, call impact-views-v1 with projection_matches checks and supply migration_units and final_projection the decoded replies.
pub(super) fn collection(
    request: &Coordinates,
    original: &Value,
    reader: &Reader,
    query: &Query<'_>,
    evidence: &mut GitEvidence,
    originals: &dyn Fn(&[String]) -> Result<FullManifest, String>,
) -> Result<(FullPlanning, Value), String> {
    if !collection_scope(request.scope["kind"].as_str()) {
        return Err("collection report inputs require collection scope".into());
    }
    let read = |oid: &str| -> Result<BTreeMap<String, String>, String> {
        Ok(reader
            .registry_snapshot(&request.candidate.root, oid, &request.config_path)?
            .originals)
    };
    let documents = [
        read(&request.base.commit)?,
        read(&request.candidate.commit)?,
    ];
    let (binding, offset) = source_observations::binding(&reader.observation()?)?;
    let mut message = json!({"operation":{"mode":"ci-collection","request":original,"migration":null},"originals":documents});
    let mut read_projection = |message: &Value| -> Result<Outcome<FullPlanning>, String> {
        let reply: Reply = query.read("chrono-judge-registration", "impact-views-v1", message)?;
        if !projection_matches(
            (
                &request.request_id,
                &request.base.commit,
                &request.candidate.commit,
            ),
            (&reply.request_id, &reply.commits[0], &reply.commits[1]),
        ) {
            return Err(
                "E_PLAN_BINDING: registration returned different collection coordinates".into(),
            );
        }
        evidence.record(&binding, offset, reply.git_facts)?;
        Ok(reply.outcome)
    };
    let mut outcome = read_projection(&message)?;
    let mut migration = Value::Null;
    if let Outcome::Needed(units) = outcome {
        if !migration_units(units.len(), units.iter().collect::<BTreeSet<_>>().len()) {
            return Err("E_COLLECTION_INPUT: invalid migration unit selection".into());
        }
        migration = json!({"units":units, "originals":originals(&units)?});
        message["operation"]["migration"] = migration.clone();
        outcome = read_projection(&message)?;
    }
    Ok((final_projection(outcome)?, migration))
}

#[cfg(verus_keep_ghost)]
use super::verified_text::equal_text;
#[cfg(not(verus_keep_ghost))]
use crate::verified_collection::verified_text::equal_text;
use vstd::prelude::*;

verus! {
pub fn migration_units(requested: usize, unique: usize) -> (valid: bool)
    ensures valid == (requested > 0 && requested == unique),
{
    requested != 0 && unique == requested
}

pub open spec fn runner_declaration_matches(
    path_matches: bool, declared_sha256: Option<&str>, declared_version: Option<&str>,
    requested_sha256: &str, requested_version: &str,
) -> bool {
    path_matches && match (declared_sha256, declared_version) {
        (Some(sha256), Some(version)) => sha256@ == requested_sha256@ && version@ == requested_version@,
        _ => false,
    }
}

/// Read the executable only after its registered identity agrees with the request.
pub fn collection_runner_binding<F: FnOnce() -> Result<String, String>>(
    path_matches: bool, declared_sha256: Option<&str>, declared_version: Option<&str>,
    requested_sha256: &str, requested_version: &str, read_digest: F,
) -> (result: Result<bool, String>)
    requires
        runner_declaration_matches(path_matches, declared_sha256, declared_version,
            requested_sha256, requested_version) ==> read_digest.requires(()),
    ensures
        if runner_declaration_matches(path_matches, declared_sha256, declared_version,
            requested_sha256, requested_version) {
            exists |observed: Result<String, String>| #[trigger] read_digest.ensures((), observed)
                && result == match observed {
                    Ok(sha256) => Ok(sha256@ == requested_sha256@),
                    Err(original) => Err(original),
                }
        } else {
            result == Ok::<bool, String>(false)
        },
{
    if !path_matches { return Ok(false); }
    let (Some(sha256), Some(version)) = (declared_sha256, declared_version) else {
        return Ok(false);
    };
    if !equal_text(sha256, requested_sha256) || !equal_text(version, requested_version) {
        return Ok(false);
    }
    match read_digest() {
        Ok(sha256) => Ok(equal_text(sha256.as_str(), requested_sha256)),
        Err(original) => Err(original),
    }
}

pub fn collection_scope(kind: Option<&str>) -> (allowed: bool)
    ensures allowed == match kind { Some(kind) => kind@ == "collect"@, None => false },
{
    match kind {
        Some(kind) => equal_text(kind, "collect"),
        None => false,
    }
}

/// Registration must return both endpoints in the original order.
pub fn endpoints_match(expected: (&str, &str), actual: (&str, &str)) -> (bound: bool)
    ensures bound == (expected.0@ == actual.0@ && expected.1@ == actual.1@),
{
    equal_text(expected.0, actual.0) && equal_text(expected.1, actual.1)
}

/// Bind the registration projection to this exact collection and both commits.
pub fn projection_matches(expected: (&str, &str, &str), actual: (&str, &str, &str)) -> (bound: bool)
    ensures bound == (expected.0@ == actual.0@ && expected.1@ == actual.1@ && expected.2@ == actual.2@),
{
    equal_text(expected.0, actual.0) && endpoints_match((expected.1, expected.2), (actual.1, actual.2))
}
}
