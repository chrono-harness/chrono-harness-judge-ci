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
// verus-boundary 29f2d953b8081184610480324f50c7edf9cddf4eb99012e11872373963b3a0ce Bind the registration reply to both snapshots and pass native set counts and one original-report lookup to finish_migration.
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
    finish_migration(
        read_projection(&message)?,
        Value::Null,
        |units| units.iter().collect::<BTreeSet<_>>().len(),
        |units| {
            let migration = json!({"units":units, "originals":originals(&units)?});
            message["operation"]["migration"] = migration.clone();
            Ok((read_projection(&message)?, migration))
        },
    )
}

#[cfg(verus_keep_ghost)]
use super::verified_text::equal_text;
#[cfg(not(verus_keep_ghost))]
use crate::verified_collection::verified_text::equal_text;
use vstd::prelude::*;

verus! {
pub fn collection_inputs<C,B>(context:Option<C>, base:Option<B>)
    -> (out:Result<(C,B),&'static str>)
    ensures out == match (context,base) {
        (None,_) => Err("full collection context missing"),
        (Some(_),None) => Err("full base missing"),
        (Some(c),Some(b)) => Ok((c,b)),
    },
{
    let Some(c) = context else { return Err("full collection context missing"); };
    let Some(b) = base else { return Err("full base missing"); };
    Ok((c,b))
}

/// Only one nonempty, distinct request can obtain a second projection.
pub fn finish_migration<T,M,U:FnOnce(&Vec<String>)->usize,
    F:FnOnce(Vec<String>)->Result<(Outcome<T>,M),String>>(
    first:Outcome<T>, empty:M, unique:U, migrate:F,
) -> (out:Result<(T,M),String>)
    requires forall|u:Vec<String>| first == Outcome::Needed(u) ==> unique.requires((&u,)),
        forall|u:Vec<String>| first == Outcome::Needed(u) && u.len() > 0
            && unique.ensures((&u,),u.len()) ==> migrate.requires((u,)),
    ensures match first {
        Outcome::Ready(plan) => out == Ok((plan,empty)),
        Outcome::Error(e) => out == Err(e),
        Outcome::Needed(u) => exists|n:usize| #[trigger] unique.ensures((&u,),n) &&
            if u.len() == 0 || n != u.len() {
                out matches Err(e) && e@ == "E_COLLECTION_INPUT: invalid migration unit selection"@
            } else {
                exists|reply:Result<(Outcome<T>,M),String>| #[trigger] migrate.ensures((u,),reply)
                    && match reply {
                        Err(e) => out == Err(e),
                        Ok((Outcome::Ready(plan),m)) => out == Ok((plan,m)),
                        Ok((Outcome::Error(e),_)) => out == Err(e),
                        Ok((Outcome::Needed(_),_)) => out matches Err(e) &&
                            e@ == "E_COLLECTION_INPUT: repeated migration request"@,
                    }
            },
    },
{
    match first {
        Outcome::Ready(plan) => Ok((plan,empty)),
        Outcome::Error(e) => Err(e),
        Outcome::Needed(units) => {
            if !migration_units(units.len(),unique(&units)) {
                return Err("E_COLLECTION_INPUT: invalid migration unit selection".to_string());
            }
            let (reply,manifest) = migrate(units)?;
            Ok((final_projection(reply)?,manifest))
        }
    }
}

pub fn migration_units(requested: usize, unique: usize) -> (valid: bool)
    ensures valid == (requested > 0 && requested == unique),
{
    requested != 0 && unique == requested
}

/// A collection request observes its own image. The declaration only locates it.
pub fn collection_runner_binding<F: FnOnce() -> Result<String, String>>(
    path_matches: bool, requested_sha256: &str, read_digest: F,
) -> (result: Result<bool, String>)
    requires path_matches ==> read_digest.requires(()),
    ensures
        if path_matches {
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
    match read_digest() {
        Ok(sha256) => Ok(equal_text(sha256.as_str(), requested_sha256)),
        Err(original) => Err(original),
    }
}

/// Only the bound runner can validate this exact collection request.
pub(crate) fn validate_collection_request<'a,T,V:FnOnce(&'a T)->Result<(),String>>(
    bound: Result<bool,String>, request: &'a T, validate: V,
) -> (out: Result<(),String>)
    requires bound == Ok(true) ==> validate.requires((request,)),
    ensures match bound {
        Err(e) => out == Err(e),
        Ok(false) => out matches Err(e) && e@ == "E_EXECUTABLE_BINDING: registered collection runner differs"@,
        Ok(true) => validate.ensures((request,),out),
    },
{
    if !bound? {
        return Err("E_EXECUTABLE_BINDING: registered collection runner differs".to_string());
    }
    validate(request)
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

/// A provider rejection may carry Git observations. Admit those before exposing the result.
pub fn accept_transition<T,F:FnOnce()->Result<(),String>>(
    expected:(&str,&str), actual:(&str,&str), result:Result<T,String>, record:F,
) -> (out:Result<T,String>)
    requires expected.0@ == actual.0@ && expected.1@ == actual.1@ ==> record.requires(()),
    ensures if expected.0@ != actual.0@ || expected.1@ != actual.1@ {
        out matches Err(e) && e@ == "E_PLAN_BINDING: registration returned different CI endpoints"@
    } else {
        (record.ensures((),Ok(())) && out == result)
            || (out matches Err(e) && record.ensures((),Err(e)))
    },
{
    if !endpoints_match(expected,actual) {
        return Err("E_PLAN_BINDING: registration returned different CI endpoints".to_string());
    }
    record()?;
    result
}
}
