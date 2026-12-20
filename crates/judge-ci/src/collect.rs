//! Offline verification of explicit unit reports. Business operations are never executed here.
#[cfg(not(verus_keep_ghost))]
use super::*;
#[cfg(not(verus_keep_ghost))]
use crate::route_wire::Method;
#[cfg(not(verus_keep_ghost))]
use crate::route_wire::{Execution, Receipt};
#[cfg(not(verus_keep_ghost))]
use crate::{
    originals::{self, ArtifactTransport, Manifest, Original, PreparedCheck, ReportReference},
    route_wire::ProcessResult,
    wire::Scope,
};
#[cfg(not(verus_keep_ghost))]
use std::io::Read;

#[cfg(verus_keep_ghost)]
use super::{
    result_types::{CheckResult, Status},
    unit_protocol::SCOPED_PROTOCOL,
    verified_text::equal_text,
};
#[cfg(not(verus_keep_ghost))]
use crate::{units::SCOPED_PROTOCOL, verified_collection::verified_text::equal_text};
#[cfg(verus_keep_ghost)]
use std::collections::BTreeSet;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::string::StringSliceAdditionalSpecFns;

#[cfg(verus_keep_ghost)]
use super as collection_policy;
#[cfg(not(verus_keep_ghost))]
use crate::verified_collection as collection_policy;

verus! {
/// A missing mandatory unit rejects the entire inventory before the first
/// report read. Preserve the first error from a complete inventory's consumer.
pub fn consume_inventory<T,R,F: FnOnce() -> R>(missing: &[T], inspect: F)
    -> (result: Option<R>)
    requires missing.len() == 0 ==> inspect.requires(()),
    ensures match result {
        Some(reply) => missing.len() == 0 && inspect.ensures((), reply),
        None => missing.len() > 0,
    },
{
    if missing.len() != 0 { None } else { Some(inspect()) }
}

pub fn bind_receipt<'a,T,E, A: FnOnce() -> Option<E>, B: FnOnce(&'a T) -> Result<(),E>>(
    expanded: Result<&'a T,E>, replay: A, bind: B) -> (result: Result<(),E>)
    requires expanded.is_ok() ==> replay.requires(()),
        forall|r:&T| expanded == Ok(r) && replay.ensures((), None) ==> bind.requires((r,)),
    ensures match expanded {
        Err(e) => result == Err(e),
        Ok(receipt) => (replay.ensures((), None) && bind.ensures((receipt,), result))
            || (result matches Err(e) && replay.ensures((), Some(e))),
    },
{
    let receipt = match expanded { Err(e) => return Err(e), Ok(r) => r };
    if let Some(error) = replay() { return Err(error); }
    bind(receipt)
}

pub fn same_execution_plan<A: FnOnce() -> bool, B: FnOnce() -> bool>(scheduling: bool, selected: A, ordered: B)
    -> (ok: bool)
    requires scheduling ==> selected.requires(()),
        scheduling && selected.ensures((), true) ==> ordered.requires(()),
    ensures if !scheduling { !ok } else {
        (!ok && selected.ensures((), false)) || (selected.ensures((), true) && ordered.ensures((), ok))
    },
{
    scheduling && selected() && ordered()
}

pub fn environment_valid<F: FnOnce() -> bool>(literals: bool, allowed: F) -> (ok: Result<(), &'static str>)
    requires literals ==> allowed.requires(()),
    ensures if !literals { ok == Err("unit environment differs from registered literal values") }
        else { (allowed.ensures((), true) && ok == Ok(())) ||
            (allowed.ensures((), false) && ok == Err("unit environment contains unregistered inherited input")) },
{
    if !literals { return Err("unit environment differs from registered literal values"); }
    if !allowed() { return Err("unit environment contains unregistered inherited input"); }
    Ok(())
}

pub fn preparation_error(prepared: bool, transported: bool, separate_response: bool, retained: bool)
    -> (error: Option<&'static str>)
    ensures error == if !prepared && transported { Some("native short report missing original preparation") }
        else if retained && separate_response { Some("retained-stream report cannot contain a separate response") }
        else { None },
{
    if !prepared && transported { return Some("native short report missing original preparation"); }
    if retained && separate_response { return Some("retained-stream report cannot contain a separate response"); }
    None
}

pub fn original_failure(status: Status, rows: &Vec<CheckResult>) -> (failure: Option<Option<usize>>)
    ensures match failure {
        None => status == Status::Passed,
        Some(None) => status != Status::Passed && !collection_policy::report_failure(rows@),
        Some(Some(i)) => status != Status::Passed && i < rows.len() &&
            (rows@[i as int].status == Status::Failed || rows@[i as int].status == Status::Blocked)
            && forall|j:int| 0 <= j < i ==> rows@[j].status != Status::Failed && rows@[j].status != Status::Blocked,
    },
{
    if matches!(status, Status::Passed) { None } else { Some(collection_policy::first_failure(rows)) }
}

pub fn candidate_allowed(has_path: bool, absolute: bool, name: bool, valid: bool) -> (ok: bool)
    ensures ok == (has_path && absolute && name && valid),
{
    has_path && absolute && name && valid
}

pub fn producer_command(path: bool, argv: bool) -> (result: Result<(), &'static str>)
    ensures result == if path && argv { Ok(()) } else { Err("unit judge command differs from profile") },
{
    if path && argv { Ok(()) } else { Err("unit judge command differs from profile") }
}

pub fn stored_report_error(schema: Option<&str>, expected: &str, path: Option<&str>, declared: &str)
    -> (error: Option<&'static str>)
    ensures error == if !(schema matches Some(v) && v@ == expected@) { Some("unit transport failed") }
        else if !(path matches Some(v) && v@ == declared@) { Some("original report path mismatch") }
        else { None },
{
    if !matches!(schema, Some(v) if v == expected) { Some("unit transport failed") }
    else if !matches!(path, Some(v) if v == declared) { Some("original report path mismatch") }
    else { None }
}

pub fn remaining_limit(limit: u64, consumed: u64) -> (left: u64)
    ensures left == if consumed >= limit { 0int } else { limit - consumed },
{
    if consumed >= limit { 0 } else { limit - consumed }
}

pub fn report_source<'a,T>(retained: bool, decoded: &'a T, inline: &'a T) -> (source: &'a T)
    ensures source == if retained { decoded } else { inline },
{
    if retained { decoded } else { inline }
}

pub fn preparation_matches(base: bool, actual: &str, candidate: &str, profile: &str,
    expected: &str, scope: bool) -> (ok: bool)
    ensures ok == (base && actual@ == candidate@ && profile@ == expected@ && scope),
{
    base && actual == candidate && profile == expected && scope
}

pub struct OriginalBinding<'a> {
    pub protocol: &'a str,
    pub scope: bool,
    pub base: bool,
    pub candidate: &'a str,
    pub expected: &'a str,
    pub initial: bool,
    pub initial_expected: bool,
    pub profile: &'a str,
    pub profile_expected: &'a str,
    pub config: &'a str,
    pub digest: &'a str,
    pub runner: Option<&'a str>,
    pub expected_runner: &'a str,
    pub producer: &'a str,
    pub judge: &'a str,
    pub stdin: &'a str,
    pub request: &'a str,
    pub response: bool,
    pub cwd: bool,
    pub failure: bool,
}

impl<'a> OriginalBinding<'a> {
    pub fn matches(&self) -> (ok: bool)
        ensures ok == (self.protocol@ == "chrono-ci-judge/v2"@ && self.scope && self.base && self.candidate@ == self.expected@
            && self.initial == self.initial_expected && self.profile@ == self.profile_expected@ && self.config@ == self.digest@
            && (self.runner matches Some(r) && r@ == self.expected_runner@) && self.producer@ == self.judge@
            && self.stdin@ == self.request@ && self.response && self.cwd && !self.failure),
    {
        self.protocol == SCOPED_PROTOCOL && preparation_matches(self.base, self.candidate, self.expected, self.profile, self.profile_expected, self.scope)
            && self.initial == self.initial_expected && self.config == self.digest && matches!(self.runner, Some(r) if r == self.expected_runner)
            && self.producer == self.judge && self.stdin == self.request && self.response && self.cwd && !self.failure
    }
}

pub struct Partition {
    pub schema: bool,
    pub base: bool,
    pub candidate: bool,
    pub scope: bool,
    pub owned: bool,
    pub global: bool,
    pub required: bool,
    pub other: bool,
    pub excluded: bool,
    pub unblocked: bool,
}

impl Partition {
    pub fn matches(&self) -> (ok: bool)
        ensures ok == (self.schema && self.base && self.candidate && self.scope && self.owned && self.global && self.required && self.other && self.excluded && self.unblocked),
    {
        self.schema && self.base && self.candidate && self.scope && self.owned && self.global && self.required && self.other && self.excluded && self.unblocked
    }
}

pub struct VersionBinding<'a> {
    pub program: &'a str,
    pub declared: &'a str,
    pub actual: &'a str,
    pub digest: &'a str,
    pub path: bool,
    pub absolute: bool,
    pub argv: bool,
    pub root: bool,
    pub environment: bool,
    pub stdin: &'a str,
    pub empty: &'a str,
}

impl<'a> VersionBinding<'a> {
    pub fn matches(&self) -> (ok: bool)
        ensures ok == (self.program@ == self.declared@ && self.actual@ == self.digest@ && self.path && self.absolute && self.argv
            && self.root && self.environment && self.stdin@ == self.empty@),
    {
        self.program == self.declared && self.actual == self.digest && self.path && self.absolute && self.argv && self.root && self.environment && self.stdin == self.empty
    }
}

/// Choose the collector's validation contract from the actual preparation and report label.
pub fn identity_environment(label: Option<&str>, prepared: bool) -> (mode: Option<bool>)
    ensures mode == match label {
        None => Some(false),
        Some(value) => if !prepared && value@ == "sha256"@ { Some(true) } else { None },
    },
{
    match label {
        None => Some(false),
        Some(value) if !prepared && equal_text(value,"sha256") => Some(true),
        Some(_) => None,
    }
}

/// Bind the original reply to the expected scoped protocol, request and evidence.
pub fn response_header(protocol: &str, reported: &str, expected: &str, count: usize, evidence: bool)
    -> (valid: bool)
    ensures valid == (protocol@ == "chrono-ci-judge/v2"@ && reported@ == expected@ && count > 0 && evidence),
{
    equal_text(protocol, SCOPED_PROTOCOL) && equal_text(reported, expected) && count > 0 && evidence
}

/// The set insertion is performed once by the reader, in original row order.
pub fn row_error(row: &CheckResult, new_id: bool) -> (error: Option<&'static str>)
    ensures error == if row.id@ == ""@ || row.cause@ == ""@ || !new_id {
        Some("invalid/duplicate judge result")
    } else { match (row.status, row.exit_code) {
        (Status::Passed, Some(code)) if code != 0 => Some("passed result has failing exit"),
        (Status::Failed, Some(0)) => Some("failed result has successful exit"),
        (Status::NotRequired, Some(_)) => Some("not-required result must have null exit_code"),
        _ => None,
    } },
{
    if !new_id || equal_text(row.id.as_str(), "") || equal_text(row.cause.as_str(), "") {
        return Some("invalid/duplicate judge result");
    }
    match (row.status, row.exit_code) {
        (Status::Passed, Some(code)) if code != 0 => Some("passed result has failing exit"),
        (Status::Failed, Some(0)) => Some("failed result has successful exit"),
        (Status::NotRequired, Some(_)) => Some("not-required result must have null exit_code"),
        _ => None,
    }
}
}

/// Decode the response recorded by a unit and bind it to the request and process exit.
#[cfg(not(verus_keep_ghost))]
// verus-boundary 666c601b475e2f33be8b19b4a463324d8ef44c17eb5ad808ecd908fda224a216 Decode the Serde response for response_header, row_error and unit_outcome_matches, tracking IDs in the native set.
pub fn unit_response(value: &Value, request_id: &str, exit: i32) -> Result<Response, String> {
    let response = Response::deserialize(value).map_err(|error| error.to_string())?;
    if !response_header(
        &response.protocol,
        &response.request_id,
        request_id,
        response.results.len(),
        response.evidence.as_object().is_some_and(|e| !e.is_empty()),
    ) {
        return Err("empty or mismatched judge response".into());
    }
    let mut ids = BTreeSet::new();
    for row in &response.results {
        if let Some(error) = row_error(row, ids.insert(&row.id)) {
            return Err(error.into());
        }
    }
    if !verified_collection::unit_outcome_matches(&response.results, response.status, exit) {
        return Err("judge exit/status/results disagreement".into());
    }
    Ok(response)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 5d2dd951383a8efebbeed32c19ba661147cea06e5c268431c19ceb2a7f6130ff Request a retained path and read a regular file under original_size_allowed and bounded_original.
fn read(
    root: &Path,
    path: &str,
    policy: &Policy,
    limit_name: &str,
    limit: u64,
) -> Result<Vec<u8>, String> {
    units::artifact_path(path)?;
    if !policy.in_artifact_directory(path) {
        return Err("collection input is not a declared artifact".into());
    }
    let storage = crate::storage::Storage::open(root)?;
    storage.call::<()>(object!({"operation":"retain-read","path":path}))?;
    let resolved: std::path::PathBuf =
        storage.call(object!({"operation":"checked-path","path":path}))?;
    let meta = fs::symlink_metadata(&resolved).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err(format!("collection input must be a regular file: {path}"));
    }
    let overflow = |observed| {
        format!("collection input exceeds {limit_name}: {path} ({observed} > {limit} bytes)")
    };
    if !verified_collection::original_size_allowed(meta.len(), limit) {
        return Err(overflow(meta.len()));
    }
    let mut bytes = Vec::new();
    fs::File::open(resolved)
        .map_err(|e| e.to_string())?
        .take(verified_collection::original_read_cap(limit))
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    verified_collection::bounded_original(bytes, limit).map_err(|size| overflow(size as u64))
}

verus! {
pub open spec fn lower_hex(c: u8) -> bool {
    48 <= c <= 57 || 97 <= c <= 102
}

pub(super) fn digest(s: &str) -> (valid: bool)
    ensures valid == valid_digest(s),
{
    let b = s.as_bytes();
    if b.len() != 64 { return false; }
    let mut i = 0usize;
    while i < b.len()
        invariant b@ == s.spec_bytes(), i <= b.len() == 64, forall|j:int| 0 <= j < i ==> lower_hex(#[trigger] b@[j]),
        decreases b.len() - i,
    {
        let c = b[i];
        if !(b'0' <= c && c <= b'9' || b'a' <= c && c <= b'f') {
            assert(!lower_hex(s.spec_bytes()[i as int]));
            return false;
        }
        i += 1;
    }
    true
}

pub fn report_error(registered: bool, new_unit: bool, new_path: bool,
    report: &str, runner: &str, judge: &str) -> (error: Option<&'static str>)
    ensures error == if !registered { Some("unknown unit") }
        else if !new_unit { Some("duplicate unit") }
        else if !new_path { Some("colliding path") }
        else if !valid_digest(report) || !valid_digest(runner) || !valid_digest(judge) {
            Some("invalid identity")
        } else { None },
{
    if !registered { Some("unknown unit") }
    else if !new_unit { Some("duplicate unit") }
    else if !new_path { Some("colliding path") }
    else if !digest(report) || !digest(runner) || !digest(judge) { Some("invalid identity") }
    else { None }
}

pub open spec fn valid_digest(s: &str) -> bool {
    s.spec_bytes().len() == 64 && forall|i: int| 0 <= i < 64 ==> lower_hex(#[trigger] s.spec_bytes()[i])
}

pub fn missing_reports<'a>(required: &[&'a str], supplied: &BTreeSet<&str>)
    -> (missing: Vec<&'a str>)
    requires vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(), vstd::std_specs::btree::btree_set_inv(supplied),
    ensures missing@ == required@.filter(|unit: &str| !supplied.deep_view().contains(unit@)),
{
    let mut missing = Vec::new();
    let mut i = 0usize;
    let ghost absent = |unit: &str| !supplied.deep_view().contains(unit@);
    while i < required.len()
        invariant i <= required.len(), absent == (|unit: &str| !supplied.deep_view().contains(unit@)), missing@ == required@.take(i as int).filter(absent),
            vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(), vstd::std_specs::btree::btree_set_inv(supplied),
        decreases required.len() - i,
    {
        let unit = required[i];
        let found = supplied.contains(&unit);
        assert(!found == absent(unit));
        if !found { missing.push(unit); }
        proof {
            assert(required@.take(i+1) =~= required@.take(i as int).push(unit));
            required@.take(i as int).lemma_filter_push(unit, absent);
        }
        i += 1;
    }
    assert(required@.take(i as int) =~= required@);
    missing
}

pub enum VersionCheck { Failed, Accept, Replay, Mismatch }

/// A reported version cannot override a failed probe or conflicting declarations.
pub fn version_check(exit: i32, failed: bool, no_pin: bool, pin: Option<&str>,
    nonblank: bool, requirements: Option<bool>, observed: &str) -> (action: VersionCheck)
    ensures action == if exit != 0 || failed { VersionCheck::Failed }
        else if no_pin && requirements.is_none() { VersionCheck::Accept }
        else if no_pin && requirements == Some(true) { VersionCheck::Replay }
        else if !no_pin && requirements.is_none() && nonblank
            && (pin matches Some(value) && value@ == observed@) { VersionCheck::Accept }
        else { VersionCheck::Mismatch },
{
    if exit != 0 || failed { return VersionCheck::Failed; }
    if no_pin {
        return match requirements {
            None => VersionCheck::Accept,
            Some(true) => VersionCheck::Replay,
            Some(false) => VersionCheck::Mismatch,
        };
    }
    if requirements.is_none() && nonblank {
        if let Some(value) = pin {
            if equal_text(value, observed) { return VersionCheck::Accept; }
        }
    }
    VersionCheck::Mismatch
}

/// The caller supplies the native digest and UTF-8 decoding of each byte stream.
pub fn stream_agrees(recorded_hash: &str, actual_hash: &str, text: &str, decoded: &str) -> (ok: bool)
    ensures ok == (recorded_hash@ == actual_hash@ && text@ == decoded@),
{
    equal_text(recorded_hash, actual_hash) && equal_text(text, decoded)
}

pub fn process_agrees(executable: &str, stdout: bool, stderr: bool,
    environment: &str, bound: bool) -> (ok: bool)
    ensures ok == (valid_digest(executable) && stdout && stderr && valid_digest(environment) && bound),
{
    digest(executable) && stdout && stderr && digest(environment) && bound
}

pub fn publication_schema(retained: bool) -> (schema: &'static str)
    ensures schema@ == if retained { "chrono-check-report/v2"@ } else { "chrono-check-report/v1"@ },
{
    if retained { "chrono-check-report/v2" } else { "chrono-check-report/v1" }
}

pub fn report_transport(schema: Option<&str>, retained: bool, failure: bool) -> (valid: bool)
    ensures valid == (!failure && (schema matches Some(name) && name@ == if retained {
        "chrono-check-report/v2"@
    } else { "chrono-check-report/v1"@ })),
{
    if let Some(name) = schema { !failure && equal_text(name, publication_schema(retained)) }
    else { false }
}

pub fn git_facts_needed(directory: bool, reference: bool, retained: bool) -> (needed: bool)
    ensures needed == (directory || reference || retained),
{
    directory || reference || retained
}
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary e24721cf757f13a23e1a896dee54670be09d809be7801a1b6d9b93bdd6ecc6df Decode optional JSON declarations for version_check and dispatch the requested native feature replay.
pub fn check_unit_version(
    declaration: &Value,
    exit_code: i32,
    failure: Option<&str>,
    stdout: &str,
    check_features: impl FnOnce(&Value) -> Result<(), String>,
) -> Result<(), String> {
    let expected = &declaration["expected_version"];
    let requirements = declaration.get("version_requirements");
    match version_check(
        exit_code,
        failure.is_some(),
        expected.is_null(),
        expected.as_str(),
        expected.as_str().is_some_and(|v| !v.trim().is_empty()),
        requirements.map(|value| value.as_array().is_some_and(|v| !v.is_empty())),
        stdout.trim_end(),
    ) {
        VersionCheck::Failed => Err(format!(
            "unit tool version probe exited {exit_code}: {failure:?}"
        )),
        VersionCheck::Accept => Ok(()),
        VersionCheck::Replay => check_features(&declaration["version_requirements"]),
        VersionCheck::Mismatch => Err("unit tool version/binding mismatch".into()),
    }
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary c1cf540283f76d96b45e0bcd84971ffa37b70527a2700f4db388ff096a9ab20a Hash and decode raw process streams to supply stream_agrees and process_agrees.
fn process(p: &ProcessResult, environment_matches: bool) -> Result<(), String> {
    if !process_agrees(
        &p.sha256,
        stream_agrees(
            &p.stdout_sha256,
            &sha256(&p.stdout_bytes),
            &p.stdout,
            &String::from_utf8_lossy(&p.stdout_bytes),
        ),
        stream_agrees(
            &p.stderr_sha256,
            &sha256(&p.stderr_bytes),
            &p.stderr,
            &String::from_utf8_lossy(&p.stderr_bytes),
        ),
        &p.environment_digest,
        environment_matches,
    ) {
        return Err("unit original process bytes or identity mismatch".into());
    }
    Ok(())
}

/// Typed report/preparation/receipt/stream acquisition shared by native gather
/// and the canonical collector. Supplying these bytes is not report acceptance.
#[cfg(not(verus_keep_ghost))]
pub struct UnitOriginals {
    pub report: Value,
    pub request: Request,
    pub producer: ProcessResult,
    pub retained_report_path: Option<String>,
    pub git_facts_path: Option<String>,
}

#[cfg(not(verus_keep_ghost))]
impl UnitOriginals {
    /// Verify the recorded command and its represented environment on the
    /// producer's host, including a bare program selected from its search path.
    // verus-boundary 82ca799a375cf4032fd039821177d48232f883f7b57cfbc85022880fb4ced898 Obtain native environment digests, search path and executable observations for identity_environment, candidate_allowed and producer_command.
    pub fn validate_producer(&self, config: &CheckConfig) -> Result<(), String> {
        let producer = &self.producer;
        let original = &self.request;
        let wire = &self.report["judge"];
        let program = &config.judge.program;
        let prepared = original.observations["preparation"].is_object();
        let label = wire
            .get("environment_representation")
            .map(|value| {
                value
                    .as_str()
                    .ok_or("unit environment representation must be a string")
            })
            .transpose()?;
        let path_matches = match identity_environment(label, prepared) {
            Some(false) => {
                if wire.get("unit_environment_digest").is_some()
                    || wire.get("program_candidates_sha256").is_some()
                {
                    return Err("unit environment representation missing".into());
                }
                process(
                    producer,
                    producer.environment_digest == crate::codec::digest(&producer.environment)?,
                )?;
                let search = producer
                    .environment
                    .get("PATH")
                    .map(String::as_str)
                    .unwrap_or("");
                crate::files::program_candidates(&original.host_root, program, Some(search))?
                    .contains(&producer.executable)
            }
            Some(true) => {
                let commitment = crate::codec::digest(&(
                    &producer.environment_digest,
                    &producer.environment,
                    &wire["program_candidates_sha256"],
                ))?;
                process(producer, wire["unit_environment_digest"] == commitment)?;
                if !producer.environment.values().all(|value| digest(value)) {
                    return Err("invalid unit environment identity".into());
                }
                if program.contains('/') {
                    wire.get("program_candidates_sha256").is_none()
                        && producer.executable == original.host_root.join(program)
                } else {
                    let candidates: Vec<String> =
                        serde_json::from_value(wire["program_candidates_sha256"].clone())
                            .map_err(|_| "unit program candidate identities missing")?;
                    candidate_allowed(
                        producer.environment.contains_key("PATH"),
                        producer.executable.is_absolute(),
                        producer.executable.file_name() == Some(std::ffi::OsStr::new(program)),
                        candidates.iter().all(|value| digest(value)),
                    ) && candidates.contains(&crate::codec::digest(&producer.executable)?)
                }
            }
            None => return Err("unsupported unit environment representation".into()),
        };
        let expected_argv = std::iter::once(producer.executable.to_string_lossy().into_owned())
            .chain(config.judge.args.iter().cloned());
        producer_command(
            path_matches,
            expected_argv.eq(producer.argv.iter().cloned()),
        )
        .map_err(String::from)
    }
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 9895da297bb0de497b68f7a23bbd5fe744bb88567434e2a83a6cd5c843711d33 Decode the transport, resolve and restore bounded original streams using stored_report_error, remaining_limit, report_transport, scope_matches, preparation_error and git_facts_needed.
pub fn unit_originals(
    root: &Path,
    config: &CheckConfig,
    unit: &str,
    bytes: &[u8],
    transport: Option<&ArtifactTransport>,
    mut read: impl FnMut(&Original, u64) -> Result<Vec<u8>, String>,
) -> Result<UnitOriginals, String> {
    let mut read = |o: &Original, limit: u64| -> Result<Vec<u8>, String> {
        originals::original_path(root, o, transport)?;
        let raw = read(o, limit)?;
        if !verified_collection::original_size_allowed(raw.len() as u64, limit) {
            return Err(format!("unit original digest/limit mismatch: {}", o.path));
        }
        Ok(raw)
    };
    let published = json(bytes)?;
    let retained_streams = units::reference_publication(root, config)?;
    let report_schema = publication_schema(retained_streams);
    let limits: CollectionLimits = config
        .policy
        .get("collection_limits")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    let mut retained_report_path = None;
    let (report, mut remaining) = if retained_streams {
        let reference: ReportReference =
            serde_json::from_value(published).map_err(|e| e.to_string())?;
        if reference.schema != "chrono-check-reference/v1" {
            return Err("unit report reference schema mismatch".into());
        }
        let path = originals::original_path(root, &reference.original, transport)?;
        let raw = read(&reference.original, limits.report_bytes)?;
        let admitted =
            requirements::admitted_report(&raw, &sha256(&raw), &reference.original.sha256)
                .ok_or_else(|| format!("original report digest mismatch: {unit} ({path})"))?;
        let original = json(admitted)?;
        if let Some(cause) = stored_report_error(
            original["schema"].as_str(),
            report_schema,
            original["retained_report"].as_str(),
            &reference.original.path,
        ) {
            return Err(format!("{cause}: {unit}"));
        }
        retained_report_path = Some(path);
        (
            original,
            remaining_limit(limits.report_bytes, raw.len() as u64),
        )
    } else {
        (
            published,
            remaining_limit(limits.report_bytes, bytes.len() as u64),
        )
    };
    if !report_transport(
        report["schema"].as_str(),
        retained_streams,
        report.get("transport_failure").is_some(),
    ) {
        return Err(format!("unit transport failed: {}", unit));
    }
    let original: Request =
        serde_json::from_value(report["request"].clone()).map_err(|e| e.to_string())?;
    let preparation = original
        .observations
        .get("preparation")
        .filter(|b| b.is_object());
    if let Some(binding) = preparation {
        originals::with_originals::<()>(
            root,
            object!({"operation":"validate-portable-binding","binding":binding,"transport":transport}),
            |o| read(o, 64 * 1024 * 1024),
        )?;
        let prepared: PreparedCheck =
            serde_json::from_value(binding["result"].clone()).map_err(|e| e.to_string())?;
        if !crate::wire::scope_matches(&prepared.scope, &original.scope) {
            return Err("original preparation scope differs from collected unit".into());
        }
    }
    if let Some(error) = preparation_error(
        preparation.is_some(),
        transport.is_some(),
        report.get("response").is_some(),
        retained_streams,
    ) {
        return Err(error.into());
    }
    let producer: ProcessResult = if retained_streams {
        originals::with_originals(
            root,
            object!({"operation":"restore-scoped-process","process":report["judge"],"limit":remaining}),
            |original| {
                let raw = read(original, remaining)?;
                remaining = remaining_limit(remaining, raw.len() as u64);
                Ok(raw)
            },
        )?
    } else {
        serde_json::from_value(report["judge"].clone()).map_err(|e| e.to_string())?
    };
    let mut git_facts_path = None;
    if git_facts_needed(
        original.observations.get("git_facts_directory").is_some(),
        report["response"]["evidence"]
            .get("git_facts_original")
            .is_some(),
        retained_streams,
    ) {
        let decoded = json(&producer.stdout_bytes)?;
        if let Some(reference) =
            originals::git_facts_reference(&original.observations, &decoded["evidence"])?
        {
            let raw = read(&reference, remaining)?;
            if !equal_text(&sha256(&raw), &reference.sha256) {
                return Err("unit Git facts original digest mismatch".into());
            }
            git_facts_path = Some(originals::original_path(root, &reference, transport)?);
        }
    }
    Ok(UnitOriginals {
        report,
        request: original,
        producer,
        retained_report_path,
        git_facts_path,
    })
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary f56212a1d4d9975964d2d1a7f8b104afc3a5df9b86a55ee43b84bbf91e99100c Pass receipt_error-admitted envelopes to the runner's expand-record operation.
fn expanded_receipt(
    session: &mut crate::runtime_session::Session,
    row: &Value,
) -> Result<Receipt, String> {
    let original = &row["receipt"];
    if let Some(error) = verified_collection::receipt_error(
        row.get("process").is_some(),
        original["process"].get("encoding").is_some(),
    ) {
        return Err(error.into());
    }
    session.call(object!({"operation":"expand-record","record":original}))
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary d682d1968fe5f15395b6a63c7694128c3ba60b978c5e6dc8b7fe06d03bd94285 Run the collector with a live retained storage session, propagating close failures.
pub(super) fn collect(
    req: &Request,
    reader: &Reader,
    manifest: &str,
    config: &CheckConfig,
    snapshot: &Snapshot,
    selected: &BTreeSet<String>,
    methods: &BTreeMap<String, Vec<Method>>,
    declarations: &Value,
    environment_policy: &Value,
) -> Result<Response, String> {
    crate::storage::Storage::with(&req.host_root, || {
        collect_checked(
            req,
            reader,
            manifest,
            config,
            snapshot,
            selected,
            methods,
            declarations,
            environment_policy,
        )
    })
}

/// Check the whole inventory before consuming reports. A failed admission must
/// identify the rejected row without presenting unvisited rows as verified.
#[cfg(not(verus_keep_ghost))]
// verus-boundary 0c112f0468c1d100bdd2896b05d71b9b2d3e64947a474e9430f8237bac28cb00 Decode the native manifest and attach locator diagnostics to report_error, missing_reports and the prefix returned by consume_inventory and read_prefix.
pub fn inspect_collection(
    bytes: Result<Vec<u8>, String>,
    manifest: &str,
    output: &str,
    units: &BTreeMap<String, crate::wire::Unit>,
    required: &[String],
    inspect: impl FnMut(&originals::ReportInput) -> Result<Value, String>,
) -> Result<(String, Vec<Value>), (String, Value)> {
    let manifest_sha256 = bytes.as_ref().ok().map(|raw| sha256(raw));
    let mut reports = vec![];
    let mut pending: BTreeSet<_> = required.iter().map(String::as_str).collect();
    let mut missing = Vec::new();
    let mut rejected = None;
    let check = (|| -> Result<(), String> {
        let inputs: Manifest = decode(&bytes?)?;
        if !equal_text(&inputs.schema, "chrono-ci-collection/v1") {
            return Err("unsupported collection manifest".into());
        }
        let mut supplied = BTreeSet::new();
        let mut paths = BTreeSet::from([manifest, output]);
        let locator =
            |r: &originals::ReportInput| object!({"unit":r.unit, "path":r.path, "sha256":r.sha256});
        for input in &inputs.reports {
            let Some(reason) = report_error(
                units.contains_key(&input.unit),
                supplied.insert(input.unit.as_str()),
                paths.insert(input.path.as_str()),
                &input.sha256,
                &input.runner_sha256,
                &input.judge_sha256,
            ) else {
                continue;
            };
            rejected = Some(locator(input));
            return Err(format!("{reason} in CI unit report: {}", input.unit));
        }
        missing = missing_reports(&pending.iter().copied().collect::<Vec<_>>(), &supplied);
        let inspect = std::cell::RefCell::new(inspect);
        let (prefix, failure) = consume_inventory(&missing, || {
            requirements::read_prefix(&inputs.reports, |input| inspect.borrow_mut()(input))
        })
        .ok_or_else(|| format!("missing required CI unit report: {}", missing.join(", ")))?;
        reports = prefix;
        if let Some(error) = failure {
            rejected = Some(locator(&inputs.reports[reports.len()]));
            for input in &inputs.reports[..reports.len()] {
                pending.remove(input.unit.as_str());
            }
            return Err(error);
        }
        Ok(())
    })();
    match (check, manifest_sha256) {
        (Ok(()), Some(digest)) => Ok((digest, reports)),
        (Err(cause), digest) => Err((
            cause,
            object!({
                "manifest_sha256":digest, "reports":reports, "unverified_units":pending,
                "missing_units":missing, "rejected_report":rejected
            }),
        )),
        (Ok(()), None) => unreachable!("reading the manifest is required for success"),
    }
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 8e6f9f1088282316d616f18569dfddf0891db7dd4320574a28a260efef80d6ef Consume the manifest via inspect_collection and decode_unit_input, serialize original_failure or replay the bound plan and receipts and publish rejected_collection or response_status with native evidence.
fn collect_checked(
    req: &Request,
    reader: &Reader,
    manifest: &str,
    config: &CheckConfig,
    snapshot: &Snapshot,
    selected: &BTreeSet<String>,
    methods: &BTreeMap<String, Vec<Method>>,
    declarations: &Value,
    environment_policy: &Value,
) -> Result<Response, String> {
    let p = &snapshot.policy;
    let units = p
        .units
        .as_ref()
        .ok_or("collection requires registered units")?;
    let required = units::required(&req.host_root, units, selected)?;
    let limits = p.collection_limits.clone().unwrap_or_default();
    let manifest_bytes = read(
        &req.host_root,
        manifest,
        p,
        "manifest_bytes",
        limits.manifest_bytes,
    );
    let not_required: Vec<_> = snapshot
        .plans
        .keys()
        .filter(|t| !selected.contains(*t))
        .cloned()
        .collect();
    let mut results = vec![CheckResult {
        id: "ci.inventory".into(),
        status: Status::Passed,
        cause: "fixed endpoints, complete global selection and explicit unit assignments validated"
            .into(),
        exit_code: None,
    }];
    let mut retained_originals = Vec::new();
    let retained_streams = units::reference_publication(&req.host_root, config)?;
    let inspect = |input: &originals::ReportInput| -> Result<Value, String> {
        let originals = read_unit_input(req, input, config, p, &limits)?;
        retained_originals.extend(originals.retained_report_path);
        retained_originals.extend(originals.git_facts_path);
        let original = originals.request;
        let producer = originals.producer;
        let response = decode_unit_input(
            req,
            input,
            &originals.report,
            &original,
            &producer,
            retained_streams,
        )?;
        if let Some(index) = original_failure(response.status, &response.results) {
            let reference = format!("original report {} ({})", input.path, input.sha256);
            let cause = match index {
                Some(index) => {
                    let row = &response.results[index];
                    format!("{} | {} ({reference})", row.id, row.cause)
                }
                None => format!("unit failed; {reference}"),
            };
            results.push(CheckResult {
                id: format!("ci.unit.{}", input.unit),
                status: Status::Failed,
                cause,
                exit_code: Some(producer.exit_code),
            });
            return Ok(
                object!({"unit":input.unit,"path":input.path,"sha256":input.sha256,"status":"failed-original-retained"}),
            );
        }
        let unit_results = response.results;
        let owned = units::selection(&req.host_root, units, selected, &input.unit)?;
        let e = &response.evidence;
        let binding = Partition {
            schema: e["scope"] == config.schema,
            base: e["base"] == object!(req.base),
            candidate: e["candidate"] == req.candidate,
            scope: e["execution_scope"] == object!(original.scope),
            owned: e["selected"] == object!(owned),
            global: e["global_selected"] == object!(selected),
            required: e["required_units"] == object!(required),
            other: e["assigned_elsewhere"]
                == object!(selected.difference(&owned).collect::<Vec<_>>()),
            excluded: e["not_required"] == object!(not_required),
            unblocked: e["blocked"] == object!([]),
        };
        if !binding.matches() {
            return Err("unit obligation partition differs from current global plan".into());
        }
        let plan: Execution =
            serde_json::from_value(e["plan"].clone()).map_err(|e| e.to_string())?;
        let routes =
            super::route_query::installed(&req.host_root, &snapshot.tools, "chrono-judge-routes")?;
        super::route_query::check_scoped_plan(
            &req.host_root,
            &routes,
            &plan,
            &super::scoped_binding(&original),
            &super::report_path(&req.host_root, &original, config)?,
        )?;
        if plan.root != original.host_root {
            return Err("unit plan binding mismatch".into());
        }
        check_environment(environment_policy, &plan)?;
        let super::route_query::Ordered {
            selected: chosen,
            operations,
        } = super::route_query::Graph {
            selected: &owned,
            plans: &snapshot.plans,
            methods,
            execute: &snapshot.execute,
        }
        .ordered(&req.host_root, &routes, Some(&plan.binding))?;
        if !same_execution_plan(
            plan.scheduling == snapshot.scheduling,
            || object!(chosen) == object!(plan.selected),
            || object!(operations) == object!(plan.operations),
        ) {
            return Err(
                "unit execution plan differs from registered operations/order/bounds".into(),
            );
        }
        replay_tools(req, &routes, &plan, &operations, declarations)?;
        replay_receipts(
            req,
            reader,
            snapshot,
            &routes,
            &plan,
            &operations,
            &unit_results,
            &not_required,
            e,
        )?;
        results.push(CheckResult {
            id: format!("ci.unit.{}", input.unit),
            status: Status::Passed,
            cause: "original unit report verified against fixed endpoints and candidate plan"
                .into(),
            exit_code: None,
        });
        Ok(
            object!({"unit":input.unit,"path":input.path,"sha256":input.sha256,"runner_sha256":input.runner_sha256,"judge_sha256":input.judge_sha256,"plan":plan.identity,"status":"verified"}),
        )
    };
    let (manifest_sha256, verified) = match inspect_collection(
        manifest_bytes,
        manifest,
        &config.report_path,
        units,
        &required,
        inspect,
    ) {
        Ok(verified) => verified,
        Err((cause, diagnostics)) => {
            let (status, failures) = verified_collection::rejected_collection(results, cause);
            return Ok(Response {
                protocol: units::scope_protocol(req).into(),
                request_id: req.request_id.clone(),
                status,
                results: failures,
                evidence: object!({
                    "scope":config.schema, "execution_scope":req.scope,
                    "base":req.base, "candidate":req.candidate, "global_selected":selected,
                    "required_units":required, "collection_failure":diagnostics,
                    "retained_originals":retained_originals, "executed":[], "parity":"unestablished"
                }),
            });
        }
    };
    Ok(Response {
        protocol: units::scope_protocol(req).into(),
        request_id: req.request_id.clone(),
        status: verified_collection::response_status(&results),
        results,
        evidence: object!({"scope":config.schema,"execution_scope":req.scope,"base":req.base,"candidate":req.candidate,
            "global_selected":selected,"required_units":required,"manifest_sha256":manifest_sha256,"reports":verified,
            "collection_limits":limits,"retained_originals":retained_originals,
            "executed":[],"acceptance":"global collection; no business operations executed",
            "input_closure":"incomplete: report identity pins are caller supplied; build provenance and external input closure are not certified",
            "parity":"unestablished"}),
    })
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 16adeb6aed102fabfaa41788bf4a54992568e547e2689aadbf503d7adf6e17e9 Read the report within the configured bound and restore its transport through admitted_report, unit_originals and validate_producer.
fn read_unit_input(
    req: &Request,
    input: &originals::ReportInput,
    config: &CheckConfig,
    p: &Policy,
    limits: &CollectionLimits,
) -> Result<UnitOriginals, String> {
    let bytes = read(
        &req.host_root,
        &input.path,
        p,
        "report_bytes",
        limits.report_bytes,
    )?;
    let admitted = requirements::admitted_report(&bytes, &sha256(&bytes), &input.sha256)
        .ok_or_else(|| format!("unit report digest mismatch: {}", input.unit))?;
    if input
        .artifacts
        .as_ref()
        .is_some_and(|t| !p.in_artifact_directory(&t.directory))
    {
        return Err("original evidence transport is not a declared artifact".into());
    }
    let originals = unit_originals(
        &req.host_root,
        config,
        &input.unit,
        admitted,
        input.artifacts.as_ref(),
        |o, limit| {
            let path = originals::original_path(&req.host_root, o, input.artifacts.as_ref())?;
            read(
                &req.host_root,
                &path,
                p,
                "report_bytes (original/stream budget)",
                limit,
            )
        },
    )?;
    originals.validate_producer(config)?;

    Ok(originals)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary bd6c5c5abe80cba769e31a04e2be65b33d210aae4fce17f5f487f77cf93cb4d7 Deserialize the prepared request and stdout into preparation_matches, report_source and OriginalBinding and preserve native host paths.
fn decode_unit_input(
    req: &Request,
    input: &originals::ReportInput,
    report: &Value,
    original: &Request,
    producer: &ProcessResult,
    retained_streams: bool,
) -> Result<Response, String> {
    if let Some(binding) = original
        .observations
        .get("preparation")
        .filter(|b| b.is_object())
    {
        let prepared: PreparedCheck =
            serde_json::from_value(binding["result"].clone()).map_err(|e| e.to_string())?;
        if !preparation_matches(
            prepared.base == req.base,
            &prepared.candidate,
            &req.candidate,
            &prepared.profile,
            &req.config_path,
            crate::wire::scope_matches(&prepared.scope, &original.scope),
        ) {
            return Err("original preparation differs from collected unit".into());
        }
    }
    let decoded = json(&producer.stdout_bytes)?;
    let response_value = report_source(retained_streams, &decoded, &report["response"]);
    let response = unit_response(response_value, &original.request_id, producer.exit_code)?;
    let binding = OriginalBinding {
        protocol: &original.protocol,
        scope: crate::wire::scope_matches(
            &original.scope,
            &Some(Scope::Unit {
                unit: input.unit.clone(),
            }),
        ),
        base: original.base == req.base,
        candidate: &original.candidate,
        expected: &req.candidate,
        initial: original.initial,
        initial_expected: req.initial,
        profile: &original.config_path,
        profile_expected: &req.config_path,
        config: &original.config_sha256,
        digest: &req.config_sha256,
        runner: report["runner"]["sha256"].as_str(),
        expected_runner: &input.runner_sha256,
        producer: &producer.sha256,
        judge: &input.judge_sha256,
        stdin: &producer.stdin_sha256,
        request: &sha256(&serde_json::to_vec(original).map_err(|e| e.to_string())?),
        response: &decoded == response_value,
        cwd: producer.cwd == original.host_root,
        failure: producer.failure.is_some(),
    };
    if !binding.matches() {
        return Err(format!(
            "unit endpoints/config/scope/executable/original response mismatch: {}",
            input.unit
        ));
    }

    Ok(response)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary f29d9f325e56758eeb41153f7e6e26419faba5b2317006d8003cb891b9ed4350 Obtain literal and inherited keys from native JSON maps for environment_valid.
fn check_environment(environment_policy: &Value, plan: &Execution) -> Result<(), String> {
    let literals = environment_policy["values"]
        .as_object()
        .ok_or("environment literals missing")?;
    environment_valid(
        literals.iter().all(|(key, value)| {
            plan.environment.get(key).map(|s| object!(s)).as_ref() == Some(value)
        }),
        || {
            environment_policy["inherit"]
                .as_array()
                .is_none_or(|inherit| {
                    let allowed: BTreeSet<_> = inherit
                        .iter()
                        .filter_map(Value::as_str)
                        .chain(literals.keys().map(String::as_str))
                        .collect();
                    plan.environment
                        .keys()
                        .all(|key| allowed.contains(key.as_str()))
                })
        },
    )
    .map_err(String::from)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 411157d1dc177f006dc9c65f8cd9e519bdbd32c25acea8d39bd1f41d0607d43f Resolve the declared tool set and supply captured processes to VersionBinding and check_unit_version, including the routes replay.
fn replay_tools(
    req: &Request,
    routes: &Path,
    plan: &Execution,
    operations: &[crate::route_wire::Operation],
    declarations: &Value,
) -> Result<(), String> {
    let tool_ids: BTreeSet<_> = operations.iter().map(|o| o.method.tool.clone()).collect();
    if plan.tools.keys().cloned().collect::<BTreeSet<_>>() != tool_ids {
        return Err("unit tool set differs from plan".into());
    }
    for (id, tool) in &plan.tools {
        let definitions: Vec<_> = declarations
            .as_array()
            .ok_or("tool declarations missing")?
            .iter()
            .filter(|v| v["id"] == *id)
            .collect();
        if definitions.len() != 1 {
            return Err("unit tool declaration missing/ambiguous".into());
        }
        let declaration = definitions[0];
        process(
            &tool.version,
            tool.version.environment_digest == crate::codec::digest(&tool.version.environment)?,
        )?;
        let mut argv = vec![tool.path.to_string_lossy().into_owned()];
        argv.extend(strings(&declaration["version_argv"])?);
        let binding = VersionBinding {
            program: &tool.program,
            declared: declaration["program"].as_str().ok_or("tool program")?,
            actual: &tool.version.sha256,
            digest: &tool.sha256,
            path: tool.version.executable == tool.path,
            absolute: tool.path.is_absolute(),
            argv: tool.version.argv == argv,
            root: tool.version.cwd == plan.root,
            environment: tool.version.environment == plan.environment,
            stdin: &tool.version.stdin_sha256,
            empty: &sha256(&[]),
        };
        if !binding.matches() {
            return Err("unit tool version/binding mismatch".into());
        }
        check_unit_version(
            declaration,
            tool.version.exit_code,
            tool.version.failure.as_deref(),
            &tool.version.stdout,
            |requirements| {
                let consumers: Vec<_> = operations
                    .iter()
                    .filter(|op| op.method.tool == *id)
                    .map(|op| &op.method.operation)
                    .collect();
                let reply: Value = super::route_query::read(
                    &req.host_root,
                    &routes,
                    "retained-tool-v1",
                    &object!({
                        "tool":tool, "program":tool.program, "version_argv":declaration["version_argv"],
                        "environment":plan.environment, "root":plan.root, "expected_version":null,
                        "version_requirements":requirements, "consumers":consumers
                    }),
                )?;
                if reply != object!({"sha256":tool.sha256}) {
                    return Err("unit tool replay digest mismatch".into());
                }
                Ok(())
            },
        )?;
    }

    Ok(())
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 694fea485c225971dabf5bd8d60b21697ba56ba0f5034e1f845707ee5226ec47 Expand native process receipts and query routes in order for execution_error, bind_receipt, operation_accepted and coverage_accepted.
fn replay_receipts(
    req: &Request,
    reader: &Reader,
    snapshot: &Snapshot,
    routes: &Path,
    plan: &Execution,
    operations: &[crate::route_wire::Operation],
    unit_results: &Vec<CheckResult>,
    not_required: &Vec<String>,
    e: &Value,
) -> Result<(), String> {
    let expected_ops: Vec<_> = operations
        .iter()
        .map(|o| o.method.operation.clone())
        .collect();
    let expected_ids = verified_collection::borrow_texts(&expected_ops);
    let binding =
        source_binding::Binding::prepare(reader, &req.host_root, operations, &snapshot.filemap)?;
    let not_required_ids = verified_collection::borrow_texts(not_required);
    let executed = e["executed"].as_array().ok_or("unit executions missing")?;
    if let Some(error) = verified_collection::execution_error(
        e["operations"] == object!(expected_ops),
        executed.len(),
        operations.len(),
        e["execution_evidence_schema"].as_str(),
    ) {
        return Err(error.into());
    }
    let program = crate::observed::installed(&req.host_root)?;
    let mut evidence =
        crate::runtime_session::Session::open(&req.host_root, &program, "judge-evidence-v1")?;
    let receipts: Vec<_> = executed
        .iter()
        .map(|row| expanded_receipt(&mut evidence, row))
        .collect();
    evidence.close()?;
    let supplied = operations
        .iter()
        .zip(&receipts)
        .filter_map(|(op, result)| {
            result
                .as_ref()
                .ok()
                .map(|receipt| (op.method.operation.as_str(), receipt))
        })
        .collect();
    let mut checks = super::route_query::check_receipts(&req.host_root, routes, plan, supplied)?;
    for ((operation, row), receipt) in operations.iter().zip(executed).zip(receipts) {
        bind_receipt(
            receipt.as_ref().map_err(Clone::clone),
            || checks.remove(&operation.method.operation).flatten(),
            |receipt| {
                binding.check("passed", operation.method.operation.as_str(), Some(receipt))?;
                if !verified_collection::operation_accepted(
                    unit_results,
                    &operation.method.operation,
                    row["operation"].as_str(),
                    receipt.process.exit_code,
                    receipt.process.failure.is_some(),
                ) {
                    return Err("unit operation original evidence failed or disagrees".into());
                }
                Ok(())
            },
        )?;
    }
    // Successful replacement markers are not emitted by the scoped producer.
    if !verified_collection::coverage_accepted(unit_results, &expected_ids, &not_required_ids) {
        return Err("unit result coverage differs from plan".into());
    }

    Ok(())
}
