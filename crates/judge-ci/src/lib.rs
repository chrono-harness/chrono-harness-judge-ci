#![allow(unexpected_cfgs)]
// Explicit CI policy: fixed Git snapshots, registered old/new impact graph, candidate operations.
#[cfg(not(verus_keep_ghost))]
use crate::wire::{CheckConfig, PROTOCOL, Request, Scope, Unit};
#[cfg(not(verus_keep_ghost))]
use crate::{
    codec::{decode, json},
    files::{relative_path, sha256},
};
#[cfg(not(verus_keep_ghost))]
pub mod codec;
#[cfg(not(verus_keep_ghost))]
pub mod consumption;
#[cfg(not(verus_keep_ghost))]
mod diagnostic_session;
#[cfg(not(verus_keep_ghost))]
pub mod wire;
#[cfg(not(verus_keep_ghost))]
pub use diagnostic_session::cli;
#[cfg(not(verus_keep_ghost))]
mod files;
#[cfg(not(verus_keep_ghost))]
pub mod impact_query;
#[cfg(not(verus_keep_ghost))]
pub mod observed;
#[cfg(not(verus_keep_ghost))]
mod project_execution;
#[cfg(not(verus_keep_ghost))]
#[doc(hidden)]
pub use project_execution::receive_project_diagnostics;
#[cfg(not(verus_keep_ghost))]
pub mod project_pairs;
#[cfg(not(verus_keep_ghost))]
mod route_query;
#[cfg(not(verus_keep_ghost))]
#[doc(hidden)]
pub use route_query::SourceEndpoint;
#[cfg(not(verus_keep_ghost))]
mod route_wire;
#[cfg(not(verus_keep_ghost))]
mod runtime_session;
#[cfg(not(verus_keep_ghost))]
mod source_observations;
#[cfg(not(verus_keep_ghost))]
mod storage;
#[cfg(not(verus_keep_ghost))]
mod trace_source;
#[cfg(not(verus_keep_ghost))]
pub mod verified_consumption;
#[cfg(verus_keep_ghost)]
use super::request_wire::{PROTOCOL, Scope, adopted_base_matches, first_registration};
#[cfg(verus_keep_ghost)]
use super::unit_protocol::selected_protocol;
#[cfg(not(verus_keep_ghost))]
use crate::units::selected_protocol;
#[cfg(not(verus_keep_ghost))]
use crate::wire::{adopted_base_matches, first_registration};
#[cfg(not(verus_keep_ghost))]
use impact_query::Query;
#[cfg(not(verus_keep_ghost))]
use serde::{Deserialize, Serialize};
#[cfg(not(verus_keep_ghost))]
use serde_json::{Value, json as object};
#[cfg(not(verus_keep_ghost))]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(not(verus_keep_ghost))]
use std::fs;
#[cfg(not(verus_keep_ghost))]
use std::path::Path;
#[cfg(not(verus_keep_ghost))]
mod collect;
#[cfg(not(verus_keep_ghost))]
mod full_registration;
#[cfg(not(verus_keep_ghost))]
pub mod originals;
#[cfg(not(verus_keep_ghost))]
pub mod requirements;
#[cfg(not(verus_keep_ghost))]
mod scheduling_git;
#[cfg(not(verus_keep_ghost))]
pub use collect::{
    UnitOriginals, check_unit_version, inspect_collection, unit_originals, unit_response,
};
#[cfg(not(verus_keep_ghost))]
mod source_binding;
#[cfg(not(verus_keep_ghost))]
mod units;
#[allow(unexpected_cfgs)]
#[cfg(not(verus_keep_ghost))]
pub mod verified_collection;
#[cfg(verus_keep_ghost)]
use super::result_types::{CheckResult, Status};
#[cfg(not(verus_keep_ghost))]
use verified_collection::result_types::{CheckResult, Status};

#[cfg(not(verus_keep_ghost))]
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub protocol: String,
    pub request_id: String,
    pub status: Status,
    pub results: Vec<CheckResult>,
    pub evidence: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[cfg(not(verus_keep_ghost))]
pub enum ExecutionDiagnostics {
    #[serde(rename = "chrono-log-stderr/v1")]
    StderrV1,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
#[cfg(not(verus_keep_ghost))]
pub struct CollectionLimits {
    pub manifest_bytes: u64,
    pub report_bytes: u64,
}

#[cfg(not(verus_keep_ghost))]
impl Default for CollectionLimits {
    // verus-boundary 9557f7ea8688c4f9b0f2dccb3b0ddaa9ecac93ee1d8a48df701f6ba1baec27fd Materialize the deserialized collection defaults in native policy units of bytes.
    fn default() -> Self {
        Self {
            manifest_bytes: 64 * 1024 * 1024,
            report_bytes: 64 * 1024 * 1024,
        }
    }
}

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub enum GlobalExecutionEvidence {
    #[serde(rename = "retained-results/v1")]
    RetainedResults,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
#[cfg(not(verus_keep_ghost))]
pub struct Policy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_execution_evidence: Option<GlobalExecutionEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_diagnostics: Option<ExecutionDiagnostics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection_evidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_publication: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection_limits: Option<CollectionLimits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units: Option<BTreeMap<String, Unit>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_operations: Option<BTreeMap<String, Vec<String>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts_config: Option<String>,
    #[serde(default)]
    pub registration_config: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub causal_consumption: Option<Value>,
    pub filemap: String,
    pub projects: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tools: BTreeMap<String, String>,
    #[serde(default)]
    pub bindings: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub inherit_environment: BTreeSet<String>,
    pub artifacts: Vec<String>,
    pub required_inputs: Vec<String>,
    pub adoption_base: Option<String>,
    pub operation_timeout_seconds: u64,
    pub operation_output_limit_bytes: usize,
}
#[cfg(not(verus_keep_ghost))]
impl Policy {
    // verus-boundary 2dde6a946e0c6562f489fe7f08a6bb8020f60a1213e9012a28417f2e0ac2b0c3 Borrow the native policy's artifact slice for directory-only artifact_declared.
    pub fn in_artifact_directory(&self, path: &str) -> bool {
        artifact_declared(&self.artifacts, path, true)
    }

    // verus-boundary f727624a9a8526dc09e6b069c24c2368ad3070820dfde77a95c11e296bc111cc Borrow the native policy's artifact slice for artifact_declared including exact filenames.
    pub fn is_declared_artifact(&self, path: &str) -> bool {
        artifact_declared(&self.artifacts, path, false)
    }
}

#[derive(Debug)]
#[cfg(not(verus_keep_ghost))]
struct Snapshot {
    registration: Option<scheduling_git::Snapshot>,
    registry: Value,
    filemap: Value,
    reservations: Option<FilemapReservations>,
    tools: BTreeMap<String, Value>,
    owner_nodes: BTreeMap<String, String>,
    test_owners: BTreeMap<String, String>,
    files: BTreeMap<String, Value>,
    projects: BTreeMap<String, Value>,
    operations: Operations,
    edges: BTreeSet<EdgeKey>,
    tree: InventoryTree,
    policy: Policy,
    plans: BTreeMap<String, route_wire::Plan>,
    execute: BTreeMap<String, String>,
    scheduling: Option<route_wire::Scheduling>,
    startup: Option<consumption::StartupDeclarations>,
}
#[cfg(not(verus_keep_ghost))]
#[doc(hidden)]
pub use scheduling_git::Connected;
#[cfg(not(verus_keep_ghost))]
use scheduling_git::{FilemapReservations, InventoryTree, Reader, regular_blob_mode};
#[cfg(not(verus_keep_ghost))]
#[doc(hidden)]
pub use source_observations::GitEvidence;
#[cfg(not(verus_keep_ghost))]
use std::io::{Read, Write};

/// Process boundaries of the scoped inventory. Both production entrypoints use HOST.
#[cfg(not(verus_keep_ghost))]
#[doc(hidden)]
pub struct ScopedCommands<'a, I, O, C> {
    pub spawn_git: &'a dyn Fn(&mut std::process::Command) -> std::io::Result<(Option<I>, O, C)>,
    pub wait_git: fn(&mut C) -> std::io::Result<std::process::ExitStatus>,
    pub invoke: &'a impact_query::Invoke<'a>,
    pub runner: &'a dyn Fn(&Path, &str, &Value) -> Result<(), String>,
    pub index: &'a dyn Fn(&Path, &'static str, Value) -> Result<Option<IndexIssue>, String>,
    pub ordered: &'a dyn Fn(&Path, &Path, &str, &Value) -> Result<route_query::Ordered, String>,
}

#[cfg(not(verus_keep_ghost))]
const HOST: ScopedCommands<
    'static,
    std::process::ChildStdin,
    std::process::ChildStdout,
    std::process::Child,
> = ScopedCommands {
    spawn_git: &scheduling_git::spawn_git,
    wait_git: std::process::Child::wait,
    invoke: &impact_query::run_bound,
    runner: &runtime_session::Session::one,
    index: &runtime_session::Session::query,
    ordered: &route_query::read,
};

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[doc(hidden)]
pub struct IndexIssue {
    path: String,
    reason: String,
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary 1ae5c32657b4790762227bcc976f1618294557a9ae83801d77d8b8faf67994d7 Read a required string from a Serde JSON object with a field-specific diagnostic.
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing/string field {k}"))
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary 157b56f8beb622e57fbffeaee901f6d5e1f60a5c11f5dff6b360256b3953a6d1 Borrow an array field from a Serde JSON object.
fn array<'a>(v: &'a Value, k: &str) -> Result<&'a Vec<Value>, String> {
    v.get(k)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing/array field {k}"))
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary 0d72645602b2f7957ee13bb453507f0e6aae321632fc98efa3d4f43eddb9fd34 Read ordered JSON string arrays through the existing first-error report contract.
fn strings(v: &Value) -> Result<Vec<String>, String> {
    let entries = v.as_array().ok_or("expected string array")?;
    requirements::read_reports(entries, |entry| {
        entry
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "expected string".to_owned())
    })
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary fe5aec9d652a8a3bb768698e70c486572d9ec7e5bc2041ac22a0ddbfb8672877 Format the invalid ID diagnostic for a rejected valid_id byte sequence.
fn id(s: &str) -> Result<(), String> {
    if !valid_id(s.as_bytes()) {
        return Err(format!("invalid ID {s:?}"));
    }
    Ok(())
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary 2040592c41f88e8171af5624424b225256e6e7a97f37e2c09b3626732ed37866 Format the caller's diagnostic for a rejected valid_oid_bytes sequence.
pub fn full_oid(s: &str) -> Result<(), String> {
    if !valid_oid_bytes(s.as_bytes()) {
        return Err(format!("expected full nonzero lowercase OID: {s}"));
    }
    Ok(())
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary dd43cb03dd6d2b391f64223ff3b5d4c68426e604646f7c32a1822eecb649a95e Use after_success to consult the snapshot reader only after full_oid accepts the bytes.
fn verify_oid(
    reader: &Connected<impl Write, impl Read, impl Sized>,
    root: &Path,
    oid: &str,
) -> Result<(), String> {
    collect::after_success(full_oid(oid), || reader.verify_oid(root, oid).map(|_| ()))
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary 3b58b17547afcce263ad749d0419fb1347bc1aab095664178e36a77f8ea8d45a Validate the lexical path and ask the registered reader for the pinned blob.
fn at(
    reader: &Connected<impl Write, impl Read, impl Sized>,
    root: &Path,
    oid: &str,
    path: &str,
) -> Result<Vec<u8>, String> {
    relative_path(path)?;
    reader.blob(root, oid, path)
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary 777ce2d2b4c956609b7e2bff116e99fad341a9a31820f5762beb74e34d5c342c Decode the registered Git reader's tree records using the inventory adapter.
fn tree(
    reader: &Connected<impl Write, impl Read, impl Sized>,
    root: &Path,
    oid: &str,
) -> Result<InventoryTree, String> {
    scheduling_git::inventory(reader.tree(root, oid)?)
}
/// Validate a declared alias against this commit's flat tree inventory.
#[cfg(not(verus_keep_ghost))]
// verus-boundary 98815f984d7b942067c73851eb3cd44c06b85274e8a383703a06fdc01e5ee92b Supply Path ancestors and join the checked suffix. Project the exact mode and the alias_target half-open BTreeMap range.
pub fn check_tree_alias(
    tree: &BTreeMap<String, (String, String)>,
    path: &str,
    target: &str,
) -> Result<(), String> {
    let parent = Path::new(path).parent().unwrap_or(Path::new(""));
    let (parent, offset) = alias_base(target.as_bytes(), |up| parent.ancestors().nth(up))
        .ok_or_else(|| format!("symlink leaves repository: {path}"))?;
    let suffix = &target[offset..];
    relative_path(suffix)?;
    let destination = parent.join(suffix);
    let destination = destination.to_str().ok_or("symlink target UTF-8")?;
    if alias_target(
        destination,
        tree.get(destination).map(|(mode, _)| mode.as_str()),
        |lo, hi| {
            // Git's recursive listing represents directories by their children.
            tree.range(lo..hi)
                .map(|(_, (mode, _))| mode.as_str())
                .collect()
        },
    ) {
        return Ok(());
    }
    Err(format!(
        "symlink target is not a regular file or directory of regular files: {path}"
    ))
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 9cae5e6ca6ab09d471117d73bb07a933cb24eb9193a3eb31f0d39f0c053b15c0 Decode the profile. Supply environment keys, paths, programs and the adoption base to inherited_allowed, check_facts, artifact_end, verify_in_order and profile_limits before unit admission.
fn policy(root: &Path, c: &CheckConfig) -> Result<Policy, String> {
    units::reference_publication(root, c)?;
    let needs_facts = profile_version(&c.schema, c.policy.get("facts_config").is_some())?;
    let p: Policy = serde_json::from_value(c.policy.clone()).map_err(|e| e.to_string())?;
    profile_environment(
        p.registration_config.is_some(),
        p.inherit_environment.len(),
        || inherited_allowed(&p.inherit_environment, &p.environment),
    )?;
    check_facts(needs_facts, p.facts_config.as_deref(), relative_path)?;
    relative_path(&p.filemap)?;
    relative_path(&p.projects)?;
    let artifacts = &p.artifacts;
    require_artifacts(artifacts.len())?;
    collect::verify_in_order(artifacts.len(), |i| {
        let a = &artifacts[i];
        relative_path(&a[..artifact_end(a.as_bytes())]).err()
    })
    .map_err(|(_, e)| e)?;
    let report = report_directory(p.in_artifact_directory(&c.report_path));
    collect::after_success(report.map_err(String::from), || {
        collect::verify_in_order(p.required_inputs.len(), |i| {
            relative_path(&p.required_inputs[i]).err()
        })
        .map_err(|(_, e)| e)
    })?;
    profile_limits(
        p.registration_config.is_some(),
        || {
            fold_rows(
                &table_rows(&p.tools),
                (),
                (),
                &|(), (), &(key, program)| match program_issue(key, program) {
                    Some(ProgramIssue::Id) => Err(format!("invalid ID {key:?}")),
                    Some(ProgramIssue::Empty) => Err("empty tool program".into()),
                    None => Ok(()),
                },
            )
        },
        p.adoption_base.as_deref(),
        full_oid,
        p.operation_timeout_seconds,
        p.operation_output_limit_bytes,
    )?;
    units::validate(c, &p)?;
    Ok(p)
}
#[cfg(not(verus_keep_ghost))]
struct EndpointTools {
    registration: Option<scheduling_git::Snapshot>,
    tools: BTreeMap<String, Value>,
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary a57d73c37f14c5a80604ca5a223df1a7580cba7aa2102d46831148ee4d3a4b6a Bind tool_source to the Reader and effective JSON document. Supply registered_tool and local_tool with each fold_rows entry and render their output.
fn endpoint_tools(
    reader: &Connected<impl Write, impl Read, impl Sized>,
    root: &Path,
    oid: &str,
    p: &Policy,
) -> Result<EndpointTools, String> {
    let (registration, tools) = tool_source(
        p.registration_config.as_ref(),
        |config| reader.registry_snapshot(root, oid, config),
        |snapshot| {
            let config = snapshot
                .values
                .get(&snapshot.effective_path)
                .ok_or("missing effective registration config")?;
            fold_rows(
                array(config, "tools")?,
                BTreeMap::new(),
                (),
                &|mut tools, (), tool| {
                    let name = text(tool, "id")?;
                    registered_tool(&mut tools, name, || tool.clone()).map_err(
                        |issue| match issue {
                            ToolError::Id => format!("invalid ID {name:?}"),
                            ToolError::Duplicate => format!("duplicate registered tool {name}"),
                        },
                    )?;
                    Ok(tools)
                },
            )
        },
        || {
            let programs = table_rows(&p.tools);
            fold_rows(&programs, BTreeMap::new(), (), &|mut tools, (), row| {
                let (key, program) = *row;
                local_tool(
                    &mut tools,
                    key,
                    program,
                    |id, path, flag| object!({"id":id,"program":path,"version_argv":[flag]}),
                );
                Ok(tools)
            })
        },
    )?;
    Ok(EndpointTools {
        registration,
        tools,
    })
}

#[cfg(verus_keep_ghost)]
use super::timeout_bounds as route_wire;

verus! {
#[cfg_attr(not(verus_keep_ghost), derive(Deserialize))]
pub(crate) struct TestBinding {
    pub owner: String,
    pub operation: String,
}
}

type Operations = std::collections::BTreeMap<String, RoutingAction>;

type TestBindings = std::collections::BTreeMap<String, Vec<TestBinding>>;

#[cfg(not(verus_keep_ghost))]
// verus-boundary 7674cede4eca5f995af09e75dd70a685f1cca09a40467d490a258ddea324bb07 Supply JSON buckets to edge_graph and fields to edge_source and record_edge. Render edge failures.
fn read_edges(
    fm: &Value,
    files: &BTreeMap<String, Value>,
    p: &Policy,
    nodes: &BTreeSet<String>,
) -> Result<BTreeSet<EdgeKey>, String> {
    let add = |mut edges, file: Option<&String>, e: &Value| {
        let from = edge_source(file, || text(e, "from"))?;
        let kind = text(e, "kind")?;
        let to = text(e, "to")?;
        let edge = (from, kind.into(), to.into());
        record_edge(&mut edges, nodes, &p.bindings, edge).map_err(|issue| match issue {
            EdgeIssue::Unsupported => format!("unsupported edge kind {kind}"),
            EdgeIssue::WrongJudge => "judge-trigger target requires judge namespace".into(),
            EdgeIssue::Unresolved(from) => format!("unresolved edge {from} -> {to}"),
            EdgeIssue::Unbound => format!("test edge lacks active binding: {to}"),
            EdgeIssue::WrongTest => "test target requires test-execution edge".into(),
            EdgeIssue::Duplicate(from) => format!("duplicate edge {from} -> {to}"),
        })?;
        Ok(edges)
    };
    edge_graph(
        &repair_keys(files),
        |path| array(&files[path], "edges").map(Vec::as_slice),
        || array(fm, "project_edges").map(Vec::as_slice),
        add,
    )
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary fde5d621505d8a488b95f4719218466ef8d402510fbbc26afc698beaf65ef16b Supply JSON fields to fold_rows and file_declaration. Project tree modes, policy and UTF-8 Git reads for check_inventory and verify_link. Render failures.
fn read_file_rows(
    reader: &Connected<impl Write, impl Read, impl Sized>,
    root: &Path,
    oid: &str,
    tree: &InventoryTree,
    fm: &Value,
    owners: &BTreeSet<String>,
    p: &Policy,
    nodes: &mut BTreeSet<String>,
    defer_missing_inventory: bool,
) -> Result<BTreeMap<String, Value>, String> {
    let files = fold_rows(
        array(fm, "files")?,
        BTreeMap::new(),
        (),
        &|mut files, (), f| {
            let path = text(f, "path")?;
            relative_path(path)?;
            let Value::String(owner) = &f["owner"] else {
                return Err("missing/string field owner".into());
            };
            file_declaration(
                owners,
                owner,
                || text(f, "surface").map(known_surface),
                || text(f, "cost"),
                || first_declaration(&mut files, path.to_string(), f.clone()),
            )
            .map_err(|issue| match issue {
                FileIssue::Owner => format!("unknown file owner: {path}"),
                FileIssue::Surface => format!("unknown surface: {path}"),
                FileIssue::Field(e) => e,
                FileIssue::Duplicate => format!("duplicate FILEMAP path {path}"),
            })?;
            Ok(files)
        },
    )?;
    let keys = repair_keys(&files);
    check_inventory(
        &repair_keys(tree),
        &files,
        defer_missing_inventory,
        |path| p.is_declared_artifact(path),
        &keys,
        |path| {
            let f = &files[path];
            verify_link(
                tree.get(path).map(|(mode, _)| mode.as_str()),
                f.get("symlink").map(Value::as_str),
                || String::from_utf8(at(reader, root, oid, path)?).map_err(|e| e.to_string()),
                |matched| check_tree_alias(tree, path, matched),
            )
            .map_err(|issue| match issue {
                LinkIssue::Absent => format!("registered path absent from {oid}: {path}"),
                LinkIssue::Missing => format!("undeclared symlink: {path}"),
                LinkIssue::WrongMode(mode) => {
                    format!("declared symlink has incompatible mode {mode}: {path}")
                }
                LinkIssue::Observation(e) => e,
                LinkIssue::Mismatch => format!("symlink target mismatch: {path}"),
            })
        },
        || missing_required_file(tree, &p.required_inputs, &p.filemap, &p.projects),
    )
    .map_err(|issue| match issue {
        InventoryIssue::Tracked(path, TrackedIssue::Missing) => {
            format!("unregistered tracked path at {oid}: {path}")
        }
        InventoryIssue::Tracked(path, TrackedIssue::Artifact) => {
            format!("tracked path overlaps artifact exemption: {path}")
        }
        InventoryIssue::Link(e) => e,
        InventoryIssue::Required(required) => format!("required regular input absent: {required}"),
    })?;
    add_file_seeds(nodes, &keys);
    Ok(files)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 7eee13af5c4c48b6854f92d09ef6e47268c9efebe441a396418921df2023c51d Supply JSON fields to registry_node and operation_groups, bind compiler validation to admit_action and feed the resulting operation table to check_binding. Render diagnostics.
fn read_operations(
    root: &Path,
    runner: &dyn Fn(&Path, &str, &Value) -> Result<(), String>,
    pr: &Value,
    registration: &Option<scheduling_git::Snapshot>,
    tools: &BTreeMap<String, Value>,
    p: &Policy,
    owners: &BTreeSet<String>,
    execute: &BTreeMap<String, String>,
) -> Result<
    (
        BTreeMap<String, Value>,
        BTreeMap<String, String>,
        Operations,
        BTreeSet<String>,
    ),
    String,
> {
    let mut nodes = BTreeSet::new();
    if let Some(snapshot) = registration {
        nodes.extend(scheduling_git::registered_check_nodes(snapshot)?);
        let config = snapshot
            .values
            .get(&snapshot.effective_path)
            .ok_or("missing effective registration config")?;
        let add_id = |mut nodes, field, row: &Value| {
            registry_node(&mut nodes, field, Some(text(row, "id")?));
            Ok(nodes)
        };
        nodes = fold_rows(
            config["tools"].as_array().ok_or("tools missing")?,
            nodes,
            RegistryField::Tool,
            &add_id,
        )?;
        let env = &config["environment"];
        nodes = fold_rows(
            env["inputs"].as_array().ok_or("inputs missing")?,
            nodes,
            RegistryField::Input,
            &add_id,
        )?;
        let inherited = env["inherit"].as_array().ok_or("inherit missing")?;
        let literals = env["values"].as_object().ok_or("values missing")?;
        nodes = fold_rows(inherited, nodes, (), &|mut nodes, (), key| {
            registry_node(&mut nodes, RegistryField::Environment, key.as_str());
            Ok(nodes)
        })?;
        nodes = fold_rows(
            &literals.keys().collect::<Vec<_>>(),
            nodes,
            (),
            &|mut nodes, (), key| {
                registry_node(&mut nodes, RegistryField::Environment, Some(key));
                Ok(nodes)
            },
        )?;
    }
    let (projects, owner_nodes, ops, mut nodes) = operation_groups(
        (BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), nodes),
        |collection| array(pr, collection).map(Vec::as_slice),
        |(mut projects, mut owner_nodes, ops, mut nodes), collection, entry| {
            let name = text(entry, "id")?;
            id(name)?;
            let prefix = declare_project(
                owners,
                &mut projects,
                name.to_owned(),
                entry.clone(),
                pr["schema_version"].as_u64(),
                collection,
            )
            .map_err(|reason| match reason {
                ProjectIssue::Owner => format!("undeclared owner {name}"),
                ProjectIssue::Duplicate => format!("duplicate project/script {name}"),
            })?;
            project_nodes(&mut owner_nodes, &mut nodes, prefix, name);
            let actions = entry
                .get("actions")
                .and_then(Value::as_object)
                .ok_or("actions object required")?
                .values()
                .collect::<Vec<_>>();
            let ops = fold_rows(&actions, ops, (), &|mut ops, (), &row| {
                let action: route_wire::RegisteredAction =
                    serde_json::from_value(row.clone()).map_err(|e| e.to_string())?;
                let operation = &action.operation;
                let tool = &action.tool;
                admit_action(
                    &mut ops,
                    name,
                    operation,
                    tool,
                    action.argv,
                    action.output_contract,
                    registration.is_some(),
                    tools,
                    &p.tools,
                    |contract| {
                        runner(
                            root,
                            "compiler-output-v1",
                            &object!({"operation":"validate-contract","contract":contract}),
                        )
                    },
                )
                .map_err(|reason| match reason {
                    ActionError::Contract(e) => e,
                    ActionError::Id => format!("invalid ID {operation:?}"),
                    ActionError::Tool => format!("unknown tool {tool}"),
                    ActionError::Argument => format!("invalid action {operation}"),
                    ActionError::Duplicate => format!("duplicate operation {operation}"),
                })?;
                Ok(ops)
            })?;
            Ok((projects, owner_nodes, ops, nodes))
        },
    )?;
    include_nodes(&mut nodes, &repair_keys(execute));
    fold_rows(
        &table_rows(&p.bindings),
        (),
        (),
        &|(), (), &(test, binding)| {
            check_binding(test, binding, &nodes, &ops).map_err(|reason| match reason {
                BindingError::Test => format!("invalid check binding {test}"),
                BindingError::Operation(op) => format!("invalid bound operation {op}"),
            })
        },
    )?;
    Ok((projects, owner_nodes, ops, nodes))
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 8eb143be44a249418f9b52435f0fcbf22d1b5e86c6521e94b89a168f97a8bc45 Enumerate changed keys and supply both operation, owner and binding tables to operation_deltas. Store returned reasons and pass both ordered edge views and sets to seed_edge_changes.
fn seed_changes(
    old: &Snapshot,
    new: &Snapshot,
    seeds: &mut BTreeSet<String>,
    extras: &mut BTreeMap<String, BTreeSet<String>>,
) {
    // Adopting a new document contract affects every declared owner, even
    // when legacy rows already contain the newly meaningful metadata.
    let projects = changed(&old.projects, &new.projects);
    let keys = projects.iter().collect::<Vec<_>>();
    seed_projects(
        seeds,
        old.registry["schema_version"].as_u64(),
        new.registry["schema_version"].as_u64(),
        &keys,
        &old.owner_nodes,
        &new.owner_nodes,
        || old.owner_nodes.values().collect(),
        || new.owner_nodes.values().collect(),
    );
    for test in changed(&old.execute, &new.execute) {
        extras
            .entry(test)
            .or_default()
            .insert("changed test action binding".into());
    }
    let changed_ops = changed(&old.operations, &new.operations);
    for (op, tests) in operation_deltas(
        seeds,
        &changed_ops.iter().collect::<Vec<_>>(),
        (&old.operations, &old.owner_nodes),
        (&new.operations, &new.owner_nodes),
        || {
            (
                old.policy.bindings.iter().collect(),
                new.policy.bindings.iter().collect(),
            )
        },
    ) {
        for test in tests {
            extras
                .entry(test.clone())
                .or_default()
                .insert(operation_reason(op));
        }
    }
    seed_edge_changes(
        seeds,
        &old.edges,
        &new.edges,
        &old.edges.iter().collect::<Vec<_>>(),
        &new.edges.iter().collect::<Vec<_>>(),
    );
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 2f913d68df754e4953d664b9397666b15d597139fc94948a068a349c08624df7 Project both plan tables, scheduling reply and changed unit memberships into note_changes. JSON, equality observations and ordered map iteration are native.
fn plan_changes(
    query: &Query<'_>,
    registration: &str,
    old: &Snapshot,
    new: &Snapshot,
    extras: &mut BTreeMap<String, BTreeSet<String>>,
) -> Result<(), String> {
    // Effective plans retain explicit v2 bounds and the projected legacy v1 bounds.
    let plans = changed(&old.plans, &new.plans)
        .into_iter()
        .map(|test| {
            let before = old.plans.get(&test);
            let after = new.plans.get(&test);
            (
                test,
                before.map(|p| &p.operations) == after.map(|p| &p.operations),
                before.zip(after).map(|(a, b)| {
                    (
                        a.timeout_seconds,
                        b.timeout_seconds,
                        a.output_limit_bytes,
                        b.output_limit_bytes,
                        a.operation_bounds == b.operation_bounds,
                    )
                }),
            )
        })
        .collect::<Vec<_>>();
    let scheduling = admitted_plan(old.scheduling != new.scheduling, || {
        let endpoints = [old, new].map(|snapshot| {
            let operations: BTreeMap<_, _> = snapshot
                .plans
                .iter()
                .map(|(test, plan)| (test, &plan.operations))
                .collect();
            object!({"scheduling":snapshot.scheduling, "operations":operations})
        });
        query.read::<BTreeSet<String>>(registration, "scheduling-tests-v1", &object!(endpoints))
    });
    let tests = scheduling.transpose()?.unwrap_or_default();
    let empty_units = BTreeMap::new();
    note_changes(
        extras,
        &plans,
        &tests.iter().collect::<Vec<_>>(),
        &old.plans,
        &new.plans,
        || {
            let old_units = old.policy.units.as_ref().unwrap_or(&empty_units);
            let new_units = new.policy.units.as_ref().unwrap_or(&empty_units);
            changed(old_units, new_units)
                .into_iter()
                .map(|id| {
                    let tests = units::changed_assignments(old_units.get(&id), new_units.get(&id));
                    (id, tests.into_iter().collect())
                })
                .collect()
        },
    )?;
    Ok(())
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 6dc1f77291f3d266ce4bbde17c94e4f7541e58731b65bfa1377fc89e6762d9b3 Decode fixed Git, JSON and query replies for scoped_documents, load_profile and historical_operations. Supply plans and bindings to plan_bindings, legacy_plans and registration_tables. Render the first binding error.
fn snapshot(
    reader: &Connected<impl Write, impl Read, impl Sized>,
    runner: &dyn Fn(&Path, &str, &Value) -> Result<(), String>,
    root: &Path,
    (oid, tree): (&str, InventoryTree),
    profile: Option<(&str, &Value)>,
    mut p: Policy,
    endpoint: EndpointTools,
    query: &Query,
    program: &str,
    adoption: bool,
    defer_missing_inventory: bool,
) -> Result<Snapshot, String> {
    let EndpointTools {
        registration,
        tools,
    } = endpoint;
    let (view, reservations) = scheduling_git::scoped_filemap(
        &p.filemap,
        registration.as_ref(),
        || reader.filemap_sources(root, oid, &p.filemap),
        |documents| {
            let mut documents = documents.clone();
            scoped_documents(
                &mut documents,
                p.projects.clone(),
                profile.map(|(path, document)| (path.to_owned(), document.clone())),
                |path| json(&at(reader, root, oid, path)?),
            )?;
            scheduling_git::project_filemap(
                &p.filemap,
                &p.projects,
                profile.map(|(path, _)| path),
                &documents,
                &tree,
                |operation, input| query.read(program, operation, input),
            )
        },
    )?;
    let mut fm = view.filemap;
    let pr = view.projects;
    if project_units(profile.is_some(), p.units.is_some()) {
        let projected = view.config.ok_or("missing projected CI profile")?;
        p.units = Some(
            serde_json::from_value(projected["policy"]["units"].clone())
                .map_err(|e| format!("projected CI units: {e}"))?,
        );
    }
    if let Some(extra) = configuration_edges(fm.get("configuration_edges"), || {
        let effective_config = registration.as_ref().map(|s| s.effective_path.as_str());
        query.read(
            program,
            "configuration-edges-v1",
            &object!({"filemap":fm, "effective_config":effective_config}),
        )
    })? {
        fm.as_object_mut()
            .ok_or("expected FILEMAP object")?
            .remove("configuration_edges");
        let edges = fm["project_edges"]
            .as_array_mut()
            .ok_or("expected FILEMAP project_edges array")?;
        append_edges(edges, extra);
    }
    if !registry_versions(fm["schema_version"].as_u64(), pr["schema_version"].as_u64()) {
        return Err("unsupported registry version".into());
    }
    let artifacts = if let Some(values) = &registration {
        values.values[&values.effective_path]["artifacts"].clone()
    } else {
        object!(
            p.artifacts
                .iter()
                .map(|path| object!({"path":path}))
                .collect::<Vec<_>>()
        )
    };
    let declarations: serde_json::Map<_, _> = [
        "schema_version",
        "execution_plans",
        "execution_scheduling",
        "reference_syntax",
    ]
    .into_iter()
    .filter_map(|key| fm.get(key).map(|value| (key.to_owned(), value.clone())))
    .collect();
    let request = object!({"filemap":declarations,"projects":pr,"artifacts":artifacts});
    let (registered_tests, startup): (TestBindings, _) =
        if use_startup(adoption, p.causal_consumption.is_some()) {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct StartupReply {
                bindings: TestBindings,
                startup: consumption::StartupDeclarations,
            }
            let reply: StartupReply = query.read(program, "scoped-startup-v1", &request)?;
            (reply.bindings, Some(reply.startup))
        } else {
            (query.read(program, "scoped-execution-v1", &request)?, None)
        };
    if let Some(old_operations) = historical_operations(
        adoption,
        |collection| array(&pr, collection),
        |entry| {
            entry["actions"]
                .as_object()
                .ok_or("actions missing")?
                .values()
                .map(|action| text(action, "operation"))
                .collect()
        },
    )? {
        p.bindings.retain(|test, operations| {
            historical_binding(&registered_tests, test, operations, &old_operations)
        });
    }
    let plans = if filemap_plans(fm["schema_version"].as_u64(), p.bindings.len())? {
        let plans: BTreeMap<String, route_wire::Plan> =
            serde_json::from_value(fm["execution_plans"].clone())
                .map_err(|error| error.to_string())?;
        p.bindings = plan_bindings(&plans);
        plans
    } else {
        legacy_plans(
            &p.bindings,
            p.operation_timeout_seconds,
            p.operation_output_limit_bytes,
        )
    };
    let (test_owners, execute) = registration_tables(registered_tests)
        .map_err(|test| format!("E_TEST_BINDING: duplicate test identity {test}"))?;
    let owners = owner_registry(strings(&pr["owners"])?.into_iter().collect())?;
    let (projects, owner_nodes, ops, mut nodes) = read_operations(
        root,
        runner,
        &pr,
        &registration,
        &tools,
        &p,
        &owners,
        &execute,
    )?;
    let files = read_file_rows(
        reader,
        root,
        oid,
        &tree,
        &fm,
        &owners,
        &p,
        &mut nodes,
        defer_missing_inventory,
    )?;
    let edges = read_edges(&fm, &files, &p, &nodes)?;
    let scheduling = serde_json::from_value(fm["execution_scheduling"].clone())
        .map_err(|error| error.to_string())?;
    let mut registration = registration;
    if let Some(identity) = &mut registration {
        if let Some((path, doc)) = profile {
            identity.values.insert(path.to_owned(), doc.clone());
        }
        let canonical = identity.values[&identity.effective_path]["canonical_check"]["profile"]
            .as_str()
            .map(str::to_owned);
        load_profile(canonical.as_deref(), &tree, &mut identity.values, |path| {
            json(&at(reader, root, oid, path)?)
        })?;
        if let Some(reservations) = &reservations {
            reservations.project_registration(&p.filemap, identity);
        }
    }
    let snapshot = Snapshot {
        registration,
        registry: pr,
        filemap: fm,
        reservations,
        tools,
        owner_nodes,
        test_owners,
        files,
        projects,
        operations: ops,
        edges,
        tree,
        policy: p,
        plans,
        execute,
        scheduling,
        startup,
    };
    Ok(snapshot)
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary a501252eae81434f73671ba084c15b9b0822a40a903616699eee1fd502a3897a Pass the Git checkout and index query to checked_checkout and the original untracked path order to first_untracked.
fn clean(
    reader: &Connected<impl Write, impl Read, impl Sized>,
    root: &Path,
    candidate: &str,
    p: &Policy,
    index: &dyn Fn(&Path, &'static str, Value) -> Result<Option<IndexIssue>, String>,
) -> Result<(), String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Checkout {
        head: String,
        tracked: Vec<String>,
        untracked: Vec<String>,
        index_flags: Vec<Value>,
    }
    let checkout: Checkout = reader.checkout(root, &p.artifacts)?;
    match checked_checkout(
        &checkout.head,
        candidate,
        || {
            index(
                root,
                "judge-evidence-v1",
                object!({"operation":"checkout-index-issue","flags":checkout.index_flags}),
            )
        },
        checkout.tracked.len(),
        || first_untracked(&checkout.untracked, &p.artifacts),
    )? {
        Some(CheckoutError::Index(issue)) => Err(format!(
            "unsupported index flags ({}): {}",
            issue.reason, issue.path
        )),
        Some(CheckoutError::Tracked) => Err("dirty tracked candidate inputs/index".into()),
        Some(CheckoutError::Unknown(path)) => Err(format!("untracked nonartifact input: {path}")),
        None => Ok(()),
    }
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary ecd032f82d11a231f399958f8a7d8eae87f156f9be964e48f32544340d3edfdf Project the two native key lists and endpoint_change observations. Materialize the selected_keys result as an ordered set.
fn changed<T: PartialEq>(a: &BTreeMap<String, T>, b: &BTreeMap<String, T>) -> BTreeSet<String> {
    let changed = |k: &String| endpoint_change(a.get(k), b.get(k), |left, right| left == right);
    let before = a.keys().map(|key| (key, changed(key))).collect::<Vec<_>>();
    let after = b.keys().map(|key| (key, changed(key))).collect::<Vec<_>>();
    selected_keys(&before, &after)
        .into_iter()
        .cloned()
        .collect()
}
/// Admit only a complete, inventory-only repair of missing historical file rows.
/// Existing declarations and file contents remain historical data; missing rows
/// are not invented for the base. Their new candidate edges enter ordinary DELTA.
#[cfg(not(verus_keep_ghost))]
// verus-boundary 8e563fb3b3d407caff20c9b66858271f6eba50c1404a97f92e16efc663cbaa64 Supply JSON path and equality observations, Path parent and leaf, and Git entries to repair_index, repair_sibling, admit_gaps and check_repair.
pub fn forward_file_registration(
    base: &str,
    filemap_path: &str,
    before_tree: &BTreeMap<String, (String, String)>,
    before: &Value,
    candidate_tree: &BTreeMap<String, (String, String)>,
    candidate: &Value,
) -> Result<BTreeSet<String>, String> {
    let issue = |issue: RowIssue<'_>| match issue {
        RowIssue::Field(e) => e,
        RowIssue::Duplicate(path) => format!("duplicate FILEMAP path {path}"),
    };
    let before_rows = repair_index(array(before, "files")?, |r| text(r, "path")).map_err(issue)?;
    let paths = repair_keys(before_tree);
    let absent = missing_plans(&paths, &before_rows);
    admit_gaps(&absent, |first| {
        let reject = |reason| {
            format!(
                "unregistered tracked path at {base}: {first}; forward registration denied: {reason}"
            )
        };
        let candidate_rows =
            repair_index(array(candidate, "files")?, |r| text(r, "path")).map_err(issue)?;
        let candidate_paths = repair_keys(candidate_tree);
        let parent = Path::new(filemap_path).parent().unwrap_or(Path::new(""));
        let file_allowed = |path: &String| {
            let (mode, oid) = &before_tree[path];
            let (new_mode, new_oid) = &candidate_tree[path];
            let path_ref = Path::new(path);
            let sibling = repair_sibling(
                path_ref.parent() == Some(parent),
                path_ref.file_name().and_then(|name| name.to_str()),
            );
            repair_file_allowed(mode, new_mode, oid, new_oid, path, filemap_path, sibling)
        };
        let metadata = |document: &Value| {
            let mut result = document.clone();
            if let Some(fields) = result.as_object_mut() {
                fields.remove("files");
            }
            result
        };
        check_repair(
            &paths,
            &candidate_paths,
            &absent,
            file_allowed,
            |path| regular_blob_mode(&before_tree[path].0),
            || {
                first_invalid_path(&repair_keys(&before_rows), |p| {
                    candidate_rows.get(p) == Some(&before_rows[p])
                })
                .is_none()
            },
            || {
                let registered = repair_keys(&candidate_rows);
                let added = missing_plans(&registered, &before_rows);
                repair_complete(
                    same_paths(&added, &absent),
                    same_paths(&registered, &candidate_paths),
                )
            },
            || metadata(before) == metadata(candidate),
        )
        .map_err(reject)
    })
}
/// Check the actual document before projections consume reservations or expand configuration edges.
#[cfg(not(verus_keep_ghost))]
// verus-boundary c76946d9a287a27f36d95678140bf7325a9dfecf1b9de0e2ce1f105dc56a919d Project JSON object, files type and path for raw_file_rows and repair_index. Supply layout and row equality to registration_conflict and first_invalid_path.
pub fn registration_document_additions(
    mut before: Value,
    mut candidate: Value,
    missing: &BTreeSet<String>,
) -> Result<(), String> {
    let files = |doc: &mut Value| {
        let object = doc.is_object();
        let field = doc
            .as_object_mut()
            .and_then(|m| m.remove("files"))
            .map(|v| match v {
                Value::Array(rows) => Ok(rows),
                _ => Err(()),
            });
        raw_file_rows(object, field)
    };
    let issue = |issue: RowIssue<'_>| match issue {
        RowIssue::Field(e) => e,
        RowIssue::Duplicate(_) => "duplicate file row".to_owned(),
    };
    let old_files = files(&mut before)?;
    let old_rows = repair_index(&old_files, |r| text(r, "path")).map_err(issue)?;
    let new_files = files(&mut candidate)?;
    let new_rows = repair_index(&new_files, |r| text(r, "path")).map_err(issue)?;
    let conflict = registration_conflict(
        before == candidate,
        || {
            first_invalid_path(&repair_keys(&old_rows), |p| {
                new_rows.get(p) == Some(&old_rows[p])
            })
        },
        || {
            let added = missing_plans(&repair_keys(&new_rows), &old_rows);
            first_extra(&added, missing)
        },
    );
    match conflict {
        Some(RowConflict::Metadata) => Err("non-file FILEMAP declaration changed".into()),
        Some(RowConflict::Existing(path)) => {
            Err(format!("existing file row changed or moved: {path}"))
        }
        Some(RowConflict::Extra(path)) => Err(format!("added row was already registered: {path}")),
        None => Ok(()),
    }
}
/// Include changed row identities even when only a FILEMAP shard changed in Git.
#[cfg(not(verus_keep_ghost))]
// verus-boundary 0b790e56ef90d12c73a110a1c9cc23507fa6e6097f4841238cc187d424df942b Supply the Git path keys and changed FILEMAP keys to file_seed_union.
pub fn file_row_seeds(
    paths: &BTreeSet<String>,
    before_rows: &BTreeMap<String, Value>,
    candidate_rows: &BTreeMap<String, Value>,
) -> BTreeSet<String> {
    let rows = changed(before_rows, candidate_rows);
    file_seed_union(
        &paths.iter().collect::<Vec<_>>(),
        &rows.iter().collect::<Vec<_>>(),
    )
}
// Scoped CI owns legacy seeds and selections; it consumes only shared union/closure mechanics.
#[cfg(not(verus_keep_ghost))]
// verus-boundary df6f9683ee6bcbdbeef013524f2ccdef56adb196d71d8949591cd71e91163b61 Project both endpoints and prior causes into binding_changes before querying the graph. Serialize selection_record and supply selected_owners with the previous snapshot and selected tests.
fn ci_impact(
    query: &Query<'_>,
    registration: &str,
    root: &Path,
    old: Option<&Snapshot>,
    new: &Snapshot,
    base: Option<&str>,
    repaired: &BTreeSet<String>,
) -> Result<(BTreeSet<String>, BTreeSet<String>, Value, BTreeSet<String>), String> {
    let paths = if let Some(old) = old {
        changed(&old.tree, &new.tree)
    } else {
        new.tree.keys().cloned().collect()
    };
    let empty_rows = BTreeMap::new();
    let mut seeds = file_row_seeds(
        &paths,
        old.map(|snapshot| &snapshot.files).unwrap_or(&empty_rows),
        &new.files,
    );
    let mut extras: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if let Some(old) = old {
        seed_changes(old, new, &mut seeds, &mut extras);
        plan_changes(query, registration, old, new, &mut extras)?;
        let changed_tools = changed(&old.tools, &new.tools);
        binding_changes(
            &mut extras,
            &changed_tools,
            &old.policy.environment.iter().collect::<Vec<_>>(),
            &new.policy.environment.iter().collect::<Vec<_>>(),
            &old.policy.inherit_environment.iter().collect::<Vec<_>>(),
            &new.policy.inherit_environment.iter().collect::<Vec<_>>(),
            &old.operations,
            &new.operations,
            || {
                (
                    old.policy.bindings.iter().collect(),
                    new.policy.bindings.iter().collect(),
                )
            },
        );
    }
    let empty = BTreeSet::new();
    let before = old.map(|s| &s.edges).unwrap_or(&empty);
    let [before, after] = [before, &new.edges].map(|edges| {
        edges
            .iter()
            .map(|(from, kind, to)| impact_query::Edge { from, kind, to })
            .collect::<Vec<_>>()
    });
    let seeds: Vec<_> = seeds.into_iter().map(|node| object!({"id":node,"node":node,"reference":node,"reason":"scoped CI path, registration or operation seed"})).collect();
    let program = route_query::registered_program(
        "chrono-judge-filemap",
        new.tools
            .get("chrono-judge-filemap")
            .map(|tool| tool["program"].as_str()),
    )
    .ok_or("invalid registered chrono-judge-filemap program")?;
    let mut graph = Query::scoped(root, &new.policy)?;
    graph.invoke = query.invoke;
    let (replay, closure) = query_closure(new.policy.selection_evidence.as_deref(), |reachable| {
        graph.read::<impact_query::Reachability>(
            program,
            "closure-v1",
            &object!({
                "base":before,"candidate":after,"seeds":seeds,"reachable_only":reachable
            }),
        )
    })?;
    let record = selection_record(
        replay,
        closure.closure,
        || object!({"schema":"chrono-ci-reachability/v1","reached":closure.reached,"selected_tests":closure.selected_tests}),
        base,
        repaired,
    )?;
    let mut selected = closure.selected_tests;
    include_nodes(&mut selected, &extras.keys().collect::<Vec<_>>());
    let mut explanation = object!(record);
    explanation["scope"] = object!("chrono-ci-check/v1-adapter");
    explanation["edges"] = object!(closure.edges);
    explanation["seed_causes"] = object!(seeds);
    explanation["extra_selections"] = object!(extras);
    let mut affected = closure.reached;
    selected_owners(
        &mut affected,
        old,
        || new.owner_nodes.values().collect(),
        &selected.iter().collect::<Vec<_>>(),
        &new.test_owners,
    );
    Ok((paths, selected, explanation, affected))
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 06cd9eacf566bc899805cb97fdff6aff07e701d8db255819445682fd51fb2fed Supply the platform stderr sink for judge_with_diagnostic_sink.
pub fn judge(req: &Request) -> Response {
    #[cfg(unix)]
    let sink = diagnostic_session::Stderr;
    #[cfg(not(unix))]
    let sink = std::io::stderr();
    judge_with_diagnostic_sink(req, sink)
}

/// Explicit sink adoption; the sealed host profile still selects diagnostics.
/// Child streams and verdicts do not pass through this diagnostic sink.
#[cfg(not(verus_keep_ghost))]
// verus-boundary f23f89fb716c558286f825211f9142708522e82352f591b621228ee3767d0585 Connect diagnostic_program to the subscriber and encode inventory_failure, finish_reader and finish_diagnostics in the original JSON response.
pub fn judge_with_diagnostic_sink<W: std::io::Write + Send + 'static>(
    req: &Request,
    sink: W,
) -> Response {
    let mut reader = Reader::default();
    let mut evidence = source_observations::GitEvidence::default();
    let mut scope = "chrono-ci-check/v1".to_owned();
    let mut diagnostic_errors = Vec::new();
    let mut project_errors = Vec::new();
    let result = Profile::load(req).and_then(|profile| {
        scope = profile.config.schema.clone();
        let Some(program) = verified_collection::diagnostic_program(
            profile.policy.execution_diagnostics.as_ref(),
            profile.policy.tools.get("chrono-diagnostics"),
        ) else {
            return evaluate(
                req,
                &mut reader,
                &mut evidence,
                &mut scope,
                profile,
                &mut project_errors,
            );
        };
        diagnostic_session::run(
            &req.host_root,
            &program,
            sink,
            &mut diagnostic_errors,
            || {
                let span = tracing::info_span!(
                    "ci.check",
                    request_id = req.request_id,
                    candidate = req.candidate,
                    base = req.base.as_deref().unwrap_or(""),
                    config_sha256 = req.config_sha256,
                    judge_pid = std::process::id(),
                );
                let _entered = span.enter();
                tracing::info!(
                    event_id = "ci.check_started",
                    "sealed request diagnostics adopted; input admission still required"
                );
                let result = evaluate(
                    req,
                    &mut reader,
                    &mut evidence,
                    &mut scope,
                    profile,
                    &mut project_errors,
                );
                tracing::info!(
                    event_id = "ci.evaluation_returned",
                    has_response = result.is_ok(),
                    "judge evaluation returned; response publication is separate"
                );
                result
            },
        )
    });
    let mut response = match result {
        Ok(r) => r,
        Err(e) => {
            let (status, results) = verified_collection::inventory_failure(e);
            Response {
                protocol: units::scope_protocol(req).into(),
                request_id: req.request_id.clone(),
                status,
                results,
                evidence: object!({"scope":scope,"candidate":req.candidate,"base":req.base,"selected":[],"executed":[],"blocked":["selection or snapshot validation failed"],"parity":"unestablished"}),
            }
        }
    };
    let facts = verified_collection::finish_reader(
        evidence,
        reader.finish(),
        &mut diagnostic_errors,
        source_observations::GitEvidence::finish,
        |evidence| evidence.opening,
        diagnostic_session::failure,
    );
    if !facts.is_null() {
        response.evidence["git_facts"] = facts;
    }
    if let Some(errors) = verified_collection::finish_diagnostics(
        &mut response.results,
        &mut response.status,
        diagnostic_errors,
        &project_errors,
        diagnostic_session::failure,
    ) {
        response.evidence["diagnostic_errors"] = object!(errors);
    }
    response
}
// Shared DELTA planning. Collection acquisition consumes requirements, never an admission result.
#[cfg(not(verus_keep_ghost))]
#[doc(hidden)]
pub struct Inventory {
    config: CheckConfig,
    p: Policy,
    new: Snapshot,
    previous: String,
    pub paths: BTreeSet<String>,
    selected: BTreeSet<String>,
    pub global_selected: BTreeSet<String>,
    pub selection_explanation: Value,
    pub blocked: Vec<String>,
    pub removed: BTreeMap<String, Option<String>>,
    retirement_context: Value,
    conversion: Value,
    reused: BTreeMap<String, crate::route_wire::Tool>,
    pub environment: BTreeMap<String, String>,
    pub environment_policy: Value,
    declarations: Value,
    methods: BTreeMap<String, Vec<route_wire::Method>>,
}

/// Resolve only DELTA-required collection units through the adjudicator's current inventory/assignment owner.
/// This does not validate a canonical entry, execute operations or grant admission.
/// Full preparation shares FILEMAP impact and routes' global obligation owner.
/// No judge or business/version process is launched here.
/// The acquisition callback is used only for necessary historical conversion.
/// Registration names the decoder test units; the collector reads DELTA-required
/// reports separately after the shared selection owner returns its requirements.
#[cfg(not(verus_keep_ghost))]
// verus-boundary d462c7bfd6132e9d5d31ef6f3f69422d0262b26e647c0cdb199e565fbe6834b8 Supply the prepared context and base to collection_inputs before converting the native path for full_collection_at.
pub fn full_collection_requirements_with_inputs(
    root: &Path,
    profile: &str,
    prepared: &crate::originals::PreparedCheck,
    originals: &dyn Fn(&[String]) -> Result<crate::originals::FullManifest, String>,
) -> Result<Value, String> {
    let (context, base) =
        full_registration::collection_inputs(prepared.context.as_ref(), prepared.base.as_deref())?;
    full_collection_at(
        root,
        profile,
        base,
        &prepared.candidate,
        Path::new(&context.path),
        prepared.scope.clone(),
        originals,
    )
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary e9623ecfbe0d29d217b2f714b124f3a6c1d5cb1a54c2b179b310044aee563cde Use registered_runner before validating the request. Pass the migrated projection, FILEMAP obligations, selected routes, source facts and unit lookup through collection_selection and collection_result within session_outcomes.
fn full_collection_at(
    root: &Path,
    profile: &str,
    base: &str,
    candidate: &str,
    context: &Path,
    scope: Option<Scope>,
    originals: &dyn Fn(&[String]) -> Result<crate::originals::FullManifest, String>,
) -> Result<Value, String> {
    let (reader, mut header) = Reader::open(
        root,
        Some(base),
        candidate,
        object!({"mode":"prepared-collection","config":profile,"base":base,"candidate":candidate,
            "context":context,"scope":scope,"judge":"routes"}),
        HOST.spawn_git,
        HOST.wait_git,
    )?;
    let collect = |reader: &Reader| {
        let original = header["request"].take();
        let req =
            full_registration::Coordinates::deserialize(&original).map_err(|e| e.to_string())?;
        let cfg = header["config"].take();
        let declared = cfg["runner"]["path"]
            .as_str()
            .map(|name| (name, Path::new(name).parent().and_then(Path::to_str)));
        let runner = full_registration::registered_runner(
            declared,
            relative_path,
            |dir| crate::files::no_symlink_parents(root, dir).map(|_| ()),
            |name| fs::canonicalize(root.join(name)).map_err(|e| e.to_string()),
        )?;
        let bound = full_registration::collection_runner_binding(
            runner == Path::new(&req.runner.path),
            &req.runner.sha256,
            || crate::files::file_identity(&runner).map(|(sha256, _)| sha256),
        );
        full_registration::validate_collection_request(bound, &original, |request| {
            crate::runtime_session::Session::query(
                root,
                "judge-evidence-v1",
                object!({"operation":"validate-request","request":request}),
            )
        })?;
        let query = Query::full(root, &cfg)?;
        let mut evidence = source_observations::GitEvidence::default();
        let registration = full_registration::collection(
            &req,
            &original,
            reader,
            &query,
            &mut evidence,
            originals,
        );
        let inputs = full_registration::collection_selection(
            registration,
            |migration| {
                let collection = object!({"request":original,"migration":migration});
                let impact: impact_query::Obligations =
                    query.read("chrono-judge-filemap", "collection-tests-v1", &collection)?;
                Ok((collection, impact))
            },
            |impact| impact.require_valid("blocked full obligations"),
            |mut collection, impact| {
                collection["tests"] = object!(impact.tests);
                collection["retired_tests"] = object!(impact.retired_tests);
                query.read::<BTreeSet<String>>(
                    "chrono-judge-routes",
                    "collected-selection-v1",
                    &collection,
                )
            },
        );
        let (impact, selected, git_facts, required) = full_registration::collection_result(
            inputs,
            |plans, selected| {
                route_query::full_operations(
                    root,
                    &query,
                    &plans.candidate.filemap,
                    &plans.candidate.projects,
                    &plans.test_operations,
                    selected,
                    None,
                )
            },
            |plans, impact, routes| {
                let facts = reader.observation()?;
                let (before, after) = SourceEndpoint::registered(
                    root,
                    (&req.base.commit, &plans.previous),
                    (&req.candidate.commit, &plans.candidate),
                    runtime_session::Session::query,
                )?;
                route_query::source_plan(
                    &query,
                    "chrono-judge-routes",
                    profile,
                    None,
                    Some(before),
                    after,
                    &impact.reached,
                    &routes.methods,
                    &routes.operations,
                    &facts,
                    &mut evidence,
                )?;
                Ok(evidence.finish(facts))
            },
            |plans, selected| {
                let units = serde_json::from_value(
                    plans.candidate.config["execution_units"]["units"].clone(),
                )
                .map_err(|e| e.to_string())?;
                units::required(root, &units, selected)
            },
        )?;
        Ok(
            object!({"required_units":required,"global_selected":selected,"git_facts":git_facts,"filemap_git_facts":impact.git_facts}),
        )
    };
    let (result, closed) = storage::session_outcomes(reader, collect, Reader::close);
    scheduling_git::closed_observation(result, closed)
}
/// Full scheduling reads complete trees and registry/semantic blobs, never exports host sources,
/// captures SDK inputs, or launches a historical decoder. Unsupported historical registries fail.
/// External effective-input changes remain the final full collection owner's obligation.
#[cfg(not(verus_keep_ghost))]
// verus-boundary d95a837967c0e8ac0457f29ef7a2291411c2ca9a05e21c0c0be02c35773bdb55 Bind both Git snapshots and concrete registration, FILEMAP and route requests to scheduling_inputs and scheduling_result, then serialize paths and observations.
pub fn full_scheduling_requirements(
    root: &Path,
    profile: &str,
    base: &str,
    candidate: &str,
) -> Result<Value, String> {
    let inputs = scheduling_git::read(root, profile, base, candidate)?;
    let previous = &inputs.previous.values;
    let candidate_documents = &inputs.candidate.values;
    let config = candidate_documents
        .get(&inputs.candidate.effective_path)
        .ok_or("missing effective configuration in candidate snapshot")?;
    let query = Query::full(root, config)?;
    let facts = inputs.observation;
    let (binding, offset) = source_observations::binding(&facts)?;
    let git = offset.map(|_| object!({"config":profile, "git_facts":binding}));
    let reply: TransitionReply<FullPlanning> = query.read(
        "chrono-judge-registration", "ci-transition-v1",
        &object!({"config":profile,"base":base,"candidate":candidate,"documents":[previous,candidate_documents],
            "git":git,"mode":"full-schedule","retired":[]}),
    )?;
    let mut evidence = source_observations::GitEvidence::default();
    let transition = reply
        .checked(&mut evidence, base, candidate, &binding, offset)
        .map_err(|error| {
            format!("full scheduling requires directly readable historical registries: {error}")
        });
    let ready = full_registration::scheduling_inputs(
        transition,
        |plans| {
            let impact: impact_query::Obligations = Query::full(root, &plans.candidate.config)?
                .with_git_environment(&facts)?
                .read(
                    "chrono-judge-filemap",
                    "endpoint-tests",
                    &object!({"config":profile,"base":base,"candidate":candidate,"scheduling":true}),
                )?;
            impact.require_valid("blocked full scheduling obligations")?;
            Ok(impact)
        },
        |impact| {
            // Authenticate unmodified documents first. Only Routes consumes the projections.
            let (previous, candidate_documents) = scheduling_git::both_endpoints(
                (inputs.previous, inputs.previous_tree.as_ref()),
                (inputs.candidate, inputs.candidate_tree.as_ref()),
                |_, (snapshot, tree)| {
                    scheduling_git::route_documents(snapshot, tree, |operation, input| {
                        query.read("chrono-judge-registration", operation, input)
                    })
                },
            )?;
            query.read(
                "chrono-judge-routes",
                "global-selection",
                &object!({
                    "config":profile,"base":previous,"candidate":candidate_documents,
                    "tests":impact.tests,"retired_tests":impact.retired_tests
                }),
            )
        },
        |plans| {
            crate::runtime_session::Session::query(
                root,
                "judge-evidence-v1",
                object!({"operation":"full-execution-units","profile":plans.candidate.config}),
            )
        },
    )?;
    let (selected, routes, changed_paths, filemap_git_facts) =
        full_registration::scheduling_result(
            ready,
            |plans, selected, block| {
                route_query::full_operations(
                    root,
                    &query,
                    &plans.candidate.filemap,
                    &plans.candidate.projects,
                    &plans.test_operations,
                    selected,
                    Some(block),
                )
            },
            |plans, impact, routes| {
                let (before, after) = SourceEndpoint::registered(
                    root,
                    (base, &plans.previous),
                    (candidate, &plans.candidate),
                    runtime_session::Session::query,
                )?;
                route_query::source_plan(
                    &query,
                    "chrono-judge-routes",
                    profile,
                    None,
                    Some(before),
                    after,
                    &impact.reached,
                    &routes.methods,
                    &routes.operations,
                    &facts,
                    &mut evidence,
                )
            },
            |impact| (impact.changed_paths, impact.git_facts),
        )?;
    let git_facts = evidence.finish(facts);
    Ok(
        object!({"required_units":routes.required_units,"global_selected":selected,
        "changed_paths":changed_paths,"git_facts":git_facts,"filemap_git_facts":filemap_git_facts,
        "input_scope":"git-and-declarations; final-effective-input-admission-required"}),
    )
}

/// Scheduling uses the same scoped inventory without requiring a materialized host checkout.
/// Registry bytes are still bound to the fixed candidate; this grants no check admission.
#[cfg(not(verus_keep_ghost))]
// verus-boundary 409f745b4e28e60864ac94a628a434e568d056f1d73662a29cdb1b16d27aa60f Forward the scheduling coordinates without a manifest to scoped_requirements.
pub fn scheduling_requirements(
    root: &Path,
    profile: &str,
    base: Option<String>,
    candidate: String,
    initial: bool,
) -> Result<Value, String> {
    scoped_requirements(root, profile, None, base, candidate, initial)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary e0c122a41829ba0480ddddd21f8b26d635082c5ac1842c485aaa88dcb70b496b Forward the collection coordinates with the supplied manifest to scoped_requirements.
pub fn collection_requirements(
    root: &Path,
    profile: &str,
    manifest: &str,
    base: Option<String>,
    candidate: String,
    initial: bool,
) -> Result<Value, String> {
    scoped_requirements(root, profile, Some(manifest), base, candidate, initial)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary a0cb0a06694337d95d52f99d8db59494067a7403169ced9ab8ad1d3cb2c18d02 Bind profile bytes to requirement_plan, supply inventory and Reader callbacks to finish_requirements and serialize its result.
fn scoped_requirements(
    root: &Path,
    profile: &str,
    manifest: Option<&str>,
    base: Option<String>,
    candidate: String,
    initial: bool,
) -> Result<Value, String> {
    let plan = requirement_plan(manifest);
    let req = Request {
        protocol: plan.protocol.into(),
        request_id: plan.id.into(),
        host_root: root.into(),
        config_path: profile.into(),
        config_sha256: sha256(&fs::read(root.join(profile)).map_err(|e| e.to_string())?),
        base,
        candidate,
        initial,
        scope: plan.scope,
        observations: object!({}),
    };
    let mut reader = Reader::default();
    let mut evidence = source_observations::GitEvidence::default();
    let i = inventory(
        &req,
        &HOST,
        &mut reader,
        &mut evidence,
        &mut String::new(),
        plan.mode.admit_entry,
        plan.mode.verify_checkout,
    )?;
    let reply = finish_requirements(
        plan.mode,
        i.global_selected,
        i.paths,
        i.selection_explanation,
        reader,
        |selected| {
            verified_collection::required_selection(
                &i.blocked,
                i.p.units.as_ref(),
                plan.missing,
                |units| units::required(root, units, selected),
                || format!("blocked global obligations: {:?}", i.blocked),
            )
        },
        |reader| clean(reader, root, &req.candidate, &i.p, HOST.index),
        |reader| Ok(evidence.finish(reader.finish()?)),
    )?;
    Ok(object!(reply))
}

#[cfg(not(verus_keep_ghost))]
struct Profile {
    bytes: Vec<u8>,
    config: CheckConfig,
    policy: Policy,
}
#[cfg(not(verus_keep_ghost))]
impl Profile {
    // verus-boundary 15a31e37a342a2ac0ac32390cb3a49f96996915fb1a92bd7d5acb28bf66d27af Read the profile bytes and apply request_header, profile_matches and selection_format before policy admission.
    fn load(req: &Request) -> Result<Self, String> {
        if !crate::wire::request_header(&req.scope, &req.protocol, &req.request_id) {
            return Err("invalid request protocol/identity".into());
        }
        relative_path(&req.config_path)?;
        let bytes = fs::read(req.host_root.join(&req.config_path)).map_err(|e| e.to_string())?;
        if !requirements::profile_matches(&sha256(&bytes), &req.config_sha256) {
            return Err("config does not match candidate/request".into());
        }
        let config: CheckConfig = decode(&bytes)?;
        // Only the candidate selects a report format. Fixed baseline policy is
        // input data for DELTA planning and never selects an old formatter.
        let representation = config.policy.get("selection_evidence").map(Value::as_str);
        let policy = collect::after_success(
            selection_format(representation).map_err(String::from),
            || policy(&req.host_root, &config),
        )?;
        Ok(Self {
            bytes,
            config,
            policy,
        })
    }
}
#[cfg(not(verus_keep_ghost))]
#[doc(hidden)]
// verus-boundary c01571e8ba6caa2631f3304e3eb00e87db5029c82ba2fceebf2135dd63424de8 Load the profile and carry the caller’s admission and checkout flags together into inventory_profile.
pub fn inventory<I: Write, O: Read, C>(
    req: &Request,
    commands: &ScopedCommands<'_, I, O, C>,
    reader: &mut Connected<I, O, C>,
    evidence: &mut source_observations::GitEvidence,
    scope: &mut String,
    admit_entry: bool,
    verify_checkout: bool,
) -> Result<Inventory, String> {
    inventory_profile(
        req,
        commands,
        reader,
        evidence,
        scope,
        InventoryMode {
            admit_entry,
            verify_checkout,
        },
        Profile::load(req)?,
    )
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary ea4856c5efc22c3839029888083a54efd0705e32afb2d755fa9b20d34691045c Decode the registration service's admitted path and check effective_registration.
fn check_registration_documents(
    query: &Query<'_>,
    program: &str,
    entry: &str,
    documents: &BTreeMap<String, Value>,
    effective: &str,
) -> Result<(), String> {
    let admitted: String = query.read(
        program,
        "check-documents-v1",
        &object!({"entry": entry, "documents": documents}),
    )?;
    effective_registration(&admitted, effective).map_err(String::from)
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransitionReply<T> {
    previous: String,
    candidate: String,
    git_facts: Value,
    result: Result<T, String>,
}

#[cfg(not(verus_keep_ghost))]
impl<T> TransitionReply<T> {
    // verus-boundary 3eb0268a490ba4f104f039623954bced2bd47249b149ac7b21e6e23679d4549a Supply deserialized endpoints, Git evidence recording and the original service result to accept_transition.
    fn checked(
        self,
        evidence: &mut source_observations::GitEvidence,
        previous: &str,
        candidate: &str,
        binding: &Value,
        offset: Option<usize>,
    ) -> Result<T, String> {
        full_registration::accept_transition(
            (previous, candidate),
            (&self.previous, &self.candidate),
            self.result,
            || evidence.record(binding, offset, self.git_facts),
        )
    }
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)]
pub struct PlanningEndpoint {
    config: Value,
    filemap: Value,
    projects: Value,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FullPlanning {
    previous: PlanningEndpoint,
    candidate: PlanningEndpoint,
    test_operations: BTreeMap<String, Vec<String>>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransitionData {
    tools: Value,
    reused: BTreeMap<String, crate::route_wire::Tool>,
    conversion: Value,
    retirements: BTreeMap<String, TestRetirement>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestRetirement {
    replacement: Option<String>,
    context: Value,
}

#[cfg(not(verus_keep_ghost))]
#[doc(hidden)]
// verus-boundary 3a2f529cb5caddc0de1602149ee70bd0fd3255a02ef5b8fdd7363170c46a8f18 Read OS values and decode policy layers. Supply empty literals to effective_environment and serialize its result.
pub fn registered_environment(
    cfg: &Value,
    p: &Policy,
) -> Result<(BTreeMap<String, String>, Value), String> {
    let mut environment = BTreeMap::new();
    let mut policy = cfg["environment"].clone();
    for key in policy["inherit"]
        .as_array()
        .ok_or("environment inherit missing")?
    {
        let key = key.as_str().ok_or("environment key")?;
        if let Ok(value) = std::env::var(key) {
            environment.insert(key.to_owned(), value);
        }
    }
    let registered = policy["values"]
        .as_object()
        .ok_or("environment values missing")?
        .iter()
        .map(|(key, value)| value.as_str().map(|s| (key, s)).ok_or("environment value"))
        .collect::<Result<Vec<_>, _>>()?;
    let local = p
        .environment
        .iter()
        .map(|(key, value)| (key, value.as_str()))
        .collect::<Vec<_>>();
    let mut literals = BTreeMap::new();
    effective_environment(&mut environment, &mut literals, &registered, &local);
    policy["values"] = object!(literals);
    Ok((environment, policy))
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 6d6afc4cac763c186514cc2291ca8c41baf59ed3ef94fe4d591e5bd743a404b0 Load fixed Git objects for base_history and initial_parent_allowed. Decode stored profiles for same_registries or adopt tracked_inputs before building the historical snapshot.
fn previous_snapshot(
    req: &Request,
    reader: &Connected<impl Write, impl Read, impl Sized>,
    runner: &dyn Fn(&Path, &str, &Value) -> Result<(), String>,
    p: &Policy,
    query: &Query<'_>,
    program: &str,
    base: Option<&str>,
) -> Result<(String, Option<Snapshot>, Option<InventoryTree>), String> {
    let root = &req.host_root;
    let Some(base) = base else {
        if !crate::wire::initial_parent_allowed(&reader.parents(root, &req.candidate)?) {
            return Err("initial requires parentless commit".into());
        }
        return Ok(("none".to_owned(), None, None));
    };
    verify_oid(reader, root, base)?;
    let base_tree = tree(reader, root, base)?;
    let (previous, original_profile, op) = match base_history(
        &base_tree,
        &req.config_path,
        p.registration_config.as_ref(),
        p.facts_config.as_ref(),
        &p.filemap,
        &p.projects,
        p.adoption_base.as_deref(),
        base,
    )? {
        History::First => return Ok(("none".to_owned(), None, Some(base_tree))),
        History::Stored => {
            let original = json(&at(reader, root, base, &req.config_path)?)?;
            let c: CheckConfig =
                serde_json::from_value(original.clone()).map_err(|e| e.to_string())?;
            let op = policy(root, &c)?;
            if !same_registries(&op.filemap, &p.filemap, &op.projects, &p.projects) {
                return Err("registry path migration unsupported".into());
            }
            (c.schema, Some(original), op)
        }
        History::Adopt => {
            // Historical registrations still undergo structural and edge checks.
            let mut adopted = (*p).clone();
            adopted.required_inputs = tracked_inputs(&base_tree, &p.required_inputs);
            ("none".to_owned(), None, adopted)
        }
    };
    let base_tools = endpoint_tools(reader, root, base, &op)?;
    let old = snapshot(
        reader,
        runner,
        root,
        (base, base_tree),
        original_profile
            .as_ref()
            .map(|doc| (req.config_path.as_str(), doc)),
        op,
        base_tools,
        query,
        program,
        original_profile.is_none(),
        true,
    )?;
    Ok((previous, Some(old), None))
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 1f19d043ffb4b1ef12858d74c734851d422b29cc801ce6c865d8ef999ed2472f Bind snapshot counts and trees to repair_target and resolve_repair. Supply pinned Reader blobs, JSON validation and registry and unit equality to validate_repair.
fn repaired_inventory(
    req: &Request,
    reader: &Connected<impl Write, impl Read, impl Sized>,
    p: &Policy,
    base: Option<&str>,
    old: Option<&Snapshot>,
    new: &Snapshot,
) -> Result<BTreeSet<String>, String> {
    let root = &req.host_root;
    let previous = repair_target(old.map(|s| (s, s.files.len(), s.tree.len())), base)?;
    resolve_repair(
        previous.map(|(s, base)| ((&s.tree, s), base)),
        (&new.tree, new),
        |(before, old), (after, new), previous| {
            forward_file_registration(
                previous,
                &p.filemap,
                before,
                &old.filemap,
                after,
                &new.filemap,
            )
        },
        |old, new, previous, repaired, paths| {
            validate_repair(
                repaired.len(),
                paths,
                |path| json(&at(reader, root, previous, path)?),
                |path| json(&at(reader, root, &req.candidate, path)?),
                |path, before, candidate| {
                    registration_document_additions(before, candidate, repaired).map_err(|reason| {
                        format!("forward registration denied at {previous} in {path}: {reason}")
                    })
                },
                || old.registry == new.registry,
                || old.policy.units == new.policy.units,
            )
        },
    )
    .map_err(|issue| match issue {
        RepairFailure::Check(e) => e,
        RepairFailure::Declarations(previous, repaired) => match repaired.first() {
            Some(first) => format!(
                "unregistered tracked path at {previous}: {first}; forward registration denied: projects or CI unit declarations changed"
            ),
            None => "missing repaired path".to_owned(),
        },
    })
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary a7d425f9e78fd8a64da96325146cb2628b385414cecd3f6d58d9133a73823ef4 Supply project lists and storage callbacks to publish_batches. Bind actual outputs in publish_rows and serialize the receipt selected by publish_receipt.
fn replay_outputs(
    req: &Request,
    reader: &Reader,
    plan: &route_wire::Execution,
    new: &Snapshot,
    p: &Policy,
    outcome: &project_execution::Results,
    retained_results: bool,
    results: &mut Vec<CheckResult>,
    executed: &mut Vec<Value>,
) -> Result<(), String> {
    let binding =
        source_binding::Binding::prepare(reader, &req.host_root, &plan.operations, &new.filemap)?;
    let report_limit = p.collection_limits.clone().unwrap_or_default().report_bytes;
    let replay = |result: &project_execution::Operation| {
        let row = verified_collection::operation_result_with_sources(
            result.operation.as_str(),
            result.status.as_str(),
            &result.error,
            result.receipt.as_ref().map(|r| r.process.exit_code),
            binding.check(
                result.status.as_str(),
                result.operation.as_str(),
                result.receipt.as_ref(),
            ),
        );
        verified_collection::coverage_result(
            row,
            binding.requires_compiler_output(&result.operation),
        )
    };
    publish_batches(
        &outcome.executed,
        &outcome.blocked,
        retained_results,
        (results, executed),
        |row| row.receipt.is_some(),
        || crate::storage::Storage::open(&req.host_root),
        |(results, executed), rows, retained, compact| {
            let publish = |result: &project_execution::Operation| {
                publish_receipt(
                    result.receipt.as_ref(),
                    retained,
                    |receipt| {
                        let original = project_execution::retained_result(
                            &req.host_root,
                            result,
                            receipt,
                            report_limit,
                        )?;
                        Ok(object!({"operation":result.operation,"result_original":original}))
                    },
                    |receipt| {
                        let mut original =
                            serde_json::to_value(receipt).map_err(|e| e.to_string())?;
                        original["process"] = compact
                            .as_ref()
                            .ok_or("missing original process session")?
                            .call(object!({"operation":"compact-process","process":original["process"]}))?;
                        Ok(object!({"operation":result.operation,"receipt":original}))
                    },
                )
            };
            publish_rows(rows, results, executed, &replay, publish)?;
            Ok((results, executed))
        },
        crate::storage::Storage::close,
    )
}

#[cfg(not(verus_keep_ghost))]
struct RegistrationInputs {
    declarations: Value,
    reused: BTreeMap<String, route_wire::Tool>,
    conversion: Value,
    removed: BTreeMap<String, Option<String>>,
    retirement_context: Value,
    environment: BTreeMap<String, String>,
    environment_policy: Value,
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 11e7e4aa22820d6ba06b115c9c6c2c2379cec5e58abf2fb227ca2ff1700084e0 Read declared values via local_environment and bind the registration_route reply to retire_tests before forwarding tools, conversion and contexts.
fn registration_inputs(
    req: &Request,
    reader: &Connected<impl Write, impl Read, impl Sized>,
    runner: &dyn Fn(&Path, &str, &Value) -> Result<(), String>,
    evidence: &mut source_observations::GitEvidence,
    mode: &InventoryMode,
    p: &Policy,
    query: &Query<'_>,
    program: &str,
    previous: Option<(&str, &Snapshot)>,
    new: &Snapshot,
    selected: &mut BTreeSet<String>,
) -> Result<RegistrationInputs, String> {
    let root = &req.host_root;
    let mut removed = BTreeMap::new();
    let mut retirement_context = object!({});
    let mut conversion = Value::Null;
    let mut reused = BTreeMap::new();
    let mut environment = p.environment.clone();
    local_environment(&p.inherit_environment, &mut environment, |key| {
        std::env::var(key).ok()
    });
    let mut environment_policy = object!({"values":p.environment,"inherit":p.inherit_environment});
    let mut declarations = object!(new.tools.values().cloned().collect::<Vec<_>>());
    match registration_route(
        p.registration_config.as_ref(),
        previous.map(|(oid, snapshot)| (oid, snapshot.registration.as_ref())),
        new.registration.as_ref(),
    )? {
        RegistrationRoute::Local => {}
        RegistrationRoute::Candidate(config_path, identity) => {
            let values = &identity.values;
            let cfg = &values[&identity.effective_path];
            if admit_registration(
                cfg["schema_version"].as_u64(),
                false,
                || {
                    check_registration_documents(
                        query,
                        program,
                        config_path,
                        values,
                        &identity.effective_path,
                    )
                },
                || {
                    runner(
                        root,
                        "check-invocation-v1",
                        &object!(scoped_invocation(mode, req, cfg)),
                    )
                },
            )? {
                declarations = cfg["tools"].clone();
                (environment, environment_policy) = registered_environment(cfg, p)?;
            }
        }
        RegistrationRoute::Transition(config_path, base, a_identity, b_identity) => {
            let a = &a_identity.values;
            let b = &b_identity.values;
            let b_config = b
                .get(&b_identity.effective_path)
                .ok_or("missing effective candidate registration config")?;
            admit_registration(
                b_config["schema_version"].as_u64(),
                true,
                || {
                    check_registration_documents(
                        query,
                        program,
                        config_path,
                        b,
                        &b_identity.effective_path,
                    )
                },
                || {
                    runner(
                        root,
                        "check-invocation-v1",
                        &object!(scoped_invocation(mode, req, b_config)),
                    )
                },
            )?;
            (environment, environment_policy) = registered_environment(b_config, p)?;
            let retired: BTreeSet<_> =
                missing_plans(&selected.iter().collect::<Vec<_>>(), &new.plans)
                    .into_iter()
                    .cloned()
                    .collect();
            // The caller already owns this binding and its process history.
            reader.verify_config(root, &req.candidate)?;
            let facts = reader.observation()?;
            let (binding, offset) = source_observations::binding(&facts)?;
            let git = offset.map(|_| object!({"config":p.facts_config,"git_facts":binding}));
            let mode = transition_mode(mode, &environment);
            let transition: TransitionReply<TransitionData> = query.read(
                program,
                "ci-transition-v1",
                &object!({"config":config_path,"base":base,"candidate":req.candidate,
                "documents":[a,b],"mode":mode,"git":git,"retired":retired}),
            )?;
            let data = transition.checked(evidence, base, &req.candidate, &binding, offset)?;
            let rows;
            (declarations, reused, conversion, rows) = retire_tests(
                selected,
                &retired.iter().collect::<Vec<_>>(),
                data.retirements
                    .into_iter()
                    .map(|(test, row)| (test, row.replacement, row.context))
                    .collect(),
                data.tools,
                data.reused,
                data.conversion,
            )?;
            for (test, replacement, context) in rows {
                retirement_context[&test] = context;
                removed.insert(test, replacement);
            }
        }
    }

    Ok(RegistrationInputs {
        declarations,
        reused,
        conversion,
        removed,
        retirement_context,
        environment,
        environment_policy,
    })
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 7f1d1f16858d45dda155a443a6557f571d42ad7e262f89650220ee8ab9ce5d69 Supply snapshot and repair inputs to inventory_impact and adoption_paths. Project consumption success to required_tests and pass the result to register_selection and its full result to route_registered with candidate plans, actions, affected nodes and native queries. Publish the returned global selection and diagnostics.
fn inventory_profile<I: Write, O: Read, C>(
    req: &Request,
    commands: &ScopedCommands<'_, I, O, C>,
    reader: &mut Connected<I, O, C>,
    evidence: &mut source_observations::GitEvidence,
    scope: &mut String,
    mode: InventoryMode,
    profile: Profile,
) -> Result<Inventory, String> {
    let root = &req.host_root;
    let Profile {
        bytes,
        config,
        policy: p,
    } = profile;
    *scope = config.schema.clone();
    if let Some(scope) = &req.scope {
        units::report_path(root, &config, scope)?;
    }
    full_oid(&req.candidate)?;
    let (opened, header) = Connected::open(
        root, req.base.as_deref(), &req.candidate,
        object!({"mode":"scoped","config":p.facts_config,"base":req.base,"candidate":req.candidate}),
        commands.spawn_git,
        commands.wait_git,
    ).map_err(|error| {
        if let Ok(failure) = serde_json::from_str::<Value>(&error) {
            if let Some(message) = failure["message"].as_str() {
                evidence.opening = failure["git_facts"].clone();
                return message.to_owned();
            }
        }
        error
    })?;
    *reader = opened;
    let bound = header["bound"]
        .as_bool()
        .ok_or("missing Git reader binding")?;
    admit_candidate(
        p.facts_config.is_some(),
        bound,
        || reader.verify_config(root, &req.candidate),
        || verify_oid(reader, root, &req.candidate),
        || at(reader, root, &req.candidate, &req.config_path).map(|actual| actual == bytes),
        mode.verify_checkout,
        || clean(reader, root, &req.candidate, &p, commands.index),
    )?;
    let candidate_tools = endpoint_tools(reader, root, &req.candidate, &p)?;
    let program =
        route_query::installed(root, &candidate_tools.tools, "chrono-judge-registration")?;
    let program = program.to_str().ok_or("non-UTF8 registration executable")?;
    let mut query = Query::scoped(root, &p)?;
    query.invoke = commands.invoke;
    let base = crate::wire::scoped_base(req.initial, req.base.as_deref())?;
    let (previous, old, unregistered_base) =
        previous_snapshot(req, reader, commands.runner, &p, &query, program, base)?;
    let new = snapshot(
        reader,
        commands.runner,
        root,
        (&req.candidate, tree(reader, root, &req.candidate)?),
        Some((&req.config_path, &json(&bytes)?)),
        p.clone(),
        candidate_tools,
        &query,
        program,
        false,
        false,
    )?;
    let repaired_files = repaired_inventory(req, reader, &p, base, old.as_ref(), &new)?;
    let (impact_paths, selected, mut selection_explanation, affected) = inventory_impact(
        old.as_ref().map(|s| (s, &s.tree)),
        unregistered_base.as_ref(),
        &new,
        &repaired_files,
        |prior, tree, candidate| {
            FilemapReservations::check_delta(
                prior.and_then(|s| s.reservations.as_ref()),
                candidate.reservations.as_ref(),
                tree,
                &candidate.tree,
            )
        },
        |endpoint| units::assignments(root, &query, &new.tools, endpoint),
        |prior, candidate, repaired| {
            ci_impact(&query, program, root, prior, candidate, base, repaired)
        },
    )?;
    let adoption = wire::source_adoption(
        bound,
        unregistered_base.is_some(),
        req.base.as_deref(),
        &req.config_path,
    );
    let (paths, counts) = adoption_paths(
        unregistered_base.as_ref(),
        &new.tree,
        &new.files,
        impact_paths,
        changed,
    )
    .map_err(|issue| match issue {
        AdoptionIssue::Removed(path) => {
            format!("adoption has no previous registration for removed path: {path}")
        }
        AdoptionIssue::Missing(path) => format!("adoption candidate omits tracked file: {path}"),
    })?;
    if let Some((base_files, candidate_files)) = counts {
        selection_explanation["registration_adoption"] = object!({
            "base": base, "base_files": base_files, "candidate_files": candidate_files
        });
    }
    drop(unregistered_base);
    let registered = registered_endpoint(base, old.as_ref());
    let required = consumption::check_scoped(
        &(&*reader, root.as_path()),
        registered.map(|(oid, _)| oid),
        &req.candidate,
        |oid| {
            let endpoint = consumption::scoped_declarations(oid, &req.candidate, &new, registered)?;
            Some((&endpoint.filemap, endpoint.startup.as_ref()))
        },
        p.registration_config.as_deref(),
        &req.config_path,
        &paths,
        &affected,
    )
    .map(|consumption| {
        selection_explanation["causal_consumption"] = object!(consumption);
        consumption.required_tests
    });
    let registration = register_selection(
        new.registry["schema_version"].as_u64(),
        &affected,
        selected,
        required,
        |owners| {
            project_pairs::check(
                &new.registry,
                owners,
                new.tools.get("chrono-judge-projects"),
                std::env::var("PATH").map_err(|error| error.to_string())?,
                p.operation_timeout_seconds,
                p.operation_output_limit_bytes,
                |command, input| (commands.invoke)(root, command.clone(), input),
            )
        },
        |mut tests| {
            let inputs = registration_inputs(
                req,
                reader,
                commands.runner,
                evidence,
                &mode,
                &p,
                &query,
                program,
                registered,
                &new,
                &mut tests,
            )?;
            Ok((tests, inputs))
        },
    );
    let (global_selected, inputs, blocked, methods) = route_registered(
        registration,
        &new.plans,
        &affected,
        || routing_methods(&new.operations, &new.owner_nodes),
        |selected, plans, methods| {
            // Validate the complete obligation graph before selecting any unit.
            let program = route_query::installed(root, &new.tools, "chrono-judge-routes")?;
            let operations = route_query::Graph {
                selected,
                plans,
                methods,
                execute: &new.execute,
            }
            .ordered(root, &program, None, commands.ordered)?
            .operations;
            Ok((program, operations))
        },
        |affected, methods, (program, operations)| {
            let mut query = Query::scoped(root, &p)?;
            query.invoke = commands.invoke;
            route_query::source_plan(
                &query,
                program.to_str().ok_or("non-UTF8 routes executable")?,
                p.facts_config.as_deref().unwrap_or(&req.config_path),
                adoption,
                registered
                    .map(|(oid, snapshot)| route_query::SourceEndpoint::scoped(oid, snapshot)),
                route_query::SourceEndpoint::scoped(&req.candidate, &new),
                affected,
                methods,
                &operations,
                &reader.observation()?,
                evidence,
            )
        },
    )?;
    let RegistrationInputs {
        declarations,
        reused,
        conversion,
        removed,
        retirement_context,
        environment,
        environment_policy,
    } = inputs;
    let selected = global_selected.clone();
    let mut p = p;
    p.units.clone_from(&new.policy.units);
    Ok(Inventory {
        config,
        p,
        new,
        previous,
        paths,
        selected,
        global_selected,
        selection_explanation,
        blocked,
        removed,
        retirement_context,
        conversion,
        reused,
        environment,
        environment_policy,
        declarations,
        methods,
    })
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary 21d03949fbdef7574a7b261bbdb37d8631bbf11da10e215b54524c30c625a45d Provide the native scope and runner lookup to selected_report while keeping the profile path for unscoped reports.
fn report_path(root: &Path, req: &Request, config: &CheckConfig) -> Result<String, String> {
    selected_report(req.scope.as_ref(), &config.report_path, |scope| {
        units::report_path(root, config, scope)
    })
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 9abeee100aa97079025618db2b112b5104facf741123fae4cb338beb8bad0c02 Serialize the native scoped request coordinates for the route planner.
pub fn scoped_binding(req: &Request) -> Value {
    object!({"base":req.base,"candidate":req.candidate,"config":req.config_sha256,
        "run":req.request_id,"entry":req.observations["entry"]})
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 671b620b5bd8b9f5eba7dc1ae02d376e7c32905cd5a27bbd50313ee65ef766cd Project native methods and declarations into Graph::prepare and supply the checked report path.
fn prepare_plan(
    req: &Request,
    config: &CheckConfig,
    selected: &BTreeSet<String>,
    new: &Snapshot,
    methods: &BTreeMap<String, Vec<route_wire::Method>>,
    declarations: &Value,
    environment: BTreeMap<String, String>,
    reused: &BTreeMap<String, crate::route_wire::Tool>,
) -> Result<route_wire::Execution, String> {
    tracing::info_span!("ci.phase", phase = "prepare").in_scope(|| {
        tracing::info!(
            event_id = "ci.phase_started",
            "preparing registered operation plan and tools"
        );
        route_query::Graph {
            selected,
            plans: &new.plans,
            methods,
            execute: &new.execute,
        }
        .prepare(
            &req.host_root,
            new,
            scoped_binding(req),
            &report_path(&req.host_root, req, config)?,
            declarations,
            &environment,
            reused,
        )
    })
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 5e3ef1480fdd11c552f22692d0544bb7f386229e9e08f7197fab47d2e76259e4 Send the prepared plan and native operation limits to the projects process.
fn execute_plan(
    req: &Request,
    plan: &route_wire::Execution,
    tools: &BTreeMap<String, Value>,
    policy: &Policy,
    errors: &mut Vec<String>,
) -> Result<project_execution::Results, String> {
    let span = tracing::info_span!(
        "ci.execution",
        request_id = req.request_id,
        candidate = req.candidate,
        config_sha256 = req.config_sha256,
        phase = "execute"
    );
    let _entered = span.enter();
    tracing::info!(
        event_id = "ci.phase_started",
        "executing registered operations"
    );
    project_execution::execute(
        &req.host_root,
        plan,
        tools,
        policy.operation_timeout_seconds,
        policy.operation_output_limit_bytes,
        errors,
    )
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary ef3339efd12f7292c548dcd7513ac766ab2ef33d6086c3890359b3b260f019ad Feed inventory and evaluation into admitted_plan and execute_and_replay. Encode inventory_rows, replacements, global exclusions, post_snapshot and execution_labels with the retained results.
fn evaluate(
    req: &Request,
    reader: &mut Reader,
    evidence: &mut source_observations::GitEvidence,
    scope: &mut String,
    profile: Profile,
    project_errors: &mut Vec<String>,
) -> Result<Response, String> {
    let Inventory {
        config,
        p,
        new,
        previous,
        paths,
        mut selected,
        global_selected,
        selection_explanation,
        blocked,
        removed,
        retirement_context,
        conversion,
        reused,
        environment,
        environment_policy,
        declarations,
        methods,
    } = tracing::info_span!("ci.phase", phase = "inventory").in_scope(|| {
        tracing::info!(
            event_id = "ci.phase_started",
            "validating inventory and selected inputs"
        );
        inventory_profile(
            req,
            &HOST,
            reader,
            evidence,
            scope,
            InventoryMode {
                admit_entry: true,
                verify_checkout: true,
            },
            profile,
        )
    })?;
    let root = &req.host_root;
    let (unit, prepare) = match wire::evaluation(&req.scope, blocked.len()) {
        wire::Evaluation::Reject => return Err(format!("blocked global obligations: {blocked:?}")),
        wire::Evaluation::Execute { unit, prepare } => (unit, prepare),
        wire::Evaluation::Collect(manifest) => {
            let mut response = collect::collect(
                req,
                reader,
                manifest,
                &config,
                &new,
                &global_selected,
                &methods,
                &declarations,
                &environment_policy,
            )?;
            verified_collection::collection_check(
                &mut response.results,
                clean(reader, root, &req.candidate, &p, HOST.index),
                verified_collection::CollectionCheck::Snapshot,
            )?;
            response.evidence["changed_paths"] = object!(paths);
            response.evidence["selection_explanation"] = selection_explanation;
            response.evidence["removed"] = object!(removed);
            response.evidence["retirement_context"] = retirement_context;
            return Ok(response);
        }
    };
    if let Some(unit) = unit {
        selected = units::selection(
            root,
            p.units.as_ref().ok_or("unit profile missing assignments")?,
            &global_selected,
            unit,
        )?;
    }
    let plan = admitted_plan(prepare, || {
        prepare_plan(
            req,
            &config,
            &selected,
            &new,
            &methods,
            &declarations,
            environment,
            &reused,
        )
    })
    .transpose()?;
    let operations: Vec<_> = plan
        .as_ref()
        .into_iter()
        .flat_map(|p| p.operations.iter().map(|o| o.method.operation.clone()))
        .collect();
    let mut results = verified_collection::inventory_rows(&blocked, |n| format!("ci.blocked.{n}"));
    let mut executed = vec![];
    let mut operation_state = None;
    let (retained_results, mode, schema) = verified_collection::execution_labels(
        req.initial,
        p.global_execution_evidence.is_some(),
        req.scope.is_some(),
    );
    if let Some(plan) = &plan {
        let (state, tests) = execute_and_replay(
            plan,
            |ordered| execute_plan(req, ordered, &new.tools, &p, project_errors),
            |ordered, outcome| {
                replay_outputs(
                    req,
                    reader,
                    ordered,
                    &new,
                    &p,
                    &outcome,
                    retained_results,
                    &mut results,
                    &mut executed,
                )?;
                Ok((outcome.operation_state, outcome.tests))
            },
        )?;
        operation_state = state;
        append_replacements(
            &mut results,
            &removed.iter().collect::<Vec<_>>(),
            &selected,
            &tests,
        );
    }
    let not_required = collect::outside(
        &new.policy.bindings.keys().collect::<Vec<_>>(),
        &global_selected,
    );
    verified_collection::append_not_required(&mut results, &not_required);
    let checked = tracing::info_span!("ci.phase", phase = "post_snapshot").in_scope(|| {
        tracing::info!(
            event_id = "ci.phase_started",
            "validating post-execution snapshot"
        );
        clean(reader, root, &req.candidate, &p, HOST.index)
    });
    verified_collection::post_snapshot(&mut results, checked);
    let mut response = Response {
        protocol: units::scope_protocol(req).into(),
        request_id: req.request_id.clone(),
        status: verified_collection::response_status(&results),
        results,
        evidence: object!({"scope":config.schema,"mode":mode,"base":req.base,"candidate":req.candidate,"previous_enforcement":previous,"changed_paths":paths,"selection_explanation":selection_explanation,"selected":selected,"operations":operations,"plan":plan,"conversion":conversion,"removed":removed,"retirement_context":retirement_context,"execution_evidence_schema":schema,"executed":executed,"not_required":not_required,"blocked":blocked,"input_closure":"incomplete: ambient toolchain, SDK, environment and external inputs are not fully enumerated","parity":"unestablished"}),
    };
    units::decorate(
        req,
        new.policy.units.as_ref(),
        &global_selected,
        &mut response.evidence,
        units::required,
    )?;
    response.evidence["operation_state"] = object!(operation_state);
    Ok(response)
}

#[cfg(verus_keep_ghost)]
use super::git_terminal::regular_blob_mode;
#[cfg(verus_keep_ghost)]
use super::unit_admission::verify_in_order;
#[cfg(verus_keep_ghost)]
pub use super::verified_text::{artifact_match, artifact_matches};
#[cfg(verus_keep_ghost)]
use super::{
    ActionIssue, action_issue, authoritative_tool_present, contains_nul, validate_source_plan,
};
#[cfg(not(verus_keep_ghost))]
use crate::collect::verify_in_order;
#[cfg(not(verus_keep_ghost))]
pub use crate::verified_collection::verified_text::artifact_matches;
#[cfg(not(verus_keep_ghost))]
use crate::verified_collection::{ActionIssue, action_issue, validate_source_plan};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::iter::IteratorSpec;
#[cfg(verus_keep_ghost)]
use vstd::string::StringSliceAdditionalSpecFns;
verus! {
pub fn apply_retirement(selected: &mut std::collections::BTreeSet<String>, test: &String,
    replacement: Option<String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(selected)),
    ensures vstd::std_specs::btree::btree_set_inv(final(selected)),
        final(selected).deep_view() == match replacement {
            None => old(selected).deep_view().remove(test@),
            Some(next) => old(selected).deep_view().remove(test@).insert(next@),
        },
{
    selected.remove(test);
    if let Some(next) = replacement { selected.insert(next); }
}

pub open spec fn plan_exists<V>(plans: &std::collections::BTreeMap<String,V>, test: &String) -> bool {
    exists|key:String| #[trigger] plans@.contains_key(key) && key@ == test@
}

/// Declaration tables are discarded on a duplicate. Never admit a repeated name.
pub fn first_declaration<V>(table:&mut std::collections::BTreeMap<String,V>, name:String, value:V)
    -> (fresh:bool)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(old(table)),
    ensures vstd::std_specs::btree::btree_map_inv(final(table)),
        fresh == !plan_exists(old(table),&name),
        fresh ==> final(table)@ == old(table)@.insert(name,value),
{
    table.insert(name,value).is_none()
}

enum ProjectIssue { Owner, Duplicate }

/// The two collections share a name table. Reject missing ownership before
/// touching the table, and assign the namespace only to a fresh declaration.
fn declare_project<T>(owners:&std::collections::BTreeSet<String>,
    projects:&mut std::collections::BTreeMap<String,T>,name:String,row:T,
    version:Option<u64>,collection:&str) -> (out:Result<&'static str,ProjectIssue>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(owners),vstd::std_specs::btree::btree_map_inv(old(projects)),
    ensures vstd::std_specs::btree::btree_map_inv(final(projects)),
        if !owners.deep_view().contains(name@) {
            out == Err(ProjectIssue::Owner) && final(projects)@ == old(projects)@
        } else if plan_exists(old(projects),&name) { out == Err(ProjectIssue::Duplicate) }
        else {
            final(projects)@ == old(projects)@.insert(name,row) &&
            out == Ok(if version == Some(2u64) && collection@ == "scripts"@ {"script"} else {"project"})
        },
{
    if !owners.contains(&name) {return Err(ProjectIssue::Owner);}
    if !first_declaration(projects,name,row) {return Err(ProjectIssue::Duplicate);}
    Ok(owner_namespace(version == Some(2),collection))
}

pub fn owner_namespace(v2:bool, collection:&str) -> (prefix:&'static str)
    ensures prefix == if v2 && collection@ == "scripts"@ { "script" } else { "project" },
{
    if v2 && collection == "scripts" { "script" } else { "project" }
}

type OperationList = RepairTable<Vec<String>>;
type SnapshotPlans = RepairTable<route_wire::Plan>;
type Identities = RepairTable<String>;

pub(crate) type RoutingAction=(String,String,Vec<String>,Option<route_wire::OutputContract>);
type MethodTable=RepairTable<Vec<route_wire::Method>>;

/// Only registered owners contribute routes. The same complete method
/// table is sent to ordering and source validation, including unused actions.
pub(crate) open spec fn method_rows(rows:Seq<(&String,&RoutingAction)>,owners:Map<Seq<char>,Seq<char>>)
    -> Map<Seq<char>,Seq<route_wire::MethodView>>
    decreases rows.len(),
{
    if rows.len()==0 {Map::empty()} else {
        let (id,action)=rows.last();
        let m=(owners[action.0@],id@,action.1@,action.2.deep_view(),action.3.deep_view());
        method_rows(rows.drop_last(),owners).insert(id@,seq![m])
    }
}

/// read_operations creates the owner node before admitting its actions.
fn routing_methods(operations:&Operations,owners:&Identities)->(out:MethodTable)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(operations),vstd::std_specs::btree::btree_map_inv(owners),
        forall|row:(String,RoutingAction)| #[trigger] operations@.kv_pairs().contains(row)
            ==> owners.deep_view().contains_key(row.1.0@),
    ensures vstd::std_specs::btree::btree_map_inv(&out),
        exists|rows:Seq<(&String,&RoutingAction)>| rows.len()==operations.len() &&
            rows.unref().to_set()==operations@.kv_pairs() &&
            vstd::std_specs::btree::increasing_seq(rows.map_values(|p:(&String,&RoutingAction)| *p.0)) &&
            out.deep_view()==method_rows(rows,owners.deep_view()),
{
    let mut out=MethodTable::new();
    proof { vstd::std_specs::btree::lemma_btree_map_deepview_dom(out); }
    assert(out.deep_view() =~= Map::empty());
    let mut iter=operations.iter();
    let ghost rows=iter.remaining();
    for i in 0..operations.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(&out),vstd::std_specs::btree::btree_map_inv(owners),
            forall|row:(String,RoutingAction)| #[trigger] operations@.kv_pairs().contains(row)
                ==> owners.deep_view().contains_key(row.1.0@),
            rows.len()==operations.len(),rows.unref().to_set()==operations@.kv_pairs(),
            vstd::std_specs::btree::increasing_seq(rows.map_values(|p:(&String,&RoutingAction)| *p.0)),
            iter.remaining()==rows.skip(i as int),out.deep_view()==method_rows(rows.take(i as int),owners.deep_view()),
    {
        let (id,action)=iter.next().unwrap();
        assert(rows.unref()[i as int]==(*id,*action));
        assert(operations@.kv_pairs().contains((*id,*action)));
        let owner=owners.get(&action.0).unwrap();
        let method=route_wire::Method {
            owner:owner.clone(),operation:id.clone(),tool:action.1.clone(),
            argv:action.2.clone(),output_contract:route_wire::contract_copy(&action.3),
        };
        let row=vec![method];
        assert(owner@==owners.deep_view()[action.0@]);
        assert(row.deep_view() =~= seq![(owner@,id@,action.1@,action.2.deep_view(),action.3.deep_view())]);
        out.insert(id.clone(),row);
        assert(rows.take(i+1).last()==rows[i as int]);
        assert(rows.take(i+1).drop_last() =~= rows.take(i as int));
        assert(iter.remaining() =~= rows.skip(i+1));
    }
    assert(rows.take(rows.len() as int) =~= rows);
    assert(out.deep_view()==method_rows(rows,owners.deep_view()));
    out
}

pub(crate) open spec fn bound_ops(rows:Seq<(&String,&route_wire::Plan)>)
    -> Map<Seq<char>,Seq<Seq<char>>>
    decreases rows.len(),
{
    if rows.len()==0 {Map::empty()} else {
        let (key,plan)=rows.last();
        bound_ops(rows.drop_last()).insert(key@,plan.operations.deep_view())
    }
}

fn plan_bindings(plans:&SnapshotPlans)->(out:OperationList)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(plans),
    ensures vstd::std_specs::btree::btree_map_inv(&out),
        exists|rows:Seq<(&String,&route_wire::Plan)>| rows.unref().to_set()==plans@.kv_pairs() &&
            vstd::std_specs::btree::increasing_seq(rows.map_values(|p:(&String,&route_wire::Plan)| *p.0)) &&
            out.deep_view()==bound_ops(rows),
{
    let mut out=OperationList::new();
    proof { vstd::std_specs::btree::lemma_btree_map_deepview_dom(out); }
    assert(out.deep_view() =~= Map::empty());
    let mut iter=plans.iter();
    let ghost rows=iter.remaining();
    for i in 0..plans.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(&out),
            rows.len()==plans.len(),rows.unref().to_set()==plans@.kv_pairs(),
            vstd::std_specs::btree::increasing_seq(rows.map_values(|p:(&String,&route_wire::Plan)| *p.0)),
            iter.remaining()==rows.skip(i as int),out.deep_view()==bound_ops(rows.take(i as int)),
    {
        let (id,plan)=iter.next().unwrap();
        out.insert(id.clone(),plan.operations.clone());
        assert(rows.take(i+1).last()==rows[i as int]);
        assert(rows.take(i+1).drop_last() =~= rows.take(i as int));
        assert(iter.remaining() =~= rows.skip(i+1));
    }
    assert(rows.take(rows.len() as int) =~= rows);
    assert(out.deep_view()==bound_ops(rows));
    out
}

pub(crate) open spec fn scoped_plans(rows:Seq<(&String,&Vec<String>)>, timeout:u64, limit:usize)
    -> Map<Seq<char>,route_wire::PlanView>
    decreases rows.len(),
{
    if rows.len()==0 {Map::empty()} else {
        let (key,ops)=rows.last();
        scoped_plans(rows.drop_last(),timeout,limit).insert(key@,(ops.deep_view(),timeout,limit,Map::empty()))
    }
}

fn legacy_plans(bindings:&OperationList,timeout:u64,limit:usize)->(out:SnapshotPlans)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(bindings),
    ensures vstd::std_specs::btree::btree_map_inv(&out),
        exists|rows:Seq<(&String,&Vec<String>)>| rows.unref().to_set()==bindings@.kv_pairs() &&
            vstd::std_specs::btree::increasing_seq(rows.map_values(|p:(&String,&Vec<String>)| *p.0)) &&
            out.deep_view()==scoped_plans(rows,timeout,limit),
{
    let mut out=SnapshotPlans::new();
    proof { vstd::std_specs::btree::lemma_btree_map_deepview_dom(out); }
    assert(out.deep_view() =~= Map::empty());
    let mut iter=bindings.iter();
    let ghost rows=iter.remaining();
    for i in 0..bindings.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(&out),
            rows.len()==bindings.len(),rows.unref().to_set()==bindings@.kv_pairs(),
            vstd::std_specs::btree::increasing_seq(rows.map_values(|p:(&String,&Vec<String>)| *p.0)),
            iter.remaining()==rows.skip(i as int),out.deep_view()==scoped_plans(rows.take(i as int),timeout,limit),
    {
        let (id,ops)=iter.next().unwrap();
        out.insert(id.clone(),route_wire::Plan{
            operations:ops.clone(),timeout_seconds:timeout,output_limit_bytes:limit,
            operation_bounds:RepairTable::new(),
        });
        assert(rows.take(i+1).last()==rows[i as int]);
        assert(rows.take(i+1).drop_last() =~= rows.take(i as int));
        assert(iter.remaining() =~= rows.skip(i+1));
    }
    assert(rows.take(rows.len() as int) =~= rows);
    assert(out.deep_view()==scoped_plans(rows,timeout,limit));
    out
}

pub(crate) open spec fn indexed_bindings(rows:Seq<(&String,&Vec<TestBinding>)>)
    -> Result<(Map<Seq<char>,Seq<char>>,Map<Seq<char>,Seq<char>>),Seq<char>>
    decreases rows.len(),
{
    if rows.len()==0 { Ok((Map::empty(),Map::empty())) }
    else {
        match indexed_bindings(rows.drop_last()) {
            Err(name)=>Err(name),
            Ok((owners,execute))=>{
                let (key,entries)=rows.last();
                if entries.len()!=1 {Err(key@)} else {
                    let entry=entries@[0];
                    Ok((owners.insert(key@,entry.owner@),execute.insert(key@,entry.operation@)))
                }
            },
        }
    }
}

/// A later registration cannot replace an earlier binding error.
proof fn binding_failure(rows:Seq<(&String,&Vec<TestBinding>)>,n:int,key:Seq<char>)
    requires 0<=n<=rows.len(),indexed_bindings(rows.take(n))==Err(key),
    ensures indexed_bindings(rows)==Err(key),
    decreases rows.len()-n,
{
    if n==rows.len() {
        assert(rows.take(n) =~= rows);
    } else {
        assert(rows.drop_last().take(n) =~= rows.take(n));
        binding_failure(rows.drop_last(),n,key);
    }
}

fn registration_tables(tests:TestBindings)
    ->(out:Result<(Identities,Identities),String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(&tests),
    ensures exists|rows:Seq<(&String,&Vec<TestBinding>)>| rows.unref().to_set()==tests@.kv_pairs() &&
        vstd::std_specs::btree::increasing_seq(rows.map_values(|p:(&String,&Vec<TestBinding>)| *p.0)) &&
        indexed_bindings(rows)==match out {
            Err(key)=>Err(key@),
            Ok((owners,execute))=>Ok((owners.deep_view(),execute.deep_view())),
        },
{
    let mut owners=Identities::new();
    let mut execute=Identities::new();
    proof { vstd::std_specs::btree::lemma_btree_map_deepview_dom(owners); }
    assert(owners.deep_view() =~= Map::empty());
    proof { vstd::std_specs::btree::lemma_btree_map_deepview_dom(execute); }
    assert(execute.deep_view() =~= Map::empty());
    let n=tests.len();
    let mut iter=tests.iter();
    let ghost rows=iter.remaining();
    for i in 0..n
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(&owners),vstd::std_specs::btree::btree_map_inv(&execute),
            n==rows.len(), rows.unref().to_set()==tests@.kv_pairs(),
            vstd::std_specs::btree::increasing_seq(rows.map_values(|p:(&String,&Vec<TestBinding>)| *p.0)),
            iter.remaining()==rows.skip(i as int),
            indexed_bindings(rows.take(i as int))==Ok((owners.deep_view(),execute.deep_view())),
    {
        let (test,bindings)=iter.next().unwrap();
        assert(rows.take(i+1).last()==rows[i as int]);
        assert(rows.take(i+1).drop_last() =~= rows.take(i as int));
        let Some(binding)=sole_binding(bindings) else {
            assert(indexed_bindings(rows.take(i+1))==Err(test@));
            proof { binding_failure(rows,i+1,test@); }
            return Err(test.clone());
        };
        owners.insert(test.clone(),binding.owner.clone());
        execute.insert(test.clone(),binding.operation.clone());
        assert(iter.remaining() =~= rows.skip(i+1));
    }
    assert(rows.take(rows.len() as int) =~= rows);
    Ok((owners,execute))
}

pub fn sole_binding<T>(rows:&[T]) -> (out:Option<&T>)
    ensures out == if rows.len() == 1 { Some(&rows@[0]) } else { None },
{
    if rows.len() != 1 { return None; }
    Some(&rows[0])
}

/// Before retirement these are the transition obligations. Afterwards any
/// remaining missing plan must block execution and collection.
pub fn missing_plans<'a,V>(selected: &[&'a String], plans: &std::collections::BTreeMap<String,V>)
    -> (missing: Vec<&'a String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(plans),
    ensures missing@ == selected@.filter(|test: &String| !plan_exists(plans, test)),
{
    let mut missing = Vec::new();
    let mut i = 0usize;
    let ghost absent = |test: &String| !plan_exists(plans, test);
    while i < selected.len()
        invariant i <= selected.len(), absent == (|test: &String| !plan_exists(plans, test)),
            missing@ == selected@.take(i as int).filter(absent),
            vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(plans),
        decreases selected.len() - i,
    {
        let test = selected[i];
        let present = plans.contains_key(test);
        proof {
            broadcast use vstd::laws_cmp::lemma_ref_obeys_cmp_spec;
            reveal(vstd::laws_cmp::obeys_cmp_ord);
            assert(!present == absent(test));
        }
        if !present { missing.push(test); }
        proof {
            assert(selected@.take(i+1) =~= selected@.take(i as int).push(test));
            selected@.take(i as int).lemma_filter_push(test, absent);
        }
        i += 1;
    }
    assert(selected@.take(i as int) =~= selected@);
    missing
}

enum RegistrationRoute<'a,T> {
    Local,
    Candidate(&'a String,&'a T),
    Transition(&'a String,&'a str,&'a T,&'a T),
}

/// Local policies need no registry. Otherwise reject a missing previous
/// identity before inspecting the candidate and preserve endpoint order.
fn registration_route<'a,T>(config:Option<&'a String>,before:Option<(&'a str,Option<&'a T>)>,
    after:Option<&'a T>) -> (out:Result<RegistrationRoute<'a,T>,&'static str>)
    ensures out == match (config,before,after) {
        (None,_,_)=>Ok(RegistrationRoute::Local),
        (Some(_),Some((_,None)),_)=>Err("missing base registration"),
        (Some(_),_,None)=>Err("missing candidate registration"),
        (Some(c),None,Some(b))=>Ok(RegistrationRoute::Candidate(c,b)),
        (Some(c),Some((id,Some(a))),Some(b))=>Ok(RegistrationRoute::Transition(c,id,a,b)),
    },
{
    let Some(path)=config else {return Ok(RegistrationRoute::Local);};
    match before {
        Some((id,old_identity))=>{
            let Some(a)=old_identity else {return Err("missing base registration");};
            let Some(b)=after else {return Err("missing candidate registration");};
            Ok(RegistrationRoute::Transition(path,id,a,b))
        },
        None=>{
            let Some(b)=after else {return Err("missing candidate registration");};
            Ok(RegistrationRoute::Candidate(path,b))
        },
    }
}

pub fn registration_checks(version: Option<u64>, transition: bool) -> (checks: (bool,bool))
    ensures checks.0 == (version == Some(5u64)), checks.1 == (transition || version == Some(5u64)),
{
    let documents = version == Some(5u64);
    (documents, transition || documents)
}

pub fn effective_registration(admitted:&str, expected:&str) -> (out:Result<(),&'static str>)
    ensures out == if admitted@ == expected@ { Ok(()) }
        else { Err("registration admitted a different effective configuration") },
{
    if admitted != expected { return Err("registration admitted a different effective configuration"); }
    Ok(())
}

/// Check v5 documents before invocation. A transition always requires invocation admission.
pub fn admit_registration<E,D:FnOnce()->Result<(),E>,I:FnOnce()->Result<(),E>>(
    version:Option<u64>, transition:bool, documents:D, invoke:I,
) -> (out:Result<bool,E>)
    requires version == Some(5u64) ==> documents.requires(()),
        (if version == Some(5u64) { documents.ensures((),Ok(())) } else { transition })
            ==> invoke.requires(()),
    ensures if version != Some(5u64) && !transition { out == Ok(false) }
        else { match out {
            Ok(used) => used && (version != Some(5u64) || documents.ensures((),Ok(())))
                && invoke.ensures((),Ok(())),
            Err(e) => (version == Some(5u64) && documents.ensures((),Err(e)))
                || ((version != Some(5u64) || documents.ensures((),Ok(()))) && invoke.ensures((),Err(e))),
        } },
{
    let (check, needed) = registration_checks(version,transition);
    if check { documents()?; }
    if needed { invoke()?; }
    Ok(needed)
}

pub enum Publication<T> { Absent, Original(T), Compact(T) }

/// Only replay the reply of this exact execution, against that same ordered plan.
pub fn execute_and_replay<'a,P,O,T,F:FnOnce(&'a P)->Result<O,String>,
    G:FnOnce(&'a P,O)->Result<T,String>>(plan:&'a P, execute:F, replay:G)
    -> (out:Result<T,String>)
    requires execute.requires((plan,)),
        forall|o:O| execute.ensures((plan,),Ok(o)) ==> replay.requires((plan,o)),
    ensures (out matches Err(e) && execute.ensures((plan,),Err(e))) ||
        exists|o:O| execute.ensures((plan,),Ok(o)) && replay.ensures((plan,o),out),
{
    let outcome = execute(plan)?;
    replay(plan,outcome)
}

/// A row without a receipt contributes a result but no published entry.
#[verifier::prophetic]
pub open spec fn published_prefix<'a,T:'a,V,F:Fn(&'a T)->Option<Result<V,String>>>(
    rows:Seq<T>, count:nat, initial:Seq<V>, current:Seq<V>, publish:F,
) -> bool
    decreases count,
{
    if count == 0 { current == initial }
    else {
        (publish.ensures((&rows[count-1],),None)
            && published_prefix(rows,(count-1) as nat,initial,current,publish))
        || (current.len() > 0 && publish.ensures((&rows[count-1],),Some(Ok(current.last())))
            && published_prefix(rows,(count-1) as nat,initial,current.drop_last(),publish))
    }
}

/// The projects reply separates executed and blocked rows. A receipt in
/// either list needs the compact session, unless originals are retained.
#[verifier::prophetic]
spec fn receipt_scan<'a,T:'a,H:Fn(&'a T)->bool>(rows:Seq<T>, has:H, found:bool) -> bool {
    if found { exists|i:int| 0 <= i < rows.len() && #[trigger] has.ensures((&rows[i],),true) }
    else { forall|i:int| 0 <= i < rows.len() ==> #[trigger] has.ensures((&rows[i],),false) }
}

fn any_receipt<'a,T,H:Fn(&'a T)->bool>(rows:&'a [T], has:&H) -> (found:bool)
    requires forall|i:int| 0 <= i < rows.len() ==> has.requires((&rows@[i],)),
    ensures receipt_scan(rows@,*has,found),
{
    for i in 0..rows.len()
        invariant forall|j:int| 0 <= j < rows.len() ==> has.requires((&rows@[j],)),
            forall|j:int| 0 <= j < i ==> has.ensures((&rows@[j],),false),
    {
        if has(&rows[i]) { return true; }
    }
    false
}

#[verifier::prophetic]
spec fn storage_choice<'a,T:'a,H:Fn(&'a T)->bool>(
    retained:bool, first:Seq<T>, second:Seq<T>, has:H, compact:bool,
) -> bool {
    if retained { !compact }
    else { receipt_scan(first,has,true) && compact ||
        (receipt_scan(first,has,false) && receipt_scan(second,has,compact)) }
}

#[verifier::prophetic]
spec fn batch_result<'a,T:'a,A,S,F:Fn(A,&'a [T],bool,&Option<S>)->Result<A,String>,
    C:FnOnce(S)->Result<(),String>>(
    first:&'a [T], second:&'a [T], retained:bool, initial:A, storage:Option<S>,
    batch:F, close:C, out:Result<(),String>,
) -> bool {
    (out matches Err(e) && batch.ensures((initial,first,retained,&storage),Err(e))) ||
    (exists|a:A| #[trigger] batch.ensures((initial,first,retained,&storage),Ok(a)) &&
        ((out matches Err(e) && batch.ensures((a,second,retained,&storage),Err(e))) ||
        ((exists|b:A| #[trigger] batch.ensures((a,second,retained,&storage),Ok(b))) &&
            match storage { None => out == Ok(()), Some(session) => close.ensures((session,),out) })))
}

/// Keep the same session through both batches. Each batch receives the
/// output buffers left by its predecessor. A write failure wins over close.
fn publish_batches<'a,T,A,S,H:Fn(&'a T)->bool,O:FnOnce()->Result<S,String>,
    F:Fn(A,&'a [T],bool,&Option<S>)->Result<A,String>,C:FnOnce(S)->Result<(),String>>(
    first:&'a [T], second:&'a [T], retained:bool, initial:A, has:H, open:O, batch:F, close:C,
) -> (out:Result<(),String>)
    requires
        forall|i:int| 0 <= i < first.len() ==> has.requires((&first@[i],)),
        forall|i:int| 0 <= i < second.len() ==> has.requires((&second@[i],)),
        open.requires(()), forall|s:S| close.requires((s,)),
        forall|s:Option<S>| batch.requires((initial,first,retained,&s)),
        forall|s:Option<S>,a:A| batch.ensures((initial,first,retained,&s),Ok(a))
            ==> batch.requires((a,second,retained,&s)),
    ensures
        (storage_choice(retained,first@,second@,has,true) &&
            (out matches Err(e) && open.ensures((),Err(e)))) ||
        (exists|s:Option<S>| storage_choice(retained,first@,second@,has,s.is_some())
            && (s matches Some(session) ==> open.ensures((),Ok(session)))
            && #[trigger] batch_result(first,second,retained,initial,s,batch,close,out)),
{
    let present = || -> (found:bool)
        ensures storage_choice(false,first@,second@,has,found),
    {
        any_receipt(first,&has) || any_receipt(second,&has)
    };
    let compact = compact_receipts(retained,present);
    let storage = if compact { Some(open()?) } else { None };
    let result = match batch(initial,first,retained,&storage) {
        Err(error) => Err(error),
        Ok(next) => match batch(next,second,retained,&storage) {
            Err(error) => Err(error),
            Ok(_) => match storage { Some(session) => close(session), None => Ok(()) },
        },
    };
    assert(batch_result(first,second,retained,initial,storage,batch,close,result));
    result
}

/// Append in provider order. The failing row has a result but no published receipt.
pub fn publish_rows<'a,T,R,V,F:Fn(&'a T)->R,G:Fn(&'a T)->Option<Result<V,String>>>(
    rows:&'a [T], results:&mut Vec<R>, receipts:&mut Vec<V>, check:F, publish:G,
) -> (out:Result<(),String>)
    requires
        forall|i:int| 0 <= i < rows.len() ==> check.requires((&rows@[i],)),
        forall|i:int| 0 <= i < rows.len() ==> publish.requires((&rows@[i],)),
    ensures
        final(results)@.take(old(results)@.len() as int) == old(results)@,
        forall|i:int| 0 <= i < final(results)@.len() - old(results)@.len() ==>
            check.ensures((&rows@[i],),final(results)@[old(results)@.len()+i]),
        match out {
            Ok(()) => final(results)@.len() == old(results)@.len() + rows.len() &&
                published_prefix(rows@,rows@.len(),old(receipts)@,final(receipts)@,publish),
            Err(e) => exists|i:int| 0 <= i < rows.len() &&
                final(results)@.len() == old(results)@.len() + i + 1 &&
                published_prefix(rows@,i as nat,old(receipts)@,final(receipts)@,publish) &&
                publish.ensures((&rows@[i],),Some(Err(e))),
        },
{
    for i in 0..rows.len()
        invariant
            forall|j:int| 0 <= j < rows.len() ==> check.requires((&rows@[j],)),
            forall|j:int| 0 <= j < rows.len() ==> publish.requires((&rows@[j],)),
            results@.len() == old(results)@.len()+i,
            results@.take(old(results)@.len() as int) == old(results)@,
            forall|j:int| 0 <= j < i ==> check.ensures((&rows@[j],),results@[old(results)@.len()+j]),
            published_prefix(rows@,i as nat,old(receipts)@,receipts@,publish),
    {
        results.push(check(&rows[i]));
        assert(results@.take(old(results)@.len() as int) =~= old(results)@);
        if let Some(entry) = publish(&rows[i]) {
            let ghost prior = receipts@;
            receipts.push(entry?);
            assert(receipts@.drop_last() =~= prior);
        }
        assert(published_prefix(rows@,(i+1) as nat,old(receipts)@,receipts@,publish));
    }
    Ok(())
}

pub fn selected_report<T,F:FnOnce(T)->Result<String,String>>(scope:Option<T>, global:&str, query:F)
    -> (out:Result<String,String>)
    requires forall|s:T| scope == Some(s) ==> query.requires((s,)),
    ensures match scope {
        None => out matches Ok(path) && path@ == global@,
        Some(s) => query.ensures((s,),out),
    },
{
    match scope { Some(s) => query(s), None => Ok(global.to_string()) }
}

pub fn publish_receipt<T,V,O:FnOnce(T)->Result<V,String>,C:FnOnce(T)->Result<V,String>>(
    receipt:Option<T>, retained:bool, original:O, compact:C,
) -> (out:Option<Result<V,String>>)
    requires forall|r:T| receipt == Some(r) && retained ==> original.requires((r,)),
        forall|r:T| receipt == Some(r) && !retained ==> compact.requires((r,)),
    ensures match (receipt,out) {
        (None,None) => true,
        (Some(r),Some(reply)) => if retained { original.ensures((r,),reply) }
            else { compact.ensures((r,),reply) },
        _ => false,
    },
{
    match publication(receipt,retained) {
        Publication::Absent => None,
        Publication::Original(r) => Some(original(r)),
        Publication::Compact(r) => Some(compact(r)),
    }
}

pub fn publication<T>(receipt: Option<T>, retained: bool) -> (result: Publication<T>)
    ensures result == match receipt { None => Publication::Absent,
        Some(r) => if retained { Publication::Original(r) } else { Publication::Compact(r) } },
{
    match receipt {
        None => Publication::Absent,
        Some(r) if retained => Publication::Original(r),
        Some(r) => Publication::Compact(r),
    }
}

pub fn project_units(profile: bool, units: bool) -> (required: bool)
    ensures required == (profile && units),
{
    profile && units
}

pub fn use_startup(adoption: bool, causal: bool) -> (read: bool)
    ensures read == (!adoption && causal),
{
    !adoption && causal
}

pub fn adoption_binding<F: FnOnce() -> bool>(registered: bool, available: F) -> (keep: bool)
    requires registered ==> available.requires(()),
    ensures if registered { available.ensures((), keep) } else { !keep },
{
    registered && available()
}

type OperationNames<'a> = std::collections::BTreeSet<&'a str>;

spec fn operation_union(prior:Set<Seq<char>>, names:Vec<&str>, end:Set<Seq<char>>) -> bool {
    forall|key:Seq<char>| #[trigger] end.contains(key) <==>
        prior.contains(key) || exists|i:int| 0 <= i < names.len() && names@[i]@ == key
}

/// The decoder supplies one row's JSON operation strings in object order.
/// Each successful row contributes its entire set to the preceding prefix.
#[verifier::prophetic]
spec fn operation_prefix<'a,T:'a,A:Fn(&'a T)->Result<Vec<&'a str>,String>>(
    rows:Seq<T>, count:nat, start:Set<Seq<char>>, end:Set<Seq<char>>, actions:A,
) -> bool
    decreases count,
{
    if count == 0 { start == end }
    else {
        exists|prior:Set<Seq<char>>, names:Vec<&'a str>|
            operation_prefix(rows,(count-1) as nat,start,prior,actions)
            && actions.ensures((&rows[count-1],),Ok(names))
            && #[trigger] operation_union(prior,names,end)
    }
}

#[verifier::prophetic]
spec fn operation_group<'a,T:'a,R:Fn(&'static str)->Result<&'a Vec<T>,String>,
    A:Fn(&'a T)->Result<Vec<&'a str>,String>>(key:&'static str,read:R,actions:A,
    start:Set<Seq<char>>,out:Result<OperationNames<'a>,String>) -> bool
{
    (out matches Err(e) && read.ensures((key,),Err(e))) ||
    exists|rows:&'a Vec<T>| read.ensures((key,),Ok(rows)) && match out {
        Ok(names) => operation_prefix(rows@,rows@.len(),start,names.deep_view(),actions),
        Err(e) => exists|i:nat, prior:Set<Seq<char>>| i < rows.len()
            && #[trigger] operation_prefix(rows@,i,start,prior,actions)
            && actions.ensures((&rows@[i as int],),Err(e)),
    }
}

fn read_operation_group<'a,T:'a,R:Fn(&'static str)->Result<&'a Vec<T>,String>,
    A:Fn(&'a T)->Result<Vec<&'a str>,String>>(key:&'static str,read:&R,actions:&A,
    initial:OperationNames<'a>) -> (out:Result<OperationNames<'a>,String>)
    requires read.requires((key,)), forall|row:&'a T| actions.requires((row,)),
        vstd::laws_cmp::obeys_cmp::<&str>(),vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
        vstd::std_specs::btree::btree_set_inv(&initial),
    ensures operation_group(key,*read,*actions,initial.deep_view(),out),
        out matches Ok(all) ==> vstd::std_specs::btree::btree_set_inv(&all),
{
    let rows = read(key)?;
    assert(read.ensures((key,),Ok(rows)));
    let ghost start = initial.deep_view();
    let mut names = initial;
    for i in 0..rows.len()
        invariant
            vstd::laws_cmp::obeys_cmp::<&str>(),vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
            vstd::std_specs::btree::btree_set_inv(&names),
            forall|row:&'a T| actions.requires((row,)),
            read.ensures((key,),Ok(rows)),
            start == initial.deep_view(),
            operation_prefix(rows@,i as nat,start,names.deep_view(),*actions),
    {
        let values = match actions(&rows[i]) {
            Ok(v) => v,
            Err(e) => {
                assert(actions.ensures((&rows@[i as int],),Err(e)));
                assert(operation_group(key,*read,*actions,start,Err(e)));
                return Err(e);
            },
        };
        assert(actions.ensures((&rows@[i as int],),Ok(values)));
        let ghost prior = names.deep_view();
        for j in 0..values.len()
            invariant
                vstd::laws_cmp::obeys_cmp::<&str>(),vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
                vstd::std_specs::btree::btree_set_inv(&names),
                forall|key:Seq<char>| #[trigger] names.deep_view().contains(key) <==>
                    prior.contains(key) || exists|k:int| 0 <= k < j && values@[k]@ == key,
        {
            names.insert(values[j]);
        }
        assert(operation_prefix(rows@,i as nat,start,prior,*actions));
        assert(operation_union(prior,values,names.deep_view()));
        assert(operation_prefix(rows@,(i+1) as nat,start,names.deep_view(),*actions));
    }
    Ok(names)
}

/// Never inspect the historical action lists outside adoption. A project error
/// takes precedence over any script error. Both groups feed the same binding set.
fn historical_operations<'a,T:'a,R:Fn(&'static str)->Result<&'a Vec<T>,String>,
    A:Fn(&'a T)->Result<Vec<&'a str>,String>>(adoption:bool,read:R,actions:A)
    -> (out:Result<Option<OperationNames<'a>>,String>)
    requires adoption ==> read.requires(("projects",)),
        adoption ==> read.requires(("scripts",)),
        adoption ==> forall|row:&'a T| actions.requires((row,)),
        vstd::laws_cmp::obeys_cmp::<&str>(),vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
    ensures if !adoption { out == Ok(None) } else {
        (out matches Err(e) && operation_group("projects",read,actions,Set::empty(),Err(e))) ||
        exists|projects:OperationNames<'a>| operation_group("projects",read,actions,Set::empty(),Ok(projects))
            && match out {
                Ok(Some(all)) => vstd::std_specs::btree::btree_set_inv(&all)
                    && operation_group("scripts",read,actions,projects.deep_view(),Ok(all)),
                Err(e) => operation_group("scripts",read,actions,projects.deep_view(),Err(e)),
                _ => false,
            }
    },
{
    if !adoption { return Ok(None); }
    let empty = OperationNames::new();
    assert(empty.deep_view() =~= Set::empty());
    let projects = read_operation_group("projects",&read,&actions,empty)?;
    let both = read_operation_group("scripts",&read,&actions,projects)?;
    Ok(Some(both))
}

/// Retain a historical binding only if the test and every operation existed.
/// Empty bindings pass this filter and are still subject to normal plan validation.
fn historical_binding<T>(tests:&std::collections::BTreeMap<String,T>,test:&String,
    operations:&[String],available:&std::collections::BTreeSet<&str>) -> (keep:bool)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(tests),
        vstd::laws_cmp::obeys_cmp::<&str>(),vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
        vstd::std_specs::btree::btree_set_inv(available),
    ensures keep == (plan_exists(tests,test) && forall|i:int| 0 <= i < operations.len()
        ==> available.deep_view().contains(operations@[i]@)),
{
    let all = || -> (found:bool)
        ensures found == (forall|j:int| 0 <= j < operations.len()
            ==> available.deep_view().contains(operations@[j]@)),
    {
        for i in 0..operations.len()
            invariant vstd::laws_cmp::obeys_cmp::<&str>(),vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
                vstd::std_specs::btree::btree_set_inv(available),
                forall|j:int| 0 <= j < i ==> available.deep_view().contains(operations@[j]@),
        {
            if !available.contains(&operations[i].as_str()) {return false;}
        }
        true
    };
    adoption_binding(tests.contains_key(test),all)
}

pub fn filemap_plans(version: Option<u64>, scoped: usize) -> (source: Result<bool,&'static str>)
    ensures source == if version != Some(2u64) { Ok(false) }
        else if scoped == 0 { Ok(true) }
        else { Err("current FILEMAP v2 cannot duplicate plans in scoped bindings") },
{
    if version != Some(2u64) { return Ok(false); }
    if scoped > 0 { return Err("current FILEMAP v2 cannot duplicate plans in scoped bindings"); }
    Ok(true)
}

/// Collection checks the checkout without admitting a new invocation.
pub(crate) struct InventoryMode {
    pub(crate) admit_entry: bool,
    pub(crate) verify_checkout: bool,
}

pub(crate) struct RequirementPlan {
    pub(crate) protocol: &'static str,
    pub(crate) id: &'static str,
    pub(crate) scope: Option<Scope>,
    pub(crate) mode: InventoryMode,
    pub(crate) missing: &'static str,
}

/// Neither query admits a check. Only collection binds a manifest and checks the checkout.
pub(crate) fn requirement_plan(manifest:Option<&str>) -> (plan:RequirementPlan)
    ensures !plan.mode.admit_entry, plan.mode.verify_checkout == manifest.is_some(),
        match manifest {
            None => plan.scope.is_none() && plan.protocol@ == "chrono-ci-judge/v1"@ &&
                plan.id@ == "scheduling-requirements"@ &&
                plan.missing@ == "scheduling requires registered units"@,
            Some(path) => (plan.scope matches Some(Scope::Collect {manifest:m}) && m@ == path@) &&
                plan.protocol@ == "chrono-ci-judge/v2"@ &&
                plan.id@ == "collection-requirements"@ &&
                plan.missing@ == "collection requires registered units"@,
        },
{
    let (scope,id,missing) = match manifest {
        Some(path) => (Some(Scope::Collect { manifest:path.to_string() }),
            "collection-requirements","collection requires registered units"),
        None => (None,"scheduling-requirements","scheduling requires registered units"),
    };
    let mode = InventoryMode { admit_entry:false, verify_checkout:scope.is_some() };
    RequirementPlan { protocol:selected_protocol(&scope,PROTOCOL), id, scope, mode, missing }
}

#[cfg_attr(not(verus_keep_ghost), derive(Serialize))]
pub(crate) struct ScopedRequirements<T,X,G> {
    pub(crate) required_units: Vec<String>,
    pub(crate) global_selected: T,
    #[cfg_attr(not(verus_keep_ghost), serde(skip_serializing_if = "Option::is_none"))]
    pub(crate) changed_paths: Option<T>,
    pub(crate) selection_explanation: X,
    pub(crate) git_facts: G,
}

/// Select before rechecking the same reader. A refusal must not produce a partial reply.
pub(crate) fn finish_requirements<T,X,R,G,S:FnOnce(&T)->Result<Vec<String>,String>,
    C:FnOnce(&R)->Result<(),String>,F:FnOnce(R)->Result<G,String>>(
    mode:InventoryMode, selected:T, paths:T, explanation:X, reader:R,
    select:S, recheck:C, finish:F,
) -> (out:Result<ScopedRequirements<T,X,G>,String>)
    requires select.requires((&selected,)),
        mode.verify_checkout && (exists|u:Vec<String>| select.ensures((&selected,),Ok(u)))
            ==> recheck.requires((&reader,)),
        (exists|u:Vec<String>| select.ensures((&selected,),Ok(u))) &&
            (!mode.verify_checkout || recheck.ensures((&reader,),Ok(()))) ==> finish.requires((reader,)),
    ensures match out {
        Ok(reply) => select.ensures((&selected,),Ok(reply.required_units)) &&
            (!mode.verify_checkout || recheck.ensures((&reader,),Ok(()))) &&
            finish.ensures((reader,),Ok(reply.git_facts)) &&
            reply.global_selected == selected && reply.selection_explanation == explanation &&
            reply.changed_paths == (if mode.verify_checkout { None } else { Some(paths) }),
        Err(e) => select.ensures((&selected,),Err(e)) ||
            (exists|u:Vec<String>| select.ensures((&selected,),Ok(u)) &&
                ((mode.verify_checkout && recheck.ensures((&reader,),Err(e))) ||
                ((!mode.verify_checkout || recheck.ensures((&reader,),Ok(()))) &&
                    finish.ensures((reader,),Err(e))))),
    },
{
    let required_units = select(&selected)?;
    assert(select.ensures((&selected,),Ok(required_units)));
    let changed_paths = if mode.verify_checkout {
        recheck(&reader)?;
        None
    } else { Some(paths) };
    let git_facts = finish(reader)?;
    Ok(ScopedRequirements { required_units, global_selected:selected, changed_paths,
        selection_explanation:explanation, git_facts })
}

#[cfg_attr(not(verus_keep_ghost), derive(Serialize))]
struct ScopedInvocation<R,C> {
    mode: &'static str,
    request: R,
    config: C,
    admit_entry: bool,
}

fn scoped_invocation<R,C>(mode:&InventoryMode, request:R, config:C) -> (out:ScopedInvocation<R,C>)
    ensures out.mode@ == "scoped-request"@, out.request == request,
        out.config == config, out.admit_entry == mode.admit_entry,
{
    ScopedInvocation { mode: "scoped-request", request, config, admit_entry: mode.admit_entry }
}

/// Serialize this decision directly as the mode field of ci-transition-v1.
#[cfg_attr(not(verus_keep_ghost), derive(Serialize), serde(rename_all = "lowercase"))]
enum TransitionMode<T> {
    Schedule,
    Execute { environment: T },
}

fn transition_mode<T>(input:&InventoryMode,environment:T) -> (mode:TransitionMode<T>)
    ensures mode == if input.verify_checkout {TransitionMode::Execute { environment }}
        else {TransitionMode::Schedule},
{
    if input.verify_checkout {TransitionMode::Execute { environment }}
    else {TransitionMode::Schedule}
}

/// A stored snapshot supplies both its declarations and its tree.
/// An unregistered base supplies only a tree. No baseline means no check.
#[verifier::prophetic]
pub(crate) open spec fn reservations<'a,T,K,C:FnOnce(Option<&'a T>,&'a K,&'a T)->Result<(),String>>(
    old:Option<(&'a T,&'a K)>,first:Option<&'a K>,new:&'a T,check:C,result:Result<(),String>)->bool {
    match (old,first) {
        (Some((snapshot,tree)),_)=>check.ensures((Some(snapshot),tree,new),result),
        (None,Some(tree))=>check.ensures((None,tree,new),result),
        (None,None)=>result==Ok(()),
    }
}

#[verifier::prophetic]
pub(crate) open spec fn assigned<'a,T,A:Fn(&'a T)->Result<(),String>>(
    previous:Option<&'a T>,candidate:&'a T,assign:A,result:Result<(),String>)->bool {
    match previous {
        None => assign.ensures((candidate,),result),
        Some(old) => (result.is_err() && assign.ensures((old,),result))
            || (assign.ensures((old,),Ok(())) && assign.ensures((candidate,),result)),
    }
}

/// Keep the first refusal. Only successful checks authorize impact for
/// this pair of snapshots and the original repair set.
pub(crate) fn inventory_impact<'a,T,K,P,U,
    C:FnOnce(Option<&'a T>,&'a K,&'a T)->Result<(),String>,
    A:Fn(&'a T)->Result<(),String>,
    I:FnOnce(Option<&'a T>,&'a T,&'a P)->Result<U,String>>(
    old:Option<(&'a T,&'a K)>,first:Option<&'a K>,new:&'a T,repairs:&'a P,
    check:C,assign:A,impact:I)->(out:Result<U,String>)
    requires match (old,first) {
            (Some((s,t)),_)=>check.requires((Some(s),t,new)),
            (None,Some(t))=>check.requires((None,t,new)),
            _=>true,
        },
        reservations(old,first,new,check,Ok(())) ==> (
            (old matches Some((s,_)) ==> assign.requires((s,))) &&
            ((old.is_none() || (old matches Some((s,_)) && assign.ensures((s,),Ok(()))))
                ==> assign.requires((new,)))),
        ({
            let previous=match old {Some((s,_))=>Some(s),None=>None};
            reservations(old,first,new,check,Ok(())) && assigned(previous,new,assign,Ok(()))
                ==> impact.requires((previous,new,repairs))
        }),
    ensures ({
        let previous=match old {Some((s,_))=>Some(s),None=>None};
        (out matches Err(e) && reservations(old,first,new,check,Err(e))) ||
        (reservations(old,first,new,check,Ok(())) && (
            (out matches Err(e) && assigned(previous,new,assign,Err(e))) ||
            (assigned(previous,new,assign,Ok(())) && impact.ensures((previous,new,repairs),out))))
    }),
{
    let previous=if let Some((snapshot,tree))=old {
        check(Some(snapshot),tree,new)?;
        Some(snapshot)
    } else {
        if let Some(tree)=first {check(None,tree,new)?;}
        None
    };
    assign_endpoints(previous,new,assign)?;
    impact(previous,new,repairs)
}

/// The candidate may be checked only after any historical assignment succeeded.
fn assign_endpoints<'a,T,F:Fn(&'a T)->Result<(),String>>(
    previous:Option<&'a T>,candidate:&'a T,assign:F) -> (out:Result<(),String>)
    requires previous matches Some(old) ==> assign.requires((old,)),
        (previous.is_none() || (previous matches Some(old) && assign.ensures((old,),Ok(()))))
            ==> assign.requires((candidate,)),
    ensures assigned(previous,candidate,assign,out),
{
    if let Some(old) = previous {assign(old)?;}
    assign(candidate)
}

pub fn retirement_binding(same_keys: bool) -> (admitted: Result<(), &'static str>)
    ensures admitted == if same_keys { Ok(()) }
        else { Err("E_PLAN_BINDING: registration returned different retired tests") },
{
    if same_keys { Ok(()) } else { Err("E_PLAN_BINDING: registration returned different retired tests") }
}

type Retirement<T> = (String, Option<String>, T);

spec fn retirement_keys<'a,T>(rows:Seq<Retirement<T>>) -> Seq<&'a String> {
    rows.map_values(|row:Retirement<T>| &row.0)
}

spec fn after_retirements<T>(before:Set<Seq<char>>, rows:Seq<Retirement<T>>) -> Set<Seq<char>>
    decreases rows.len(),
{
    if rows.len()==0 { before } else {
        let remaining=after_retirements(before,rows.drop_last()).remove(rows.last().0@);
        match rows.last().1 { None=>remaining, Some(next)=>remaining.insert(next@) }
    }
}

/// Check every key before changing the selection. Keep each original context
/// even when several tests share one replacement.
/// Admit tools, reusable versions and the conversion together with the matching rows.
fn retire_tests<T,D,U>(selected:&mut std::collections::BTreeSet<String>, expected:&[&String],
    rows:Vec<Retirement<T>>,tools:D,reused:U,conversion:D) -> (out:Result<(D,U,D,Vec<Retirement<T>>),&'static str>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(selected)),
    ensures vstd::std_specs::btree::btree_set_inv(final(selected)),
        if aligned(retirement_keys(rows@),expected@) {
            out == Ok((tools,reused,conversion,rows)) && final(selected).deep_view() == after_retirements(old(selected).deep_view(),rows@)
        } else {
            out == Err("E_PLAN_BINDING: registration returned different retired tests")
                && *final(selected) == *old(selected)
        },
{
    let mut keys=Vec::with_capacity(rows.len());
    for i in 0..rows.len()
        invariant keys@ == retirement_keys(rows@).take(i as int),
    {
        keys.push(&rows[i].0);
        assert(keys@ =~= retirement_keys(rows@).take(i+1));
    }
    assert(keys@ =~= retirement_keys(rows@));
    retirement_binding(same_paths(&keys,expected))?;
    for i in 0..rows.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(selected),
            selected.deep_view() == after_retirements(old(selected).deep_view(),rows@.take(i as int)),
    {
        let row=&rows[i];
        let replacement=match &row.1 { None=>None, Some(next)=>Some(next.clone()) };
        apply_retirement(selected,&row.0,replacement);
        assert(rows@.take(i+1).drop_last() =~= rows@.take(i as int));
        assert(rows@.take(i+1).last() == rows@[i as int]);
    }
    assert(rows@.take(rows.len() as int) =~= rows@);
    Ok((tools,reused,conversion,rows))
}

/// One diagnostic per missing plan, in the order of the final selection.
fn blocked_plans<V>(selected:&[&String], plans:&std::collections::BTreeMap<String,V>)
    -> (out:Vec<String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(plans),
    ensures out.deep_view() == selected@.filter(|test:&String| !plan_exists(plans,test))
        .map_values(|test:&String| "affected binding removed: "@ + test@),
{
    let missing=missing_plans(selected,plans);
    let mut out=Vec::with_capacity(missing.len());
    let ghost reasons=missing@.map_values(|test:&String| "affected binding removed: "@ + test@);
    for i in 0..missing.len()
        invariant reasons==missing@.map_values(|test:&String| "affected binding removed: "@ + test@),
            out.deep_view()==reasons.take(i as int),
    {
        let mut reason="affected binding removed: ".to_string();
        reason.push_str(missing[i].as_str());
        assert(reason@ == reasons[i as int]);
        let ghost prior=out.deep_view();
        assert(reasons.take(i+1) =~= prior.push(reason@));
        out.push(reason);
        assert(out.deep_view() =~= prior.push(reason@));
        assert(out.deep_view() =~= reasons.take(i+1));
    }
    assert(out.deep_view() =~= reasons);
    out
}

/// Presence, even of an empty or null declaration, requires the query.
/// An absent declaration must leave the original graph alone.
fn configuration_edges<T,Q:FnOnce()->Result<Vec<T>,String>>(declaration:Option<&T>,read:Q)
    -> (out:Result<Option<Vec<T>>,String>)
    requires declaration.is_some() ==> read.requires(()),
    ensures if declaration.is_none() {out == Ok(None)}
        else {match out {
            Ok(Some(rows))=>read.ensures((),Ok(rows)),
            Err(e)=>read.ensures((),Err(e)),
            Ok(None)=>false,
        }},
{
    if declaration.is_none() {return Ok(None);}
    Ok(Some(read()?))
}

spec fn with_profile<T>(docs:Map<String,T>,profile:Option<(String,T)>,out:Map<String,T>) -> bool {
    match profile {
        Some((path,value))=>exists|key:String| key@ == path@ && out == docs.insert(key,value),
        None=>out == docs,
    }
}

/// Project documents take precedence over Git. The request profile overlays
/// the result only after the projects document was obtained successfully.
fn scoped_documents<T,F:FnOnce(&String)->Result<T,String>>(
    documents:&mut std::collections::BTreeMap<String,T>,projects:String,
    profile:Option<(String,T)>,read:F) -> (result:Result<(),String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(old(documents)),
        !plan_exists(old(documents),&projects) ==> read.requires((&projects,)),
    ensures vstd::std_specs::btree::btree_map_inv(final(documents)),
        match result {
            Err(e)=> !plan_exists(old(documents),&projects) && read.ensures((&projects,),Err(e))
                && final(documents)@ == old(documents)@,
            Ok(())=>if plan_exists(old(documents),&projects) {
                with_profile(old(documents)@,profile,final(documents)@)
            } else {
                exists|doc:T| #[trigger] read.ensures((&projects,),Ok(doc)) &&
                    with_profile(old(documents)@.insert(projects,doc),profile,final(documents)@)
            },
        },
{
    if !documents.contains_key(&projects) {
        let doc=read(&projects)?;
        documents.insert(projects,doc);
    }
    let ghost before=documents@;
    if let Some((path,value))=profile {documents.insert(path,value);}
    assert(with_profile(before,profile,documents@));
    Ok(())
}

/// Use the fixed endpoint's blob only for a tracked profile not already
/// supplied by registration or the scoped request. Preserve the first error.
fn load_profile<'a,T,V,F:FnOnce(&'a str)->Result<T,String>>(
    profile:Option<&'a str>,tree:&std::collections::BTreeMap<String,V>,
    values:&mut std::collections::BTreeMap<String,T>,read:F) -> (out:Result<(),String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(tree),
        vstd::std_specs::btree::btree_map_inv(old(values)),
        forall|p:&'a str| profile == Some(p) ==> read.requires((p,)),
    ensures vstd::std_specs::btree::btree_map_inv(final(values)),
        match profile {
            None=>out == Ok(()) && final(values)@ == old(values)@,
            Some(p)=>if (exists|k:String| #[trigger] tree@.contains_key(k) && k@ == p@) &&
                !(exists|k:String| #[trigger] old(values)@.contains_key(k) && k@ == p@) {
                match out {
                    Err(e)=>read.ensures((p,),Err(e)) && final(values)@ == old(values)@,
                    Ok(())=>exists|key:String,v:T| key@ == p@ && read.ensures((p,),Ok(v)) &&
                        final(values)@ == old(values)@.insert(key,v),
                }
            } else {out == Ok(()) && final(values)@ == old(values)@},
        },
{
    if let Some(p)=profile {
        let key=p.to_string();
        if tree.contains_key(&key) && !values.contains_key(&key) {
            let value=read(p)?;
            values.insert(key,value);
        }
    }
    Ok(())
}

fn append_edges<T>(edges:&mut Vec<T>,mut extra:Vec<T>)
    ensures final(edges)@ == old(edges)@ + extra@,
{
    edges.append(&mut extra);
}

type Selection = std::collections::BTreeSet<String>;

/// Traverse every selection in key order, for both evidence and final diagnostics.
fn selection_keys(tests:&Selection)->(out:Vec<&String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::std_specs::btree::btree_set_inv(tests),
    ensures out.len()==tests.len(),out@.unref().to_set()==tests@,
        vstd::std_specs::btree::increasing_seq(out@),
{
    let mut iter=tests.iter();
    let ghost keys=iter.remaining();
    let mut out=Vec::with_capacity(tests.len());
    while out.len()<tests.len()
        invariant out.len()<=keys.len()==tests.len(),keys.unref().to_set()==tests@,
            vstd::std_specs::btree::increasing_seq(keys),
            out@==keys.take(out.len() as int),iter.remaining()==keys.skip(out.len() as int),
        decreases tests.len()-out.len(),
    {
        out.push(iter.next().unwrap());
        assert(out@ =~= keys.take(out.len() as int));
        assert(iter.remaining() =~= keys.skip(out.len() as int));
    }
    assert(out@ =~= keys);
    out
}

/// Stop on a consumption error before checking v2 project pairs. Only
/// registration may retire or replace tests in the graph and evidence union.
pub(crate) fn register_selection<T,C:FnOnce(&Selection)->Result<(),String>,
    R:FnOnce(Selection)->Result<(Selection,T),String>>(
    version:Option<u64>,affected:&Selection,mut selected:Selection,consumption:Result<Selection,String>,
    check:C,register:R)->(out:Result<(Selection,T),String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(&selected),
        consumption matches Ok(required) ==> vstd::std_specs::btree::btree_set_inv(&required),
        consumption.is_ok() && version == Some(2u64) ==> check.requires((affected,)),
        forall|s:Selection| consumption.is_ok() && (version != Some(2u64) || check.ensures((affected,),Ok(()))) &&
            s.deep_view()==selected.deep_view().union(consumption.unwrap().deep_view()) &&
            vstd::std_specs::btree::btree_set_inv(&s) ==> #[trigger] register.requires((s,)),
    ensures match consumption {
        Err(e)=>out==Err(e),
        Ok(required)=>(version==Some(2u64) && (out matches Err(e) && check.ensures((affected,),Err(e)))) ||
            ((version!=Some(2u64) || check.ensures((affected,),Ok(()))) &&
                exists|s:Selection| s.deep_view()==selected.deep_view().union(required.deep_view()) &&
                    vstd::std_specs::btree::btree_set_inv(&s) && #[trigger] register.ensures((s,),out)),
    },
{
    let required=consumption?;
    let keys=selection_keys(&required);
    let ghost prior=selected.deep_view();
    include_nodes(&mut selected,&keys);
    assert forall|n:Seq<char>| #[trigger] selected.deep_view().contains(n) <==>
        prior.union(required.deep_view()).contains(n) by {
        if required.deep_view().contains(n) {
            let k=choose|k:String| required@.contains(k) && k@==n;
            let j=choose|j:int| 0<=j<keys.len() && keys@.unref()[j]==k;
            assert(*keys@[j]==k);
        } else if exists|i:int| 0<=i<keys.len() && (#[trigger] keys@[i])@==n {
            let i=choose|i:int| 0<=i<keys.len() && keys@[i]@==n;
            assert(keys@.unref()[i]==*keys@[i]);
            assert(required@.contains(*keys@[i]));
        }
    }
    assert(selected.deep_view() =~= prior.union(required.deep_view()));
    if version==Some(2) {check(affected)?;}
    let result=register(selected);
    assert(register.ensures((selected,),result));
    result
}

/// A missing replacement plan blocks routing even if all original tests had plans.
pub(crate) open spec fn selection_gaps<V>(tests:&Selection,plans:&RepairTable<V>,blocked:Seq<Seq<char>>)->bool {
    exists|keys:Seq<&String>| keys.len()==tests.len() && keys.unref().to_set()==tests@ &&
        #[trigger] vstd::std_specs::btree::increasing_seq(keys) &&
        blocked==keys.filter(|t:&String| !plan_exists(plans,t))
            .map_values(|t:&String| "affected binding removed: "@ + t@)
}

#[verifier::prophetic]
pub(crate) open spec fn routed<V,M,U,O:FnOnce(&Selection,&RepairTable<V>,&M)->Result<U,String>,
    S:FnOnce(&Selection,&M,U)->Result<(),String>>(
    tests:&Selection,plans:&RepairTable<V>,affected:&Selection,methods:&M,
    order:O,source:S,result:Result<(),String>)->bool {
    (result matches Err(e) && order.ensures((tests,plans,methods),Err(e))) ||
    exists|v:U| order.ensures((tests,plans,methods),Ok(v)) &&
        source.ensures((affected,methods,v),result)
}

/// Use the post-transition selection for both blocking and ordering. The
/// original affected nodes and this same method table go to source planning.
pub(crate) fn route_registered<T,V,M,U,F:FnOnce()->M,
    O:FnOnce(&Selection,&RepairTable<V>,&M)->Result<U,String>,
    S:FnOnce(&Selection,&M,U)->Result<(),String>>(
    registered:Result<(Selection,T),String>,plans:&RepairTable<V>,affected:&Selection,
    methods:F,order:O,source:S)->(out:Result<(Selection,T,Vec<String>,M),String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(plans),
        registered matches Ok((tests,_)) ==> vstd::std_specs::btree::btree_set_inv(&tests) &&
            methods.requires(()),
        forall|m:M,tests:Selection| registered.is_ok() && registered.unwrap().0==tests && methods.ensures((),m) &&
            selection_gaps(&tests,plans,Seq::empty()) ==> #[trigger] order.requires((&tests,plans,&m)),
        forall|m:M,v:U,tests:Selection| registered.is_ok() && registered.unwrap().0==tests && methods.ensures((),m) &&
            selection_gaps(&tests,plans,Seq::empty()) && #[trigger] order.ensures((&tests,plans,&m),Ok(v))
            ==> source.requires((affected,&m,v)),
    ensures match registered {
        Err(e)=>out==Err(e),
        Ok((tests,data))=> match out {
            Ok((selected,inputs,blocked,m))=>selected==tests && inputs==data &&
                selection_gaps(&tests,plans,blocked.deep_view()) && methods.ensures((),m) &&
                (blocked.len()==0 ==> routed(&tests,plans,affected,&m,order,source,Ok(()))),
            Err(e)=>selection_gaps(&tests,plans,Seq::empty()) &&
                exists|m:M| methods.ensures((),m) && routed(&tests,plans,affected,&m,order,source,Err(e)),
        },
    },
{
    let (tests,data)=registered?;
    let keys=selection_keys(&tests);
    let blocked=blocked_plans(&keys,plans);
    assert(selection_gaps(&tests,plans,blocked.deep_view()));
    let table=methods();
    assert(methods.ensures((),table));
    if blocked.len()==0 {assert(blocked.deep_view() =~= Seq::empty());}
    let result=validate_source_plan(&blocked,
        || -> (r:Result<U,String>)
            requires order.requires((&tests,plans,&table)),
            ensures order.ensures((&tests,plans,&table),r),
        {order(&tests,plans,&table)},
        |v:U| -> (r:Result<(),String>)
            requires source.requires((affected,&table,v)),
            ensures source.ensures((affected,&table,v),r),
        {source(affected,&table,v)});
    assert(blocked.len()==0 ==> routed(&tests,plans,affected,&table,order,source,result));
    result?;
    Ok((tests,data,blocked,table))
}

pub fn registry_versions(filemap: Option<u64>, projects: Option<u64>) -> (ok: bool)
    ensures ok == ((filemap == Some(1u64) || filemap == Some(2u64))
        && (projects == Some(1u64) || projects == Some(2u64))),
{
    matches!(filemap, Some(1) | Some(2)) && matches!(projects, Some(1) | Some(2))
}

pub fn tracked_allowed(defer: bool, present: bool) -> (ok: bool)
    ensures ok == (defer || present),
{
    defer || present
}

pub enum TrackedIssue { Missing, Artifact }

/// Deferring a historical inventory hole never permits tracking a declared artifact.
pub fn tracked_issue<F:FnOnce()->bool>(defer:bool, present:bool, artifact:F)
    -> (out:Option<TrackedIssue>)
    requires (defer || present) ==> artifact.requires(()),
    ensures if !defer && !present { out == Some(TrackedIssue::Missing) }
        else { (artifact.ensures((),true) && out == Some(TrackedIssue::Artifact))
            || (artifact.ensures((),false) && out == None) },
{
    if !tracked_allowed(defer,present) { return Some(TrackedIssue::Missing); }
    if artifact() { Some(TrackedIssue::Artifact) } else { None }
}

#[verifier::prophetic]
spec fn tracked_row<'a,T,F:Fn(&'a String)->bool>(path:&'a String,
    files:&std::collections::BTreeMap<String,T>,defer:bool,artifact:&F,issue:Option<TrackedIssue>)->bool {
    if !defer && !plan_exists(files,path) { issue == Some(TrackedIssue::Missing) }
    else { (artifact.ensures((path,),true) && issue == Some(TrackedIssue::Artifact))
        || (artifact.ensures((path,),false) && issue == None) }
}

/// The historical repair path defers absent rows only. Artifact collisions
/// still fail in the same path order at both endpoints.
fn inventory_conflict<'a,T,F:Fn(&'a String)->bool>(
    paths:&[&'a String],files:&std::collections::BTreeMap<String,T>,defer:bool,artifact:F)
    -> (out:Option<(&'a String,TrackedIssue)>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(files),
        forall|p:&'a String| artifact.requires((p,)),
    ensures match out {
        None=>forall|i:int| 0 <= i < paths.len() ==> tracked_row(paths@[i],files,defer,&artifact,None),
        Some((path,issue))=>exists|i:int| 0 <= i < paths.len() && path == paths@[i] &&
            tracked_row(path,files,defer,&artifact,Some(issue)) &&
            forall|j:int| 0 <= j < i ==> tracked_row(paths@[j],files,defer,&artifact,None),
    },
{
    for i in 0..paths.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(files),
            forall|p:&'a String| artifact.requires((p,)),
            forall|j:int| 0 <= j < i ==> tracked_row(paths@[j],files,defer,&artifact,None),
    {
        let path=paths[i];
        let is_artifact=|| -> (yes:bool) ensures artifact.ensures((path,),yes), {artifact(path)};
        let issue=tracked_issue(defer,files.contains_key(path),is_artifact);
        assert(tracked_row(path,files,defer,&artifact,issue));
        if let Some(error)=issue {return Some((path,error));}
    }
    None
}

type ReasonTable = std::collections::BTreeMap<String,std::collections::BTreeSet<String>>;
type Reasons = Map<Seq<char>,Set<Seq<char>>>;
type LimitsDelta = Option<(u64,u64,usize,usize,bool)>;
type PlanDelta = (String,bool,LimitsDelta);
type UnitDelta<'a> = (String,Vec<&'a String>);

pub open spec fn changed_reasons(same_ops:bool,bounds:LimitsDelta) -> Seq<Option<&'static str>> {
    let binding = if same_ops { None } else { Some("changed binding") };
    match bounds {
        None => seq![binding,None,None,None],
        Some((a,b,c,d,same)) => seq![binding,
            if a==b {None} else {Some("changed operation timeout")},
            if c==d {None} else {Some("changed operation output limit")},
            if same {None} else {Some("changed operation bounds")}],
    }
}

pub(crate) open spec fn plan_notes(prior:Reasons,test:Seq<char>,reasons:Seq<Option<&str>>) -> Reasons
    decreases reasons.len(),
{
    if reasons.len()==0 {prior} else {
        let prev=plan_notes(prior,test,reasons.drop_last());
        match reasons.last() {
            None=>prev,Some(reason)=>with_reason(prev,test,reason@),
        }
    }
}

fn note_plan(rows:&mut ReasonTable,test:&String,same_ops:bool,bounds:LimitsDelta)
    requires ready_reasons(old(rows)),
    ensures ready_reasons(final(rows)),
        final(rows).deep_view()==plan_notes(old(rows).deep_view(),test@,changed_reasons(same_ops,bounds)),
{
    let reasons=plan_change(same_ops,bounds);
    for i in 0..reasons.len()
        invariant ready_reasons(rows), reasons@==changed_reasons(same_ops,bounds),
            rows.deep_view()==plan_notes(old(rows).deep_view(),test@,reasons@.take(i as int)),
    {
        if let Some(reason)=reasons[i] {
            note_reason(rows,test,reason.to_string());
        }
        assert(reasons@.take(i+1).drop_last() =~= reasons@.take(i as int));
        assert(reasons@.take(i+1).last()==reasons@[i as int]);
    }
    assert(reasons@.take(reasons.len() as int) =~= reasons@);
}

pub(crate) open spec fn plan_reasons(prior:Reasons,plans:Seq<PlanDelta>) -> Reasons
    decreases plans.len(),
{
    if plans.len()==0 {prior} else {
        let row=plans.last();
        plan_notes(plan_reasons(prior,plans.drop_last()),row.0@,changed_reasons(row.1,row.2))
    }
}

fn note_plans(rows:&mut ReasonTable,plans:&[PlanDelta])
    requires ready_reasons(old(rows)),
    ensures ready_reasons(final(rows)),
        final(rows).deep_view()==plan_reasons(old(rows).deep_view(),plans@),
{
    for i in 0..plans.len()
        invariant ready_reasons(rows),
            rows.deep_view()==plan_reasons(old(rows).deep_view(),plans@.take(i as int)),
    {
        let row=&plans[i];
        note_plan(rows,&row.0,row.1,row.2);
        assert(plans@.take(i+1).drop_last() =~= plans@.take(i as int));
        assert(plans@.take(i+1).last()==plans@[i as int]);
    }
    assert(plans@.take(plans.len() as int) =~= plans@);
}

pub(crate) open spec fn assigned_reasons(prior:Reasons,units:Seq<UnitDelta>) -> Reasons
    decreases units.len(),
{
    if units.len()==0 {prior} else {
        let row=units.last();
        group_reasons(assigned_reasons(prior,units.drop_last()),row.1@,"changed unit assignment: "@+row.0@)
    }
}

fn note_assignments(rows:&mut ReasonTable,units:&[UnitDelta])
    requires ready_reasons(old(rows)),
    ensures ready_reasons(final(rows)),
        final(rows).deep_view()==assigned_reasons(old(rows).deep_view(),units@),
{
    for i in 0..units.len()
        invariant ready_reasons(rows),
            rows.deep_view()==assigned_reasons(old(rows).deep_view(),units@.take(i as int)),
    {
        let row=&units[i];
        let mut reason="changed unit assignment: ".to_string();
        reason.push_str(row.0.as_str());
        note_group(rows,&row.1,reason.as_str());
        assert(units@.take(i+1).drop_last() =~= units@.take(i as int));
        assert(units@.take(i+1).last()==units@[i as int]);
    }
    assert(units@.take(units.len() as int) =~= units@);
}

spec fn ready_reasons(rows:&ReasonTable) -> bool {
    vstd::laws_cmp::obeys_cmp::<String>() && vstd::laws_cmp::obeys_cmp_deep_eq::<String>() &&
    vstd::std_specs::btree::btree_map_inv(rows) &&
    forall|key:String| #[trigger] rows@.contains_key(key) ==>
        vstd::std_specs::btree::btree_set_inv(&rows@[key])
}

pub(crate) open spec fn with_reason(prior:Reasons,test:Seq<char>,reason:Seq<char>) -> Reasons {
    let before=if prior.contains_key(test) { prior[test] } else { Set::empty() };
    prior.insert(test,before.insert(reason))
}

fn note_reason(rows:&mut ReasonTable,test:&String,reason:String)
    requires ready_reasons(old(rows)),
    ensures ready_reasons(final(rows)),
        final(rows).deep_view()==with_reason(old(rows).deep_view(),test@,reason@),
{
    if let Some(current)=rows.get_mut(test) {
        current.insert(reason);
    } else {
        let mut current=std::collections::BTreeSet::new();
        assert(current.deep_view() =~= Set::empty());
        current.insert(reason);
        rows.insert(test.clone(),current);
    }
}

pub(crate) open spec fn group_reasons(prior:Reasons,tests:Seq<&String>,reason:Seq<char>)->Reasons
    decreases tests.len(),
{
    if tests.len()==0 {prior} else {
        with_reason(group_reasons(prior,tests.drop_last(),reason),tests.last()@,reason)
    }
}

fn note_group(rows:&mut ReasonTable,tests:&[&String],reason:&str)
    requires ready_reasons(old(rows)),
    ensures ready_reasons(final(rows)),
        final(rows).deep_view()==group_reasons(old(rows).deep_view(),tests@,reason@),
{
    for i in 0..tests.len()
        invariant ready_reasons(rows),
            rows.deep_view()==group_reasons(old(rows).deep_view(),tests@.take(i as int),reason@),
    {
        note_reason(rows,tests[i],reason.to_string());
        assert(tests@.take(i+1).drop_last() =~= tests@.take(i as int));
        assert(tests@.take(i+1).last()==tests@[i as int]);
    }
    assert(tests@.take(tests.len() as int) =~= tests@);
}

/// A rejected scheduling reply must not contribute even its valid prefix.
/// Only project unit assignments once every returned name is registered.
fn note_changes<'a,T,F:FnOnce()->Vec<UnitDelta<'a>>>(
    rows:&mut ReasonTable,plans:&[PlanDelta],tests:&[&String],
    before:&RepairTable<T>,after:&RepairTable<T>,assignments:F,
) -> (out:Result<(),&'static str>)
    requires ready_reasons(old(rows)),vstd::std_specs::btree::btree_map_inv(before),
        vstd::std_specs::btree::btree_map_inv(after),assignments.requires(()),
    ensures ready_reasons(final(rows)),
        if forall|i:int| 0<=i<tests.len() ==>
            plan_exists(before,tests@[i]) || plan_exists(after,tests@[i]) {
            out==Ok(()) && exists|units:Vec<UnitDelta<'a>>| #[trigger] assignments.ensures((),units)
                && final(rows).deep_view()==assigned_reasons(
                    group_reasons(plan_reasons(old(rows).deep_view(),plans@),tests@,
                        "changed execution scheduling declaration"@),units@)
        } else {
            out==Err("E_PLAN_BINDING: scheduling returned an unregistered test") &&
            *final(rows)==*old(rows)
        },
{
    check_scheduled(tests,before,after)?;
    note_plans(rows,plans);
    note_group(rows,tests,"changed execution scheduling declaration");
    let units=assignments();
    assert(assignments.ensures((),units));
    note_assignments(rows,&units);
    Ok(())
}

/// A scheduling reply may include retired tests, but cannot introduce a
/// test unknown at both endpoints. No scheduling reason is used on failure.
fn check_scheduled<T>(tests:&[&String],before:&std::collections::BTreeMap<String,T>,
    after:&std::collections::BTreeMap<String,T>) -> (out:Result<(),&'static str>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(before),vstd::std_specs::btree::btree_map_inv(after),
    ensures out == if forall|i:int| 0 <= i < tests.len() ==>
        plan_exists(before,tests@[i]) || plan_exists(after,tests@[i]) {Ok(())}
        else {Err("E_PLAN_BINDING: scheduling returned an unregistered test")},
{
    for i in 0..tests.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(before),vstd::std_specs::btree::btree_map_inv(after),
            forall|j:int| 0 <= j < i ==> plan_exists(before,tests@[j]) || plan_exists(after,tests@[j]),
    {
        if !registered_test(before.contains_key(tests[i]),after.contains_key(tests[i])) {
            return Err("E_PLAN_BINDING: scheduling returned an unregistered test");
        }
    }
    Ok(())
}

pub fn registered_test(before: bool, after: bool) -> (valid: bool)
    ensures valid == (before || after),
{
    before || after
}

pub fn plan_change(same_ops: bool, bounds: LimitsDelta)
    -> (reasons: [Option<&'static str>; 4])
    ensures reasons@ == changed_reasons(same_ops,bounds),
{
    let binding = if same_ops { None } else { Some("changed binding") };
    let Some((a,b,c,d,same)) = bounds else { return [binding, None, None, None]; };
    [binding, if a == b { None } else { Some("changed operation timeout") },
        if c == d { None } else { Some("changed operation output limit") },
        if same { None } else { Some("changed operation bounds") }]
}

pub fn seed_target(kind: &str) -> (seed: bool)
    ensures seed == (kind@ != "test-execution"@),
{
    kind != "test-execution"
}

/// A changed execution binding selects through its source, never by seeding the test itself.
pub fn seed_edge(seeds:&mut std::collections::BTreeSet<String>, kind:&str, from:&String, to:&String)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(seeds)),
    ensures vstd::std_specs::btree::btree_set_inv(final(seeds)),
        final(seeds).deep_view() == if kind@ == "test-execution"@ {
            old(seeds).deep_view().insert(from@)
        } else { old(seeds).deep_view().insert(from@).insert(to@) },
{
    seeds.insert(from.clone());
    if seed_target(kind) { seeds.insert(to.clone()); }
}

/// Lexicographic identity in the original wire order (from, kind, to).
/// Use the deep view of the three strings for both insertion and lookup.
type EdgeKey = (String,String,String);
#[cfg(verus_keep_ghost)]
type EdgeText = (Seq<char>,Seq<char>,Seq<char>);

spec fn changed_edge_node(rows:Seq<&EdgeKey>,other:Set<EdgeText>,n:Seq<char>)->bool {
    exists|i:int| 0 <= i < rows.len() && !other.contains(rows[i].deep_view()) &&
        (rows[i].0@ == n || (rows[i].1@ != "test-execution"@ && rows[i].2@ == n))
}

fn seed_unmatched(seeds:&mut std::collections::BTreeSet<String>,rows:&[&EdgeKey],
    other:&std::collections::BTreeSet<EdgeKey>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::laws_cmp::obeys_cmp::<EdgeKey>(),vstd::laws_cmp::obeys_cmp_deep_eq::<EdgeKey>(),vstd::std_specs::btree::btree_set_inv(other),
        vstd::std_specs::btree::btree_set_inv(old(seeds)),
    ensures vstd::std_specs::btree::btree_set_inv(final(seeds)),
        forall|n:Seq<char>| #[trigger] final(seeds).deep_view().contains(n) <==>
            old(seeds).deep_view().contains(n) || changed_edge_node(rows@,other.deep_view(),n),
{
    for i in 0..rows.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::laws_cmp::obeys_cmp::<EdgeKey>(),vstd::laws_cmp::obeys_cmp_deep_eq::<EdgeKey>(),vstd::std_specs::btree::btree_set_inv(other),
            vstd::std_specs::btree::btree_set_inv(seeds),
            forall|n:Seq<char>| #[trigger] seeds.deep_view().contains(n) <==>
                old(seeds).deep_view().contains(n) ||
                exists|j:int| 0 <= j < i && !other.deep_view().contains(rows@[j].deep_view()) &&
                    (rows@[j].0@ == n || (rows@[j].1@ != "test-execution"@ && rows@[j].2@ == n)),
    {
        let edge=rows[i];
        if !other.contains(edge) { seed_edge(seeds,edge.1.as_str(),&edge.0,&edge.2); }
    }
}

/// Both directed differences use the opposite endpoint's complete edge identity.
fn seed_edge_changes(seeds:&mut std::collections::BTreeSet<String>,
    before:&std::collections::BTreeSet<EdgeKey>,after:&std::collections::BTreeSet<EdgeKey>,
    left:&[&EdgeKey],right:&[&EdgeKey])
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::laws_cmp::obeys_cmp::<EdgeKey>(),vstd::laws_cmp::obeys_cmp_deep_eq::<EdgeKey>(),vstd::std_specs::btree::btree_set_inv(before),
        vstd::std_specs::btree::btree_set_inv(after),vstd::std_specs::btree::btree_set_inv(old(seeds)),
    ensures vstd::std_specs::btree::btree_set_inv(final(seeds)),
        forall|n:Seq<char>| #[trigger] final(seeds).deep_view().contains(n) <==>
            old(seeds).deep_view().contains(n) || changed_edge_node(left@,after.deep_view(),n)
                || changed_edge_node(right@,before.deep_view(),n),
{
    seed_unmatched(seeds,left,after);
    seed_unmatched(seeds,right,before);
}

/// Preserve all prior selections, including graph results that have no additional cause.
pub fn include_nodes(selected:&mut std::collections::BTreeSet<String>, additions:&[&String])
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(selected)),
    ensures vstd::std_specs::btree::btree_set_inv(final(selected)),
        forall|node:Seq<char>| #[trigger] final(selected).deep_view().contains(node) <==>
            old(selected).deep_view().contains(node) ||
            exists|i:int| 0 <= i < additions.len() && additions@[i]@ == node,
{
    let mut i = 0usize;
    while i < additions.len()
        invariant i <= additions.len(),
            vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(selected),
            forall|node:Seq<char>| #[trigger] selected.deep_view().contains(node) <==>
                old(selected).deep_view().contains(node) ||
                exists|j:int| 0 <= j < i && additions@[j]@ == node,
        decreases additions.len() - i,
    {
        selected.insert(additions[i].clone());
        i += 1;
    }
}

/// Project changes use both endpoints. Selected tests use the candidate's ownership map.
pub fn carry_owners(affected:&mut std::collections::BTreeSet<String>, keys:&[&String],
    owners:&std::collections::BTreeMap<String,String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(affected)), vstd::std_specs::btree::btree_map_inv(owners),
    ensures vstd::std_specs::btree::btree_set_inv(final(affected)),
        forall|node:Seq<char>| #[trigger] final(affected).deep_view().contains(node) <==>
            old(affected).deep_view().contains(node) ||
            exists|i:int| 0 <= i < keys.len() && owners.deep_view().contains_pair(keys@[i]@,node),
{
    let mut i = 0usize;
    while i < keys.len()
        invariant i <= keys.len(),
            vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(affected), vstd::std_specs::btree::btree_map_inv(owners),
            forall|node:Seq<char>| #[trigger] affected.deep_view().contains(node) <==>
                old(affected).deep_view().contains(node) ||
                exists|j:int| 0 <= j < i && owners.deep_view().contains_pair(keys@[j]@,node),
        decreases keys.len() - i,
    {
        if let Some(owner) = owners.get(keys[i]) { affected.insert(owner.clone()); }
        i += 1;
    }
}

/// Only an initial inventory adds every project. Selected tests always
/// contribute their candidate owners to the graph's reached nodes.
fn selected_owners<'a,T,F:FnOnce()->Vec<&'a String>>(
    affected:&mut std::collections::BTreeSet<String>,previous:Option<&T>,all:F,
    tests:&[&String],owners:&std::collections::BTreeMap<String,String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(affected)),vstd::std_specs::btree::btree_map_inv(owners),
        previous.is_none() ==> all.requires(()),
    ensures vstd::std_specs::btree::btree_set_inv(final(affected)),
        if previous.is_some() {
            forall|n:Seq<char>| #[trigger] final(affected).deep_view().contains(n) <==>
                old(affected).deep_view().contains(n) ||
                exists|i:int| 0 <= i < tests.len() && owners.deep_view().contains_pair(tests@[i]@,n)
        } else {
            exists|rows:Vec<&String>| all.ensures((),rows) &&
                forall|n:Seq<char>| #[trigger] final(affected).deep_view().contains(n) <==>
                    old(affected).deep_view().contains(n) ||
                    (exists|i:int| 0 <= i < rows.len() && rows@[i]@ == n) ||
                    (exists|i:int| 0 <= i < tests.len() && owners.deep_view().contains_pair(tests@[i]@,n))
        },
{
    if previous.is_none() {include_nodes(affected,&all());}
    carry_owners(affected,tests,owners);
}

/// Re-read all owner nodes only on schema adoption. Otherwise seed each
/// changed project with the names by which either endpoint knows it.
fn seed_projects<'a,F:FnOnce()->Vec<&'a String>,G:FnOnce()->Vec<&'a String>>(
    seeds:&mut std::collections::BTreeSet<String>, before:Option<u64>, after:Option<u64>,
    keys:&[&String], old_names:&std::collections::BTreeMap<String,String>,
    new_names:&std::collections::BTreeMap<String,String>, all_old:F, all_new:G)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(seeds)),
        vstd::std_specs::btree::btree_map_inv(old_names),vstd::std_specs::btree::btree_map_inv(new_names),
        before != after ==> all_old.requires(()) && all_new.requires(()),
    ensures vstd::std_specs::btree::btree_set_inv(final(seeds)),
        if before != after {
            exists|a:Vec<&String>,b:Vec<&String>| all_old.ensures((),a) && all_new.ensures((),b) &&
                forall|n:Seq<char>| #[trigger] final(seeds).deep_view().contains(n) <==>
                    old(seeds).deep_view().contains(n) ||
                    (exists|i:int| 0 <= i < a.len() && a@[i]@ == n) ||
                    (exists|i:int| 0 <= i < b.len() && b@[i]@ == n)
        } else {
            forall|n:Seq<char>| #[trigger] final(seeds).deep_view().contains(n) <==>
                old(seeds).deep_view().contains(n) ||
                (exists|i:int| 0 <= i < keys.len() && old_names.deep_view().contains_pair(keys@[i]@,n)) ||
                (exists|i:int| 0 <= i < keys.len() && new_names.deep_view().contains_pair(keys@[i]@,n))
        },
{
    if before != after {
        let a = all_old();
        let b = all_new();
        include_nodes(seeds,&a);
        include_nodes(seeds,&b);
    } else {
        carry_owners(seeds,keys,old_names);
        carry_owners(seeds,keys,new_names);
    }
}

type TestOps<'a> = (&'a String,&'a Vec<String>);

spec fn consumes(row:TestOps, op:Seq<char>) -> bool {
    exists|i:int| 0 <= i < row.1.len() && (#[trigger] row.1@[i])@ == op
}

fn consumes_operation(row:TestOps, op:&str) -> (yes:bool)
    ensures yes == consumes(row,op@),
{
    for i in 0..row.1.len()
        invariant forall|j:int| 0 <= j < i ==> (#[trigger] row.1@[j])@ != op@,
    {
        if row.1[i].as_str() == op { return true; }
    }
    false
}

spec fn consumers<'a>(rows:Seq<TestOps<'a>>,op:Seq<char>) -> Seq<&'a String> {
    rows.filter(|row:TestOps| consumes(row,op)).map_values(|row:TestOps| row.0)
}

fn append_consumers<'a>(out:&mut Vec<&'a String>, op:&str, rows:&[TestOps<'a>])
    ensures final(out)@ == old(out)@ + consumers(rows@,op@),
{
    let ghost uses = |row:TestOps| consumes(row,op@);
    for i in 0..rows.len()
        invariant uses == (|row:TestOps| consumes(row,op@)),
            out@ == old(out)@ + consumers(rows@.take(i as int),op@),
    {
        let row=rows[i];
        proof {
            assert(rows@.take(i+1) =~= rows@.take(i as int).push(row));
            rows@.take(i as int).lemma_filter_push(row,uses);
        }
        if consumes_operation(row,op) { out.push(row.0); }
        assert(out@ =~= old(out)@ + consumers(rows@.take(i+1),op@));
    }
    assert(rows@.take(rows.len() as int) =~= rows@);
}

/// Both endpoints contribute, including consumers that lost their binding.
fn operation_delta<'a>(seeds:&mut std::collections::BTreeSet<String>,op:&str,
    owners:[Option<&String>;2],before:&[TestOps<'a>],after:&[TestOps<'a>])
    -> (tests:Vec<&'a String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(seeds)),
    ensures vstd::std_specs::btree::btree_set_inv(final(seeds)),
        tests@ == consumers(before@,op@) + consumers(after@,op@),
        forall|n:Seq<char>| #[trigger] final(seeds).deep_view().contains(n) <==>
            old(seeds).deep_view().contains(n) ||
            (owners@[0] matches Some(a) && a@ == n) || (owners@[1] matches Some(b) && b@ == n),
{
    if let Some(a)=owners[0] { seeds.insert(a.clone()); }
    if let Some(b)=owners[1] { seeds.insert(b.clone()); }
    let mut tests=Vec::new();
    append_consumers(&mut tests,op,before);
    append_consumers(&mut tests,op,after);
    assert(tests@ =~= consumers(before@,op@) + consumers(after@,op@));
    tests
}

type Ownership<'a,T> = (&'a OperationTable<T>,&'a std::collections::BTreeMap<String,String>);
type OperationHit<'a> = (&'a str,Vec<&'a String>);

// read_operations registers each project's node before adding its actions.
spec fn indexed<T>(endpoint:Ownership<T>) -> bool {
    vstd::std_specs::btree::btree_map_inv(endpoint.0) &&
    vstd::std_specs::btree::btree_map_inv(endpoint.1) &&
    forall|k:String| #[trigger] endpoint.0@.contains_key(k) ==>
        plan_exists(endpoint.1,&endpoint.0@[k].0)
}

spec fn contributes<T>(endpoint:Ownership<T>, op:&String, node:Seq<char>) -> bool {
    exists|k:String| #[trigger] endpoint.0@.contains_key(k) && k@ == op@ &&
        endpoint.1.deep_view().contains_pair(endpoint.0@[k].0@,node)
}

fn operation_owner<'a,T>(endpoint:Ownership<'a,T>,op:&String) -> (owner:Option<&'a String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        indexed(endpoint),
    ensures forall|n:Seq<char>| #[trigger] contributes(endpoint,op,n) <==>
        (owner matches Some(v) && v@ == n),
{
    match endpoint.0.get(op) {
        Some(row)=>Some(endpoint.1.get(&row.0).unwrap()),
        None=>None,
    }
}

/// Keep the endpoint tables lazy, but visit every changed operation, including
/// operations that have an owner and no remaining test binding.
fn operation_deltas<'a,T,F:FnOnce()->(Vec<TestOps<'a>>,Vec<TestOps<'a>>)>(
    seeds:&mut std::collections::BTreeSet<String>,rows:&[&'a String],
    before:Ownership<T>,after:Ownership<T>,bindings:F)
    -> (out:Vec<OperationHit<'a>>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(seeds)),
        indexed(before),indexed(after),rows.len() != 0 ==> bindings.requires(()),
    ensures vstd::std_specs::btree::btree_set_inv(final(seeds)),
        out.len() == rows.len(),
        forall|n:Seq<char>| #[trigger] final(seeds).deep_view().contains(n) <==>
            old(seeds).deep_view().contains(n) ||
            exists|j:int| 0 <= j < rows.len() &&
                (contributes(before,rows@[j],n) || contributes(after,rows@[j],n)),
        rows.len() > 0 ==> exists|a:Vec<TestOps>,b:Vec<TestOps>| #[trigger] bindings.ensures((),(a,b)) &&
            forall|j:int| 0 <= j < rows.len() ==>
                out@[j].0@ == rows@[j]@ &&
                out@[j].1@ == consumers(a@,rows@[j]@) + consumers(b@,rows@[j]@),
{
    let mut out=Vec::new();
    if rows.len() == 0 {return out;}
    let (a,b)=bindings();
    for i in 0..rows.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(seeds),
            indexed(before),indexed(after),out.len() == i,
            forall|n:Seq<char>| #[trigger] seeds.deep_view().contains(n) <==>
                old(seeds).deep_view().contains(n) ||
                exists|j:int| 0 <= j < i &&
                    (contributes(before,rows@[j],n) || contributes(after,rows@[j],n)),
            forall|j:int| 0 <= j < i ==>
                out@[j].0@ == rows@[j]@ &&
                out@[j].1@ == consumers(a@,rows@[j]@) + consumers(b@,rows@[j]@),
    {
        let owners=[operation_owner(before,rows[i]),operation_owner(after,rows[i])];
        let op=rows[i].as_str();
        let tests=operation_delta(seeds,op,owners,&a,&b);
        out.push((op,tests));
    }
    assert(bindings.ensures((),(a,b)));
    out
}

fn operation_reason(op:&str) -> (reason:String)
    ensures reason@ == "changed operation: "@ + op@,
{
    let mut reason="changed operation: ".to_string();
    reason.push_str(op);
    reason
}

type Variable<'a> = (&'a String,&'a str);
type Environment = std::collections::BTreeMap<String,String>;

/// Apply only successful OS observations. Absence never erases a literal.
pub(crate) open spec fn inherited_map(base:Map<Seq<char>,Seq<char>>,keys:Seq<&String>,seen:Seq<Option<String>>)
    -> Map<Seq<char>,Seq<char>>
    decreases seen.len(),
{
    if seen.len()==0 {base} else {
        let prior=inherited_map(base,keys,seen.drop_last());
        match seen.last() {
            None=>prior,
            Some(value)=>prior.insert(keys[seen.len()-1]@,value@),
        }
    }
}

fn local_environment<'a,F:Fn(&'a String)->Option<String>>(keys:&'a Tools,env:&mut Environment,read:F)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(old(env)),vstd::std_specs::btree::btree_set_inv(keys),
        forall|key:&'a String| keys@.contains(*key) ==> read.requires((key,)),
    ensures vstd::std_specs::btree::btree_map_inv(final(env)),
        exists|names:Seq<&'a String>,seen:Seq<Option<String>>|
            names.unref().to_set()==keys@ && names.len()==keys.len() && seen.len()==names.len() &&
            vstd::std_specs::btree::increasing_seq(names) &&
            (forall|j:int| 0<=j<names.len() ==> #[trigger] read.ensures((names[j],),seen[j])) &&
            final(env).deep_view()== (#[trigger] inherited_map(old(env).deep_view(),names,seen)),
{
    let mut iter=keys.iter();
    let ghost names=iter.remaining();
    let ghost mut seen:Seq<Option<String>>=Seq::empty();
    let mut i=0;
    while i<keys.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(env),
            names.unref().to_set()==keys@,i<=names.len()==keys.len(),iter.remaining()==names.skip(i as int),
            vstd::std_specs::btree::increasing_seq(names),
            forall|key:&'a String| keys@.contains(*key) ==> read.requires((key,)),
            seen.len()==i,forall|j:int| 0<=j<i ==> #[trigger] read.ensures((names[j],),seen[j]),
            env.deep_view()==inherited_map(old(env).deep_view(),names,seen),
        decreases keys.len()-i,
    {
        let key=iter.next().unwrap();
        assert(key==names[i as int]);
        assert(names.unref()[i as int]==*key);
        assert(keys@.contains(*key));
        let value=read(key);
        proof {
            let old_seen=seen;
            seen=seen.push(value);
            assert(seen.drop_last() =~= old_seen);
            assert(seen.last()==value);
            assert(read.ensures((names[i as int],),seen[i as int]));
        }
        if let Some(text)=value {
            env.insert(key.clone(),text);
        }
        i+=1;
        assert(iter.remaining() =~= names.skip(i as int));
    }
}

spec fn overlay(base:Map<Seq<char>,Seq<char>>,rows:Seq<Variable>) -> Map<Seq<char>,Seq<char>>
    decreases rows.len(),
{
    if rows.len() == 0 { base }
    else { overlay(base,rows.drop_last()).insert(rows.last().0@,rows.last().1@) }
}

fn write_layer(env:&mut Environment,literals:&mut Environment,rows:&[Variable])
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(old(env)),vstd::std_specs::btree::btree_map_inv(old(literals)),
    ensures vstd::std_specs::btree::btree_map_inv(final(env)),vstd::std_specs::btree::btree_map_inv(final(literals)),
        final(env).deep_view() == overlay(old(env).deep_view(),rows@),
        final(literals).deep_view() == overlay(old(literals).deep_view(),rows@),
{
    for i in 0..rows.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(env),vstd::std_specs::btree::btree_map_inv(literals),
            env.deep_view() == overlay(old(env).deep_view(),rows@.take(i as int)),
            literals.deep_view() == overlay(old(literals).deep_view(),rows@.take(i as int)),
    {
        let (key,value)=rows[i];
        env.insert(key.clone(),value.to_string());
        literals.insert(key.clone(),value.to_string());
        assert(rows@.take(i+1).drop_last() =~= rows@.take(i as int));
        assert(rows@.take(i+1).last() == rows@[i as int]);
    }
    assert(rows@.take(rows.len() as int) =~= rows@);
}

/// Inherited inputs remain execution-only. Both maps apply registered values
/// first, then the local policy, so collection checks the actual final literals.
fn effective_environment(env:&mut Environment,literals:&mut Environment,registered:&[Variable],local:&[Variable])
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(old(env)),vstd::std_specs::btree::btree_map_inv(old(literals)),
        old(literals).deep_view() == Map::empty(),
    ensures final(env).deep_view() == overlay(overlay(old(env).deep_view(),registered@),local@),
        final(literals).deep_view() == overlay(overlay(Map::empty(),registered@),local@),
{
    write_layer(env,literals,registered);
    write_layer(env,literals,local);
}

/// The request flag and the evidence mode must describe the same query.
fn query_closure<T,F:FnOnce(bool)->Result<T,String>>(policy:Option<&str>,read:F)
    -> (out:Result<(bool,T),String>)
    requires read.requires((policy matches Some(s) && s@ == "reachable-graph/v1"@,)),
    ensures ({
        let reachable=policy matches Some(s) && s@ == "reachable-graph/v1"@;
        match out {
            Err(e)=>read.ensures((reachable,),Err(e)),
            Ok((flag,reply))=>flag == reachable && read.ensures((reachable,),Ok(reply)),
        }
    }),
{
    let reachable=matches!(policy,Some(s) if s == "reachable-graph/v1");
    let reply=read(reachable)?;
    Ok((reachable,reply))
}

pub fn closure_record<T,F:FnOnce()->T>(replay:bool, full:Option<T>, reachable:F)
    -> (out:Result<T,&'static str>)
    requires replay ==> reachable.requires(()),
    ensures if replay { out matches Ok(record) && reachable.ensures((),record) }
        else { out == match full { Some(value) => Ok(value), None => Err("missing full graph closure") } },
{
    if replay { return Ok(reachable()); }
    match full { Some(v) => Ok(v), None => Err("missing full graph closure") }
}

#[cfg_attr(not(verus_keep_ghost), derive(Serialize))]
struct ForwardRegistration<'a> {
    base: Option<&'a str>,
    original_unregistered_files: &'a std::collections::BTreeSet<String>,
    inventory_only: bool,
    candidate_inventory_complete: bool,
}

#[cfg_attr(not(verus_keep_ghost), derive(Serialize))]
struct SelectionRecord<'a,T> {
    closure: T,
    #[cfg_attr(not(verus_keep_ghost), serde(skip_serializing_if = "Option::is_none"))]
    representation: Option<&'static str>,
    #[cfg_attr(not(verus_keep_ghost), serde(skip_serializing_if = "Option::is_none"))]
    forward_file_registration: Option<ForwardRegistration<'a>>,
}

/// Keep the replay tag coupled to the selected evidence. Only a completed
/// nonempty inventory repair carries the old paths and base.
fn selection_record<'a,T,F:FnOnce()->T>(replay:bool, full:Option<T>, reachable:F,
    base:Option<&'a str>, repaired:&'a std::collections::BTreeSet<String>)
    -> (out:Result<SelectionRecord<'a,T>,&'static str>)
    requires replay ==> reachable.requires(()),
        vstd::std_specs::btree::btree_set_inv(repaired),
    ensures match out {
        Err(e) => !replay && full.is_none() && e@ == "missing full graph closure"@,
        Ok(record) => (if replay {
            reachable.ensures((),record.closure) && record.representation == Some("reachable-graph/v1")
        } else { full == Some(record.closure) && record.representation.is_none() })
        && record.forward_file_registration == if repaired@.len() == 0 { None }
            else { Some(ForwardRegistration { base, original_unregistered_files: repaired,
                inventory_only: true, candidate_inventory_complete: true }) },
    },
{
    let closure = closure_record(replay, full, reachable)?;
    let representation = if replay { Some("reachable-graph/v1") } else { None };
    let forward_file_registration = if repaired.is_empty() { None } else {
        Some(ForwardRegistration { base, original_unregistered_files: repaired,
            inventory_only: true, candidate_inventory_complete: true })
    };
    Ok(SelectionRecord { closure, representation, forward_file_registration })
}

pub fn require_facts(configured: bool, bound: bool) -> (verify: Result<bool,&'static str>)
    ensures verify == if configured && !bound { Err("scoped v2 requires a bound full-v3 facts_config") }
        else { Ok(configured) },
{
    if configured && !bound { Err("scoped v2 requires a bound full-v3 facts_config") }
    else { Ok(configured) }
}

/// Keep the candidate, sealed profile and optional checkout in their admission order.
pub fn admit_candidate<C:FnOnce()->Result<(),String>,O:FnOnce()->Result<(),String>,
    P:FnOnce()->Result<bool,String>,W:FnOnce()->Result<(),String>>(
    configured:bool, bound:bool, config:C, oid:O, profile:P, check:bool, checkout:W,
) -> (out:Result<(),String>)
    requires configured && bound ==> config.requires(()),
        (!configured || (bound && config.ensures((),Ok(())))) ==> oid.requires(()),
        (!configured || (bound && config.ensures((),Ok(())))) && oid.ensures((),Ok(())) ==> profile.requires(()),
        (!configured || (bound && config.ensures((),Ok(())))) && oid.ensures((),Ok(())) &&
            profile.ensures((),Ok(true)) && check ==> checkout.requires(()),
    ensures if configured && !bound {
        out matches Err(e) && e@ == "scoped v2 requires a bound full-v3 facts_config"@
    } else {
        (configured && out.is_err() && config.ensures((),out)) ||
        ((!configured || config.ensures((),Ok(()))) &&
            ((out.is_err() && oid.ensures((),out)) ||
            (oid.ensures((),Ok(())) && (
                (out matches Err(e) && profile.ensures((),Err(e))) ||
                (profile.ensures((),Ok(false)) && (out matches Err(e) && e@ == "config does not match candidate/request"@)) ||
                (profile.ensures((),Ok(true)) && if check { checkout.ensures((),out) } else { out == Ok(()) })
            ))))
    },
{
    match require_facts(configured,bound) {
        Err(e) => return Err(e.to_string()),
        Ok(true) => config()?,
        Ok(false) => {},
    }
    oid()?;
    if !profile()? { return Err("config does not match candidate/request".to_string()); }
    if check { checkout()?; }
    Ok(())
}

enum History { Stored, Adopt, First }

/// A registered path at either configured location prevents first adoption.
/// A stored profile always wins, including when no adoption base was supplied.
fn base_history(tree:&InventoryTree,profile:&String,config:Option<&String>,facts:Option<&String>,
    filemap:&String,projects:&String,declared:Option<&str>,base:&str)
    -> (history:Result<History,&'static str>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(tree),
    ensures history == if plan_exists(tree,profile) {Ok(History::Stored)}
        else if !(declared matches Some(oid) && oid@ == base@) {
            Err("base profile absent; explicit exact adoption_base required")
        } else if plan_exists(tree,filemap) || plan_exists(tree,projects) ||
            (config matches Some(c) && plan_exists(tree,c)) ||
            (facts matches Some(f) && plan_exists(tree,f)) {Ok(History::Adopt)}
        else {Ok(History::First)},
{
    if tree.contains_key(profile) {return Ok(History::Stored);}
    if !adopted_base_matches(declared,base) {
        return Err("base profile absent; explicit exact adoption_base required");
    }
    let registered=match config {Some(path)=>tree.contains_key(path),None=>false} ||
        match facts {Some(path)=>tree.contains_key(path),None=>false} ||
        tree.contains_key(filemap) || tree.contains_key(projects);
    if first_registration(false,registered,declared,base) {Ok(History::First)}
    else {Ok(History::Adopt)}
}

fn tracked_inputs(tree:&InventoryTree,inputs:&[String])->(out:Vec<String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(tree),
    ensures out.deep_view() == inputs@.filter(|p:String| plan_exists(tree,&p)).map_values(|p:String|p@),
{
    let mut out:Vec<String>=Vec::new();
    let ghost keep=|p:String| plan_exists(tree,&p);
    for i in 0..inputs.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(tree),
            keep == (|p:String| plan_exists(tree,&p)),
            out.deep_view() == inputs@.take(i as int).filter(keep).map_values(|p:String|p@),
    {
        let path=&inputs[i];
        proof {
            assert(inputs@.take(i+1) =~= inputs@.take(i as int).push(*path));
            inputs@.take(i as int).lemma_filter_push(*path,keep);
        }
        if tree.contains_key(path) {
            let ghost prior=out.deep_view();
            out.push(path.clone());
            assert(keep(*path));
            assert(out.deep_view() =~= prior.push(path@));
            assert(inputs@.take(i+1).filter(keep).map_values(|p:String|p@) =~= prior.push(path@));
        }
        assert(out.deep_view() =~= inputs@.take(i+1).filter(keep).map_values(|p:String|p@));
    }
    assert(inputs@.take(inputs.len() as int) =~= inputs@);
    out
}

/// A Git base without a registered snapshot is not a transition endpoint.
/// Keep the commit and the very same snapshot paired for all three consumers.
fn registered_endpoint<'a,T>(base:Option<&'a str>,old_snapshot:Option<&'a T>)
    -> (previous:Option<(&'a str,&'a T)>)
    ensures previous == match (base,old_snapshot) {
        (Some(oid),Some(snapshot))=>Some((oid,snapshot)),
        _=>None,
    },
{
    match (base,old_snapshot) {
        (Some(oid),Some(snapshot))=>Some((oid,snapshot)),
        _=>None,
    }
}

/// Bind the prefix witness to the whole ordered table, including its tail.
pub(crate) open spec fn gap<X,V>(source:&RepairTable<X>,known:&RepairTable<V>,out:Option<&String>)->bool {
    exists|keys:Seq<&String>| #[trigger] vstd::std_specs::btree::increasing_seq(keys) &&
        keys.len()==source.len() && keys.unref().to_set()==source@.dom() && match out {
            None=>forall|j:int| 0 <= j < keys.len() ==> plan_exists(known,keys[j]),
            Some(p)=>exists|i:int| 0 <= i < keys.len() && keys[i] == p &&
                !plan_exists(known,p) && forall|j:int| 0 <= j < i ==> plan_exists(known,keys[j]),
        }
}

fn first_absent<'a,X,V>(source:&'a RepairTable<X>,known:&RepairTable<V>)
    -> (out:Option<&'a String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(source),vstd::std_specs::btree::btree_map_inv(known),
    ensures gap(source,known,out),
{
    let paths=repair_keys(source);
    for i in 0..paths.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(known),
            paths.len()==source.len(),paths@.unref().to_set()==source@.dom(),
            vstd::std_specs::btree::increasing_seq(paths@),
            forall|j:int| 0 <= j < i ==> plan_exists(known,paths@[j]),
    {
        if !known.contains_key(paths[i]) {return Some(paths[i]);}
    }
    None
}

/// Impact selects tests over the whole first inventory. Report only its
/// Git delta, and only after both tables passed the adoption checks.
pub(crate) fn adoption_paths<'a,X,V,P,D:FnOnce(&'a RepairTable<X>,&'a RepairTable<X>)->P>(
    first:Option<&'a RepairTable<X>>,tree:&'a RepairTable<X>,files:&'a RepairTable<V>,impact:P,delta:D)
    -> (out:Result<(P,Option<(usize,usize)>),AdoptionIssue<&'a String>>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(tree),vstd::std_specs::btree::btree_map_inv(files),
        first matches Some(base) ==> vstd::std_specs::btree::btree_map_inv(base) &&
            ((gap(base,tree,None) && gap(tree,files,None)) ==> delta.requires((base,tree))),
    ensures match first {
        None=>out==Ok((impact,None)),
        Some(base)=>match out {
            Err(AdoptionIssue::Removed(path))=>gap(base,tree,Some(path)),
            Err(AdoptionIssue::Missing(path))=>gap(base,tree,None) && gap(tree,files,Some(path)),
            Ok((paths,counts))=>gap(base,tree,None) && gap(tree,files,None) &&
                counts==Some((base.len(),tree.len())) && delta.ensures((base,tree),paths),
        },
    },
{
    let Some(base)=first else {return Ok((impact,None));};
    let removed=first_absent(base,tree);
    let issue=adoption_issue(removed,|| -> (missing:Option<&String>)
        ensures gap(tree,files,missing), {first_absent(tree,files)});
    if let Some(error)=issue {return Err(error);}
    Ok((delta(base,tree),Some((base.len(),tree.len()))))
}

pub enum AdoptionIssue<T> { Removed(T), Missing(T) }

pub fn adoption_issue<T,F: FnOnce() -> Option<T>>(removed: Option<T>, missing: F)
    -> (issue: Option<AdoptionIssue<T>>)
    requires removed.is_none() ==> missing.requires(()),
    ensures match issue {
        Some(AdoptionIssue::Removed(path)) => removed == Some(path),
        Some(AdoptionIssue::Missing(path)) => removed.is_none() && missing.ensures((), Some(path)),
        None => removed.is_none() && missing.ensures((), None),
    },
{
    if let Some(path) = removed { return Some(AdoptionIssue::Removed(path)); }
    match missing() { Some(path) => Some(AdoptionIssue::Missing(path)), None => None }
}

pub fn endpoint_change<'a,T, F: FnOnce(&'a T, &'a T) -> bool>(before: Option<&'a T>, after: Option<&'a T>, same: F)
    -> (changed: bool)
    requires match (before,after) { (Some(a),Some(b)) => same.requires((a,b)), _ => true },
    ensures match (before,after) {
        (None,None) => !changed, (Some(a),Some(b)) => same.ensures((a,b), !changed), _ => changed,
    },
{
    match (before,after) { (None,None) => false, (Some(a),Some(b)) => !same(a,b), _ => true }
}

type ObservedKey<'a> = (&'a String,bool);

pub(crate) open spec fn selected_rows<'a>(rows:Seq<ObservedKey<'a>>) -> Seq<&'a String> {
    rows.filter(|row:ObservedKey| row.1).map_values(|row:ObservedKey| row.0)
}

fn append_selected<'a>(out:&mut Vec<&'a String>,rows:&[ObservedKey<'a>])
    ensures final(out)@ == old(out)@ + selected_rows(rows@),
{
    let ghost keep=|row:ObservedKey| row.1;
    for i in 0..rows.len()
        invariant keep == (|row:ObservedKey| row.1),
            out@ == old(out)@ + selected_rows(rows@.take(i as int)),
    {
        let row=rows[i];
        proof {
            assert(rows@.take(i+1) =~= rows@.take(i as int).push(row));
            rows@.take(i as int).lemma_filter_push(row,keep);
        }
        if row.1 {out.push(row.0);}
        assert(out@ =~= old(out)@ + selected_rows(rows@.take(i+1)));
    }
    assert(rows@.take(rows.len() as int) =~= rows@);
}

/// Preserve additions and removals. Deduplication belongs to the receiving set.
pub(crate) fn selected_keys<'a>(before:&[ObservedKey<'a>],after:&[ObservedKey<'a>])
    -> (out:Vec<&'a String>)
    ensures out@ == selected_rows(before@) + selected_rows(after@),
{
    let mut out=Vec::new();
    append_selected(&mut out,before);
    append_selected(&mut out,after);
    out
}

spec fn file_node(paths:Seq<&String>,name:Seq<char>)->bool {
    exists|i:int| 0 <= i < paths.len() && name == "file:"@ + (#[trigger] paths[i])@
}

fn add_file_seeds(seeds:&mut std::collections::BTreeSet<String>,paths:&[&String])
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(seeds)),
    ensures vstd::std_specs::btree::btree_set_inv(final(seeds)),
        forall|n:Seq<char>| #[trigger] final(seeds).deep_view().contains(n) <==>
            old(seeds).deep_view().contains(n) || file_node(paths@,n),
{
    for i in 0..paths.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(seeds),
            forall|n:Seq<char>| #[trigger] seeds.deep_view().contains(n) <==>
                old(seeds).deep_view().contains(n) ||
                exists|j:int| 0 <= j < i && n == "file:"@ + (#[trigger] paths@[j])@,
    {
        seeds.insert(file_seed(paths[i].as_str()));
    }
}

fn file_seed_union(git:&[&String],rows:&[&String])->(seeds:std::collections::BTreeSet<String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
    ensures forall|n:Seq<char>| #[trigger] seeds.deep_view().contains(n) <==>
        file_node(git@,n) || file_node(rows@,n),
{
    let mut seeds=std::collections::BTreeSet::new();
    assert(seeds.deep_view() =~= Set::empty());
    add_file_seeds(&mut seeds,git);
    add_file_seeds(&mut seeds,rows);
    seeds
}

pub fn file_seed(path: &str) -> (seed: String)
    ensures seed@ == "file:"@ + path@,
{
    let mut seed = "file:".to_string();
    seed.push_str(path);
    seed
}

type RepairTable<T> = std::collections::BTreeMap<String,T>;
type RepairPaths = std::collections::BTreeSet<String>;

enum RowIssue<'a> { Field(String), Duplicate(&'a str) }

spec fn row_table<'a,T>(rows:Seq<T>,keys:Seq<String>) -> Map<String,&'a T>
    recommends keys.len() <= rows.len(),
    decreases keys.len(),
{
    if keys.len()==0 {Map::empty()}
    else {row_table(rows,keys.drop_last()).insert(keys.last(),&rows[keys.len()-1])}
}

#[verifier::prophetic]
spec fn rows_admitted<'a,T:'a,P:Fn(&'a T)->Result<&'a str,String>>(
    rows:Seq<T>,paths:Seq<String>,path:P)->bool
    decreases paths.len(),
{
    if paths.len()==0 {true} else {
        let i=paths.len()-1;
        paths.len()<=rows.len() && rows_admitted(rows,paths.drop_last(),path) &&
            (exists|p:&'a str| #[trigger] path.ensures((&rows[i],),Ok(p)) && p@==paths.last()@) &&
            forall|j:int| 0<=j<i ==> (#[trigger] paths[j])@ != paths.last()@
    }
}

/// Both document forms index the same rows in declaration order. Borrow
/// the JSON values and stop at the first missing field or repeated path.
fn repair_index<'a,T,P:Fn(&'a T)->Result<&'a str,String>>(rows:&'a [T],path:P)
    -> (out:Result<RepairTable<&'a T>,RowIssue<'a>>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        forall|row:&'a T| path.requires((row,)),
    ensures exists|keys:Seq<String>| #[trigger] rows_admitted(rows@,keys,path) &&
        match out {
            Ok(table)=>keys.len()==rows.len() && table@==row_table(rows@,keys),
            Err(issue)=>keys.len()<rows.len() && match issue {
                RowIssue::Field(e)=>path.ensures((&rows@[keys.len() as int],),Err(e)),
                RowIssue::Duplicate(p)=>path.ensures((&rows@[keys.len() as int],),Ok(p)) &&
                    exists|j:int| 0<=j<keys.len() && (#[trigger] keys[j])@==p@,
            },
        },
{
    let mut table=RepairTable::new();
    let ghost mut keys:Seq<String>=Seq::empty();
    assert(rows_admitted(rows@,keys,path));
    for i in 0..rows.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(&table),
            forall|row:&'a T| path.requires((row,)),
            keys.len()==i,rows_admitted(rows@,keys,path),table@==row_table(rows@,keys),
            forall|k:String| #[trigger] table@.contains_key(k) <==>
                exists|j:int| 0<=j<i && (#[trigger] keys[j])==k,
    {
        let row=&rows[i];
        let p=match path(row) {
            Ok(p)=>p,Err(e)=>return Err(RowIssue::Field(e)),
        };
        let name=p.to_string();
        let ghost prior=table;
        if !first_declaration(&mut table,name,row) {
            proof {
                let k=choose|k:String| prior@.contains_key(k) && k@==name@;
                let j=choose|j:int| 0<=j<i && keys[j]==k;
                assert(keys[j]@==p@);
            }
            return Err(RowIssue::Duplicate(p));
        }
        proof {
            assert forall|j:int| 0<=j<i implies (#[trigger] keys[j])@ != p@ by {
                assert(prior@.contains_key(keys[j]));
            }
            let previous=keys;
            keys=keys.push(name);
            assert(keys.drop_last() =~= previous);
            assert(keys.last()==name);
            assert(path.ensures((&rows@[keys.len()-1],),Ok(p)));
            assert forall|j:int| 0<=j<keys.len()-1 implies
                (#[trigger] keys[j])@ != keys.last()@ by {
                assert(previous[j]==keys[j]);
            }
            assert(rows_admitted(rows@,keys,path));
        }
    }
    Ok(table)
}

/// Only a filemap.*.json leaf in the root's own directory can change
/// without matching the root path. The two delimiters may overlap.
fn repair_sibling(same_parent:bool,leaf:Option<&str>)->(ok:bool)
    ensures ok == (same_parent && (leaf matches Some(name) &&
        edge_namespace(name.spec_bytes(),b"filemap."@) &&
        name.spec_bytes().len()>=5 &&
        name.spec_bytes().skip(name.spec_bytes().len()-5) == b".json"@)),
{
    if !same_parent {return false;}
    let Some(name)=leaf else {return false;};
    let bytes=name.as_bytes();
    if !has_namespace(bytes,b"filemap.") {return false;}
    let end=bytes.len();
    let suffix=b".json";
    let offset=end-5;
    for i in 0..5
        invariant end==bytes.len(),end>=5,offset==end-5,
            leaf==Some(name),bytes@==name.spec_bytes(),suffix@==b".json"@,
            forall|j:int| 0<=j<i ==> bytes@[offset+j]==suffix@[j],
    {
        if bytes[offset+i]!=suffix[i] {
            assert(bytes@.skip(offset as int)[i as int]==bytes@[offset+i]);
            assert(bytes@.skip(offset as int)!=suffix@);
            return false;
        }
    }
    assert(bytes@.skip(offset as int) =~= suffix@);
    true
}

fn repair_keys<T>(table:&RepairTable<T>)->(out:Vec<&String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::std_specs::btree::btree_map_inv(table),
    ensures out.len()==table.len(),out@.unref().to_set()==table@.dom(),
        vstd::std_specs::btree::increasing_seq(out@),
{
    let mut iter=table.keys();
    let ghost keys=iter.remaining();
    let mut out=Vec::with_capacity(table.len());
    while out.len()<table.len()
        invariant out.len()<=keys.len()==table.len(),keys.unref().to_set()==table@.dom(),
            vstd::std_specs::btree::increasing_seq(keys),
            out@==keys.take(out.len() as int),iter.remaining()==keys.skip(out.len() as int),
        decreases table.len()-out.len(),
    {
        let key=iter.next().unwrap();
        out.push(key);
        assert(out@ =~= keys.take(out.len() as int));
        assert(iter.remaining() =~= keys.skip(out.len() as int));
    }
    assert(out@ =~= keys);
    out
}

/// The root projection always has a files array. In a raw shard only
/// omission may stand for an empty array. A present null is malformed.
fn raw_file_rows<T>(object:bool,field:Option<Result<Vec<T>,()>>)
    -> (out:Result<Vec<T>,&'static str>)
    ensures if !object {out==Err("expected FILEMAP document")}
        else {match field {
            None=>out matches Ok(rows) && rows.len()==0,
            Some(Err(_))=>out==Err("expected FILEMAP files array"),
            Some(Ok(rows))=>out==Ok(rows),
        }},
{
    if !object {return Err("expected FILEMAP document");}
    match field {
        None=>Ok(Vec::new()),
        Some(Err(_))=>Err("expected FILEMAP files array"),
        Some(Ok(rows))=>Ok(rows),
    }
}

/// missing_plans filters the ordered tree keys. The first remaining path
/// supplies the diagnostic. Only a complete repair may expose the set.
fn admit_gaps<'a,F:FnOnce(&'a String)->Result<(),String>>(absent:&[&'a String],validate:F)
    -> (out:Result<RepairPaths,String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        absent.len()>0 ==> validate.requires((absent@[0],)),
    ensures match out {
        Err(e)=>absent.len()>0 && validate.ensures((absent@[0],),Err(e)),
        Ok(paths)=>vstd::std_specs::btree::btree_set_inv(&paths) &&
            (absent.len()==0 || validate.ensures((absent@[0],),Ok(()))) &&
            forall|name:Seq<char>| #[trigger] paths.deep_view().contains(name) <==>
                exists|j:int| 0<=j<absent.len() && (#[trigger] absent@[j])@==name,
    },
{
    if absent.len()>0 {validate(absent[0])?;}
    let mut paths=RepairPaths::new();
    for i in 0..absent.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(&paths),
            absent.len()==0 || validate.ensures((absent@[0],),Ok(())),
            forall|name:Seq<char>| #[trigger] paths.deep_view().contains(name) <==>
                exists|j:int| 0<=j<i && (#[trigger] absent@[j])@==name,
    {
        paths.insert(absent[i].clone());
    }
    Ok(paths)
}

enum RepairFailure<'a> { Check(String), Declarations(&'a str,RepairPaths) }

type RepairSide<'a,S> = (&'a InventoryTree,&'a S);

spec fn document_changed(before:&InventoryTree,after:&InventoryTree,k:&String)->bool {
    before.deep_view().contains_key(k@) &&
        !after.deep_view().contains_pair(k@,before.deep_view()[k@])
}

spec fn repair_list(before:&InventoryTree,after:&InventoryTree,keys:Seq<&String>,docs:Seq<String>)->bool {
    keys.unref().to_set()==before@.dom() && vstd::std_specs::btree::increasing_seq(keys) &&
        docs.map_values(|p:String|p@)==keys.filter(|p:&String|document_changed(before,after,p))
            .map_values(|p:&String|p@)
}

/// check_repair has already rejected additions and removals. Scan the
/// historical keys once in order, looking up both mode and OID at each end.
fn repair_documents(before:&InventoryTree,after:&InventoryTree)->(out:Vec<String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(before),vstd::std_specs::btree::btree_map_inv(after),
    ensures exists|keys:Seq<&String>| #[trigger] repair_list(before,after,keys,out@),
{
    let keys=repair_keys(before);
    let ghost keep=|p:&String| document_changed(before,after,p);
    let mut out:Vec<String>=Vec::new();
    for i in 0..keys.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(before),vstd::std_specs::btree::btree_map_inv(after),
            keep==(|p:&String|document_changed(before,after,p)),
            out@.map_values(|p:String|p@)==keys@.take(i as int).filter(keep).map_values(|p:&String|p@),
    {
        let key=keys[i];
        let different=match (before.get(key),after.get(key)) {
            (Some((m,x)),Some((n,y)))=>m.as_str()!=n.as_str() || x.as_str()!=y.as_str(),
            (Some(_),None)=>true,
            _=>false,
        };
        proof {
            assert(different==keep(key));
            assert(keys@.take(i+1) =~= keys@.take(i as int).push(key));
            keys@.take(i as int).lemma_filter_push(key,keep);
        }
        if different {
            let ghost prior=out@.map_values(|p:String|p@);
            out.push(key.clone());
            assert(out@.map_values(|p:String|p@) =~= prior.push(key@));
            assert(keys@.take(i+1).filter(keep).map_values(|p:&String|p@) =~= prior.push(key@));
        }
        assert(out@.map_values(|p:String|p@) =~= keys@.take(i+1).filter(keep).map_values(|p:&String|p@));
    }
    assert(keys@.take(keys.len() as int) =~= keys@);
    assert(repair_list(before,after,keys@,out@));
    out
}

/// Keep projection, change detection and raw reads tied to the same pair
/// of endpoints. With no omissions there is no raw document inspection.
fn resolve_repair<'a,S,P:FnOnce(RepairSide<'a,S>,RepairSide<'a,S>,&'a str)->Result<RepairPaths,String>,
    C:FnOnce(&'a S,&'a S,&'a str,&RepairPaths,&[String])->Result<bool,String>>(
    target:Option<(RepairSide<'a,S>,&'a str)>,candidate:RepairSide<'a,S>,project:P,check:C)
    -> (out:Result<RepairPaths,RepairFailure<'a>>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(candidate.0),
        forall|s:RepairSide<'a,S>,b:&'a str| target==Some((s,b)) ==>
            project.requires((s,candidate,b)) && vstd::std_specs::btree::btree_map_inv(s.0),
        forall|s:RepairSide<'a,S>,b:&'a str,p:RepairPaths| target==Some((s,b)) &&
            #[trigger] project.ensures((s,candidate,b),Ok(p)) ==> vstd::std_specs::btree::btree_set_inv(&p),
        forall|s:RepairSide<'a,S>,b:&'a str,p:&RepairPaths,d:&[String]| target==Some((s,b)) ==>
            check.requires((s.1,candidate.1,b,p,d)),
    ensures match target {
        None=>(out matches Ok(paths) && paths@.len()==0),
        Some((s,b))=>(out matches Err(RepairFailure::Check(e)) && project.ensures((s,candidate,b),Err(e))) ||
            exists|paths:RepairPaths| #[trigger] project.ensures((s,candidate,b),Ok(paths)) &&
            if paths@.len()==0 {out==Ok(paths)} else {
                exists|keys:Seq<&String>,slice:&[String]| #[trigger] repair_list(s.0,candidate.0,keys,slice@) && match out {
                    Ok(result)=>result==paths && check.ensures((s.1,candidate.1,b,&paths,slice),Ok(true)),
                    Err(RepairFailure::Declarations(oid,gaps))=>oid==b && gaps==paths &&
                        check.ensures((s.1,candidate.1,b,&paths,slice),Ok(false)),
                    Err(RepairFailure::Check(e))=>check.ensures((s.1,candidate.1,b,&paths,slice),Err(e)),
                }
            },
    },
{
    let Some((s,b))=target else {return Ok(RepairPaths::new());};
    let paths=match project(s,candidate,b) {
        Ok(values)=>values,Err(e)=>return Err(RepairFailure::Check(e)),
    };
    if paths.is_empty() {return Ok(paths);}
    let docs=repair_documents(s.0,candidate.0);
    match check(s.1,candidate.1,b,&paths,&docs) {
        Ok(true)=>Ok(paths),
        Ok(false)=>Err(RepairFailure::Declarations(b,paths)),
        Err(e)=>Err(RepairFailure::Check(e)),
    }
}

/// read_file_rows already rejects duplicate and absent registered paths.
/// Only an incomplete historical inventory enters the repair checks.
fn repair_target<'a,'b,T>(old:Option<(&'a T,usize,usize)>,base:Option<&'b str>)
    -> (target:Result<Option<(&'a T,&'b str)>,&'static str>)
    ensures target == match old {
        Some((snapshot,files,tracked)) if files != tracked => match base {
            None=>Err("missing previous commit"),
            Some(previous)=>Ok(Some((snapshot,previous))),
        },
        _=>Ok(None),
    },
{
    if let Some((snapshot,files,tracked))=old {
        if files!=tracked {
            return match base {
                Some(previous)=>Ok(Some((snapshot,previous))),
                None=>Err("missing previous commit"),
            };
        }
    }
    Ok(None)
}

spec fn aligned(left:Seq<&String>,right:Seq<&String>) -> bool {
    left.len()==right.len() && forall|i:int| 0 <= i < left.len() ==> left[i]@ == right[i]@
}

fn same_paths(left:&[&String],right:&[&String]) -> (equal:bool)
    ensures equal == aligned(left@,right@),
{
    if left.len()!=right.len() {return false;}
    for i in 0..left.len()
        invariant left.len()==right.len(),
            forall|j:int| 0 <= j < i ==> left@[j]@ == right@[j]@,
    {
        if left[i].as_str()!=right[i].as_str() {return false;}
    }
    true
}

#[verifier::prophetic]
spec fn valid_prefix<'a,F:Fn(&'a String)->bool>(paths:Seq<&'a String>,end:int,valid:F) -> bool {
    forall|i:int| 0 <= i < end ==> valid.ensures((paths[i],),true)
}

fn first_invalid_path<'a,F:Fn(&'a String)->bool>(paths:&[&'a String],valid:F) -> (bad:Option<String>)
    requires forall|i:int| 0 <= i < paths.len() ==> valid.requires((paths@[i],)),
    ensures match bad {
        None=>valid_prefix(paths@,paths.len() as int,valid),
        Some(p)=>exists|i:int| 0 <= i < paths.len() && paths@[i]@ == p@ &&
            valid.ensures((paths@[i],),false) && valid_prefix(paths@,i,valid),
    },
{
    for i in 0..paths.len()
        invariant forall|k:int| 0 <= k < paths.len() ==> valid.requires((paths@[k],)),
            valid_prefix(paths@,i as int,valid),
    {
        if !valid(paths[i]) {return Some(paths[i].clone());}
    }
    None
}

fn first_extra(added:&[&String],missing:&std::collections::BTreeSet<String>) -> (bad:Option<String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(missing),
    ensures match bad {
        None=>forall|i:int| 0 <= i < added.len() ==> missing.deep_view().contains(added@[i]@),
        Some(p)=>exists|i:int| 0 <= i < added.len() && added@[i]@ == p@ &&
            !missing.deep_view().contains(p@) &&
            forall|j:int| 0 <= j < i ==> missing.deep_view().contains(added@[j]@),
    },
{
    for i in 0..added.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(missing),
            forall|j:int| 0 <= j < i ==> missing.deep_view().contains(added@[j]@),
    {
        if !missing.contains(added[i]) {return Some(added[i].clone());}
    }
    None
}

/// On the projected inventory tree equality precedes any indexed candidate
/// read. Metadata is last here, but first on the individual raw documents.
fn check_repair<'a,F:Fn(&'a String)->bool,R:Fn(&'a String)->bool,
    P:FnOnce()->bool,C:FnOnce()->bool,M:FnOnce()->bool>(
    paths:&[&'a String],candidate:&[&String],missing:&[&'a String],allowed:F,regular:R,
    preserved:P,complete:C,metadata:M) -> (out:Result<(),&'static str>)
    requires
        aligned(paths@,candidate@) ==> forall|i:int| 0 <= i < paths.len() ==> allowed.requires((paths@[i],)),
        forall|i:int| 0 <= i < missing.len() ==> regular.requires((missing@[i],)),
        preserved.requires(()),complete.requires(()),metadata.requires(()),
    ensures if !aligned(paths@,candidate@) {out == Err("tracked path set changed")} else {
        ((exists|i:int| 0 <= i < paths.len() && allowed.ensures((paths@[i],),false)
            && valid_prefix(paths@,i,allowed)) && out == Err("non-FILEMAP bytes or file mode changed")) ||
        (valid_prefix(paths@,paths.len() as int,allowed) && (
            ((exists|i:int| 0 <= i < missing.len() && regular.ensures((missing@[i],),false)
                && valid_prefix(missing@,i,regular)) && out == Err("missing historical file is not a regular blob")) ||
            (valid_prefix(missing@,missing.len() as int,regular) && (
                (preserved.ensures((),false) && out == Err("existing file row changed or was removed")) ||
                (preserved.ensures((),true) && (
                    (complete.ensures((),false) && out == Err("candidate does not cover exactly the missing file rows")) ||
                    (complete.ensures((),true) && (
                        (metadata.ensures((),false) && out == Err("non-file FILEMAP declaration changed")) ||
                        (metadata.ensures((),true) && out == Ok(()))
                    ))
                ))
            ))
        ))
    },
{
    if !same_paths(paths,candidate) {return Err("tracked path set changed");}
    if first_invalid_path(paths,allowed).is_some() {return Err("non-FILEMAP bytes or file mode changed");}
    repair_rows(first_invalid_path(missing,regular).is_none(),preserved)?;
    if !complete() {return Err("candidate does not cover exactly the missing file rows");}
    if !metadata() {return Err("non-file FILEMAP declaration changed");}
    Ok(())
}

pub enum RowConflict { Metadata, Existing(String), Extra(String) }

pub fn registration_conflict<A: FnOnce() -> Option<String>, B: FnOnce() -> Option<String>>(
    same_metadata: bool, changed: A, extra: B) -> (error: Option<RowConflict>)
    requires same_metadata ==> changed.requires(()),
        same_metadata && changed.ensures((), None) ==> extra.requires(()),
    ensures match error {
        Some(RowConflict::Metadata) => !same_metadata,
        Some(RowConflict::Existing(path)) => same_metadata && changed.ensures((), Some(path)),
        Some(RowConflict::Extra(path)) => same_metadata && changed.ensures((), None) && extra.ensures((), Some(path)),
        None => same_metadata && changed.ensures((), None) && extra.ensures((), None),
    },
{
    if !same_metadata { return Some(RowConflict::Metadata); }
    if let Some(path) = changed() { return Some(RowConflict::Existing(path)); }
    if let Some(path) = extra() { return Some(RowConflict::Extra(path)); }
    None
}

pub enum CheckoutError<T> { Index(T), Tracked, Unknown(String) }

pub fn checked_checkout<T,I:FnOnce()->Result<Option<T>,String>,F:FnOnce()->Option<String>>(
    head:&str, candidate:&str, index:I, tracked_count:usize, unknown:F,
) -> (out:Result<Option<CheckoutError<T>>,String>)
    requires head@ == candidate@ ==> index.requires(()),
        head@ == candidate@ && tracked_count == 0 && index.ensures((),Ok(None)) ==> unknown.requires(()),
    ensures if head@ != candidate@ { out matches Err(e) && e@ == "checkout HEAD does not equal candidate"@ }
        else { match out {
            Err(e) => index.ensures((),Err(e)),
            Ok(Some(CheckoutError::Index(issue))) => index.ensures((),Ok(Some(issue))),
            Ok(Some(CheckoutError::Tracked)) => index.ensures((),Ok(None)) && tracked_count > 0,
            Ok(Some(CheckoutError::Unknown(path))) => index.ensures((),Ok(None)) && tracked_count == 0 && unknown.ensures((),Some(path)),
            Ok(None) => index.ensures((),Ok(None)) && tracked_count == 0 && unknown.ensures((),None),
        } },
{
    if head != candidate { return Err("checkout HEAD does not equal candidate".to_string()); }
    Ok(checkout_error(index()?,tracked_count,unknown))
}

pub fn checkout_error<T,F: FnOnce() -> Option<String>>(issue: Option<T>, tracked_count: usize, unknown: F)
    -> (error: Option<CheckoutError<T>>)
    requires issue.is_none() && tracked_count == 0 ==> unknown.requires(()),
    ensures match issue {
        Some(value) => error == Some(CheckoutError::Index(value)),
        None => if tracked_count > 0 { error == Some(CheckoutError::Tracked) }
            else { match error {
                Some(CheckoutError::Unknown(path)) => unknown.ensures((), Some(path)),
                None => unknown.ensures((), None),
                _ => false,
            } },
    },
{
    if let Some(value) = issue { return Some(CheckoutError::Index(value)); }
    if tracked_count != 0 { return Some(CheckoutError::Tracked); }
    match unknown() { Some(path) => Some(CheckoutError::Unknown(path)), None => None }
}

pub fn repair_rows<F: FnOnce() -> bool>(regular: bool, preserved: F) -> (result: Result<(), &'static str>)
    requires regular ==> preserved.requires(()),
    ensures if !regular { result == Err("missing historical file is not a regular blob") }
        else { (preserved.ensures((),true) && result == Ok(()))
            || (preserved.ensures((),false) && result == Err("existing file row changed or was removed")) },
{
    if !regular { return Err("missing historical file is not a regular blob"); }
    if !preserved() { return Err("existing file row changed or was removed"); }
    Ok(())
}

pub fn validate_repair<'a,T,E,A:Fn(&'a String)->Result<T,E>,B:Fn(&'a String)->Result<T,E>,
    F:Fn(&'a String,T,T)->Result<(),E>,R:FnOnce()->bool,U:FnOnce()->bool>(
    count:usize, paths:&'a [String], before:A, after:B, validate:F, registry:R, units:U,
) -> (result:Result<bool,E>)
    requires
        forall|i:int| 0 <= i < paths.len() ==> before.requires((&paths@[i],)),
        forall|i:int| 0 <= i < paths.len() ==> after.requires((&paths@[i],)),
        forall|i:int,a:T,b:T| 0 <= i < paths.len() ==> validate.requires((&paths@[i],a,b)),
        count > 0 ==> registry.requires(()),
        count > 0 && registry.ensures((),true) ==> units.requires(()),
    ensures if count == 0 { result == Ok(true) } else {
        match result {
            Err(e) => exists|i:int| 0 <= i < paths.len() &&
                repair_step(&paths@[i],before,after,validate,Err(e)) &&
                forall|j:int| 0 <= j < i ==> repair_step(&paths@[j],before,after,validate,Ok(())),
            Ok(accepted) => (forall|j:int| 0 <= j < paths.len() ==> repair_step(&paths@[j],before,after,validate,Ok(())))
                && ((registry.ensures((),false) && !accepted) || (registry.ensures((),true) && units.ensures((),accepted))),
        }
    },
{
    if count == 0 { return Ok(true); }
    for i in 0..paths.len()
        invariant count > 0, registry.requires(()), registry.ensures((),true) ==> units.requires(()),
            forall|k:int| 0 <= k < paths.len() ==> before.requires((&paths@[k],)),
            forall|k:int| 0 <= k < paths.len() ==> after.requires((&paths@[k],)),
            forall|k:int,a:T,b:T| 0 <= k < paths.len() ==> validate.requires((&paths@[k],a,b)),
            forall|j:int| 0 <= j < i ==> repair_step(&paths@[j],before,after,validate,Ok(())),
    {
        let path = &paths[i];
        let a = before(path)?;
        let b = after(path)?;
        validate(path,a,b)?;
    }
    Ok(repair_declarations(count,registry,units))
}

#[verifier::prophetic]
pub open spec fn repair_step<'a,T,E,A:Fn(&'a String)->Result<T,E>,B:Fn(&'a String)->Result<T,E>,
    F:Fn(&'a String,T,T)->Result<(),E>>(path:&'a String, before:A,after:B,validate:F, out:Result<(),E>) -> bool {
    (out matches Err(e) && before.ensures((path,),Err(e))) ||
    exists|a:T| before.ensures((path,),Ok(a)) &&
        ((out matches Err(e) && after.ensures((path,),Err(e))) ||
        exists|b:T| after.ensures((path,),Ok(b)) && validate.ensures((path,a,b),out))
}

pub fn repair_declarations<A: FnOnce() -> bool, B: FnOnce() -> bool>(count: usize, registry: A, units: B)
    -> (ok: bool)
    requires count > 0 ==> registry.requires(()),
        count > 0 && registry.ensures((), true) ==> units.requires(()),
    ensures if count == 0 { ok }
        else { (registry.ensures((), false) && !ok) || (registry.ensures((), true) && units.ensures((), ok)) },
{
    count == 0 || (registry() && units())
}

pub fn same_registries(before: &str, after: &str, projects: &str, current: &str) -> (ok: bool)
    ensures ok == (before@ == after@ && projects@ == current@),
{
    before == after && projects == current
}

pub fn admitted_plan<T,E,F: FnOnce() -> Result<T,E>>(prepare: bool, make: F)
    -> (result: Option<Result<T,E>>)
    requires prepare ==> make.requires(()),
    ensures match result { Some(plan) => prepare && make.ensures((), plan), None => !prepare },
{
    if prepare { Some(make()) } else { None }
}

pub open spec fn bound_tool<T>(operations:&std::collections::BTreeMap<String,(String,String,Vec<String>,T)>,
    op:Seq<char>,tool:Seq<char>) -> bool {
    exists|k:String| #[trigger] operations@.contains_key(k) && k@ == op && operations@[k].1@ == tool
}

/// Each changed tool is reported once, even if several operations invoke it.
pub fn changed_bound_tools<T>(bindings:&[String],
    operations:&std::collections::BTreeMap<String,(String,String,Vec<String>,T)>,
    changed:&std::collections::BTreeSet<String>) -> (hits:std::collections::BTreeSet<String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(changed),vstd::std_specs::btree::btree_map_inv(operations),
    ensures vstd::std_specs::btree::btree_set_inv(&hits),
        hits@.len() == 0 <==> hits.deep_view() == Set::empty(),
        forall|tool:Seq<char>| #[trigger] hits.deep_view().contains(tool) <==>
            changed.deep_view().contains(tool) && exists|j:int| 0 <= j < bindings.len() &&
                bound_tool(operations,bindings@[j]@,tool),
{
    let mut hits = std::collections::BTreeSet::new();
    assert(hits.deep_view() =~= Set::empty());
    for i in 0..bindings.len()
        invariant
            vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(changed),vstd::std_specs::btree::btree_map_inv(operations),
            vstd::std_specs::btree::btree_set_inv(&hits),
            hits@.len() == 0 <==> hits.deep_view() == Set::empty(),
            forall|tool:Seq<char>| #[trigger] hits.deep_view().contains(tool) <==>
                changed.deep_view().contains(tool) && exists|j:int| 0 <= j < i &&
                    bound_tool(operations,bindings@[j]@,tool),
    {
        if let Some((_,tool,_,_)) = operations.get(&bindings[i]) {
            if changed.contains(tool) {
                let key=tool.clone();
                hits.insert(key);
                assert(hits@.len() > 0);
                assert(hits.deep_view().contains(tool@));
            }
        }
    }
    hits
}

type OperationTable<T> = std::collections::BTreeMap<String,(String,String,Vec<String>,T)>;
type Tools = std::collections::BTreeSet<String>;
type BindingHit<'a> = (&'a String,Tools);

spec fn hits_for<T>(row:TestOps,ops:&OperationTable<T>,changed:&Tools) -> Set<Seq<char>> {
    changed.deep_view().filter(|tool:Seq<char>|
        exists|j:int| 0 <= j < row.1.len() && bound_tool(ops,row.1@[j]@,tool))
}

spec fn binding_hits<'a,T>(rows:Seq<TestOps<'a>>,ops:&OperationTable<T>,changed:&Tools,
    environment:bool) -> Seq<(&'a String,Set<Seq<char>>)> {
    rows.filter(|row:TestOps| environment || hits_for(row,ops,changed) != Set::empty())
        .map_values(|row:TestOps| (row.0,hits_for(row,ops,changed)))
}

spec fn hit_rows<'a>(hits:Seq<BindingHit<'a>>) -> Seq<(&'a String,Set<Seq<char>>)> {
    hits.map_values(|hit:BindingHit| (hit.0,hit.1.deep_view()))
}

spec fn valid_hits(hits:Seq<BindingHit>) -> bool {
    forall|j:int| 0<=j<hits.len() ==> vstd::std_specs::btree::btree_set_inv(&(#[trigger] hits[j]).1)
}

fn collect_bindings<'a,T>(out:&mut Vec<BindingHit<'a>>,rows:&[TestOps<'a>],
    ops:&OperationTable<T>,changed:&Tools,environment:bool)
    requires valid_hits(old(out)@),vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(changed),vstd::std_specs::btree::btree_map_inv(ops),
    ensures valid_hits(final(out)@),hit_rows(final(out)@) == hit_rows(old(out)@) + binding_hits(rows@,ops,changed,environment),
{
    let ghost keep = |row:TestOps| environment || hits_for(row,ops,changed) != Set::empty();
    for i in 0..rows.len()
        invariant valid_hits(out@),vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(changed),vstd::std_specs::btree::btree_map_inv(ops),
            keep == (|row:TestOps| environment || hits_for(row,ops,changed) != Set::empty()),
            hit_rows(out@) == hit_rows(old(out)@) + binding_hits(rows@.take(i as int),ops,changed,environment),
    {
        let row=rows[i];
        let hits=changed_bound_tools(row.1,ops,changed);
        proof {
            assert(rows@.take(i+1) =~= rows@.take(i as int).push(row));
            rows@.take(i as int).lemma_filter_push(row,keep);
            assert(hits.deep_view() =~= hits_for(row,ops,changed));
            assert(hits@.len() == 0 <==> hits.deep_view() == Set::empty());
        }
        let has_tool=|| -> (yes:bool) ensures yes == (hits@.len() != 0), {hits.len() != 0};
        let select=extra_selection(environment,has_tool);
        assert(select == keep(row));
        if select {
            let ghost prior=hit_rows(out@);
            out.push((row.0,hits));
            assert(hit_rows(out@) =~= prior.push((row.0,hits.deep_view())));
            assert(rows@.take(i+1).filter(keep) =~= rows@.take(i as int).filter(keep).push(row));
            assert(binding_hits(rows@.take(i+1),ops,changed,environment) =~=
                binding_hits(rows@.take(i as int),ops,changed,environment).push((row.0,hits.deep_view())));
        }
        assert(hit_rows(out@) =~= hit_rows(old(out)@) + binding_hits(rows@.take(i+1),ops,changed,environment));
    }
    assert(rows@.take(rows.len() as int) =~= rows@);
}

type Literal<'a> = (&'a String,&'a String);

spec fn same_literals(a:Seq<Literal>,b:Seq<Literal>) -> bool {
    a.len() == b.len() && forall|i:int| 0 <= i < a.len() ==>
        a[i].0@ == b[i].0@ && a[i].1@ == b[i].1@
}

/// BTreeMap and BTreeSet expose both policies in the same key order.
fn environment_changed(a:&[Literal],b:&[Literal],x:&[&String],y:&[&String]) -> (changed:bool)
    ensures changed == (!same_literals(a@,b@) || !aligned(x@,y@)),
{
    if a.len()!=b.len() {return true;}
    for i in 0..a.len()
        invariant a.len()==b.len(),forall|j:int| 0 <= j < i ==>
            a@[j].0@ == b@[j].0@ && a@[j].1@ == b@[j].1@,
    {
        if a[i].0.as_str()!=b[i].0.as_str() || a[i].1.as_str()!=b[i].1.as_str() {
            return true;
        }
    }
    !same_paths(x,y)
}

/// Skip both scans when neither tools nor environment changed. Otherwise
/// retain each endpoint's matches, even for tests removed on the other side.
fn binding_changes<'a,T,F:FnOnce()->(Vec<TestOps<'a>>,Vec<TestOps<'a>>)>(
    notes:&mut ReasonTable,changed:&Tools,a:&[Literal],b:&[Literal],x:&[&String],y:&[&String],
    before:&OperationTable<T>,after:&OperationTable<T>,read:F)
    requires ready_reasons(old(notes)),vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(changed),vstd::std_specs::btree::btree_map_inv(before),
        vstd::std_specs::btree::btree_map_inv(after),
        changed@.len() > 0 || !same_literals(a@,b@) || !aligned(x@,y@) ==> read.requires(()),
    ensures ready_reasons(final(notes)),
        if changed@.len() == 0 && same_literals(a@,b@) && aligned(x@,y@) {final(notes).deep_view()==old(notes).deep_view()}
        else {exists|left:Vec<TestOps>,right:Vec<TestOps>| #[trigger] read.ensures((),(left,right)) &&
            ({let env = !same_literals(a@,b@) || !aligned(x@,y@);
            final(notes).deep_view()==binding_notes(old(notes).deep_view(),env,
                binding_hits(left@,before,changed,env) + binding_hits(right@,after,changed,env))})},
{
    let environment=environment_changed(a,b,x,y);
    let mut out=Vec::new();
    if changed.len() != 0 || environment {
        let (a,b)=read();
        assert(hit_rows(out@) =~= Seq::empty());
        collect_bindings(&mut out,&a,before,changed,environment);
        assert(hit_rows(out@) =~= binding_hits(a@,before,changed,environment));
        collect_bindings(&mut out,&b,after,changed,environment);
        note_bindings(notes,environment,&out);
        assert(read.ensures((),(a,b)));
    }
}

/// Iterate the original tool set. The same test can occur at both
/// endpoints, and its earlier plan and scheduling causes remain in force.
pub(crate) open spec fn tool_notes(prior:Set<Seq<char>>,environment:bool,tools:Set<Seq<char>>)
    -> Set<Seq<char>>
{
    let base=if environment {prior.insert("changed environment"@)} else {prior};
    base.union(tools.map(|tool:Seq<char>| "changed bound tool: "@ + tool))
}

fn binding_reasons(reasons:&mut Tools,environment:bool,tools:&Tools)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(reasons)),vstd::std_specs::btree::btree_set_inv(tools),
    ensures vstd::std_specs::btree::btree_set_inv(final(reasons)),
        final(reasons).deep_view()==tool_notes(old(reasons).deep_view(),environment,tools.deep_view()),
{
    if environment {reasons.insert("changed environment".to_string());}
    let mut iter=tools.iter();
    let ghost names=iter.remaining();
    let mut i=0;
    while i<tools.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(reasons),
            names.unref().to_set()==tools@,i<=names.len()==tools.len(),iter.remaining()==names.skip(i as int),
            forall|r:Seq<char>| #[trigger] reasons.deep_view().contains(r) <==>
                old(reasons).deep_view().contains(r) || (environment && r=="changed environment"@) ||
                exists|j:int| 0<=j<i && r=="changed bound tool: "@ + names[j]@,
        decreases tools.len()-i,
    {
        let tool=iter.next().unwrap();
        assert(tool==names[i as int]);
        let mut reason="changed bound tool: ".to_string();
        reason.push_str(tool.as_str());
        reasons.insert(reason);
        i+=1;
        assert(iter.remaining() =~= names.skip(i as int));
    }
    assert forall|tool:Seq<char>| #[trigger] tools.deep_view().contains(tool) <==>
        (exists|j:int| 0<=j<names.len() && names[j]@==tool) by {
        if tools.deep_view().contains(tool) {
            let k=choose|k:String| tools@.contains(k) && k@==tool;
            let j=choose|j:int| 0<=j<names.len() && names.unref()[j]==k;
            assert(*names[j]==k);
        } else if exists|j:int| 0<=j<names.len() && names[j]@==tool {
            let j=choose|j:int| 0<=j<names.len() && names[j]@==tool;
            assert(names.unref()[j]==*names[j]);
            assert(tools@.contains(*names[j]));
        }
    }
    let ghost keys=tools.deep_view();
    let ghost named=|tool:Seq<char>| "changed bound tool: "@ + tool;
    assert forall|r:Seq<char>| #[trigger] keys.map(named).contains(r) <==>
        (exists|j:int| 0<=j<names.len() && r==named(names[j]@)) by {
        if keys.map(named).contains(r) {
            let k=choose|k:Seq<char>| keys.contains(k) && r==named(k);
            let j=choose|j:int| 0<=j<names.len() && names[j]@==k;
            assert(r==named(names[j]@));
        } else if exists|j:int| 0<=j<names.len() && r==named(names[j]@) {
            let j=choose|j:int| 0<=j<names.len() && r==named(names[j]@);
            assert(keys.contains(names[j]@));
            assert(keys.map(named).contains(named(names[j]@)));
        }
    }
    assert(reasons.deep_view() =~= tool_notes(old(reasons).deep_view(),environment,tools.deep_view()));
}

pub(crate) open spec fn binding_notes(prior:Reasons,env:bool,hits:Seq<(&String,Set<Seq<char>>)>) -> Reasons
    decreases hits.len(),
{
    if hits.len()==0 {prior} else {
        let earlier=binding_notes(prior,env,hits.drop_last());
        let (test,tools)=hits.last();
        let before=if earlier.contains_key(test@) {earlier[test@]} else {Set::empty()};
        earlier.insert(test@,tool_notes(before,env,tools))
    }
}

fn note_bindings(rows:&mut ReasonTable,environment:bool,hits:&[BindingHit])
    requires ready_reasons(old(rows)),
        valid_hits(hits@),
    ensures ready_reasons(final(rows)),
        final(rows).deep_view()==binding_notes(old(rows).deep_view(),environment,hit_rows(hits@)),
{
    for i in 0..hits.len()
        invariant ready_reasons(rows),
            valid_hits(hits@),
            rows.deep_view()==binding_notes(old(rows).deep_view(),environment,hit_rows(hits@).take(i as int)),
    {
        let (test,tools)=&hits[i];
        assert(hit_rows(hits@).take(i+1).drop_last() =~= hit_rows(hits@).take(i as int));
        assert(hit_rows(hits@).take(i+1).last()==(*test,tools.deep_view()));
        if let Some(current)=rows.get_mut(*test) {
            binding_reasons(current,environment,tools);
        } else {
            let mut current=Tools::new();
            assert(current.deep_view() =~= Set::empty());
            binding_reasons(&mut current,environment,tools);
            rows.insert((*test).clone(),current);
        }
    }
    assert(hit_rows(hits@).take(hits.len() as int) =~= hit_rows(hits@));
}

pub fn extra_selection<F: FnOnce() -> bool>(environment: bool, changed_tool: F) -> (selected: bool)
    requires !environment ==> changed_tool.requires(()),
    ensures if environment { selected } else { changed_tool.ensures((), selected) },
{
    environment || changed_tool()
}

pub fn compact_receipts<F: FnOnce() -> bool>(retained: bool, has_receipts: F) -> (compact: bool)
    requires !retained ==> has_receipts.requires(()),
    ensures if retained { !compact } else { has_receipts.ensures((), compact) },
{
    !retained && has_receipts()
}

pub fn selection_format(value:Option<Option<&str>>) -> (out:Result<(), &'static str>)
    ensures out == if value is None || (value matches Some(Some(s)) && s@ == "reachable-graph/v1"@)
        { Ok(()) } else { Err("unsupported selection_evidence representation") },
{
    match value {
        None => Ok(()),
        Some(Some(s)) if s == "reachable-graph/v1" => Ok(()),
        _ => Err("unsupported selection_evidence representation"),
    }
}

spec fn inherited_admissible(key:&String,literals:&RepairTable<String>)->bool {
    exists|s:&str| s@==key@ && s.spec_bytes().len()>0 && key@!="CHRONO_PROCESS_FDS"@
        && !plan_exists(literals,key)
        && forall|j:int| 0<=j<s.spec_bytes().len() ==> s.spec_bytes()[j]!=0 && s.spec_bytes()[j]!=61
}

fn inherited_allowed(keys:&Tools,literals:&RepairTable<String>)->(ok:bool)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(keys),vstd::std_specs::btree::btree_map_inv(literals),
    ensures ok == (forall|key:String| #[trigger] keys@.contains(key) ==> inherited_admissible(&key,literals)),
{
    let mut iter=keys.iter();
    let ghost all=iter.remaining();
    let mut i=0;
    while i<keys.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(literals),
            all.unref().to_set()==keys@,i<=all.len()==keys.len(),iter.remaining()==all.skip(i as int),
            forall|j:int| 0<=j<i ==> inherited_admissible(all[j],literals),
        decreases keys.len()-i,
    {
        let key=iter.next().unwrap();
        let s=key.as_str();
        if !inherited_key_allowed(s.as_bytes(),s=="CHRONO_PROCESS_FDS",literals.contains_key(key)) {
            assert(all.unref()[i as int]==*key);
            assert(keys@.contains(*key));
            assert forall|t:&str| t@==key@ implies t.spec_bytes()==s.spec_bytes() by {}
            return false;
        }
        assert(inherited_admissible(all[i as int],literals));
        i+=1;
        assert(iter.remaining() =~= all.skip(i as int));
    }
    assert forall|key:String| #[trigger] keys@.contains(key) implies inherited_admissible(&key,literals) by {
        let j=choose|j:int| 0<=j<all.len() && all.unref()[j]==key;
        assert(*all[j]==key);
    }
    true
}

fn check_facts<'a,F:FnOnce(&'a str)->Result<(),String>>(needed:bool,path:Option<&'a str>,relative:F)
    ->(out:Result<(),String>)
    requires forall|s:&'a str| path==Some(s) ==> relative.requires((s,)),
    ensures if !needed {out==Ok(())} else {match path {
        None=>out matches Err(e) && e@=="v2 requires facts_config"@,
        Some(s)=>(out matches Err(e) && relative.ensures((s,),Err(e))) ||
            ((exists|v:()| relative.ensures((s,),Ok(v))) &&
                if artifact_match(b".chrono-harness/"@,s.spec_bytes(),true) {out==Ok(())}
                else {out matches Err(e) && e@=="facts_config must reside in .chrono-harness/"@}),
    }},
{
    let s=match facts_path(needed,path) {
        Err(e)=>return Err(e.to_string()),Ok(None)=>return Ok(()),Ok(Some(s))=>s,
    };
    let _checked=relative(s)?;
    assert(relative.ensures((s,),Ok(_checked)));
    if !artifact_matches(b".chrono-harness/",s.as_bytes(),true) {
        return Err("facts_config must reside in .chrono-harness/".to_string());
    }
    Ok(())
}

/// The profile, fallback projection and check bindings all use key order.
fn table_rows<T>(table:&RepairTable<T>)->(out:Vec<(&String,&T)>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::std_specs::btree::btree_map_inv(table),
    ensures out.len()==table.len(),out@.unref().to_set()==table@.kv_pairs(),
        vstd::std_specs::btree::increasing_seq(out@.map_values(|p:(&String,&T)| *p.0)),
{
    let mut iter=table.iter();
    let ghost rows=iter.remaining();
    let mut out=Vec::with_capacity(table.len());
    while out.len()<table.len()
        invariant out.len()<=rows.len()==table.len(),rows.unref().to_set()==table@.kv_pairs(),
            vstd::std_specs::btree::increasing_seq(rows.map_values(|p:(&String,&T)| *p.0)),
            out@==rows.take(out.len() as int),iter.remaining()==rows.skip(out.len() as int),
        decreases table.len()-out.len(),
    {
        out.push(iter.next().unwrap());
        assert(out@ =~= rows.take(out.len() as int));
        assert(iter.remaining() =~= rows.skip(out.len() as int));
    }
    assert(out@ =~= rows);
    out
}

spec fn legal_name(name:&str)->bool {
    name.spec_bytes().len()>0 && forall|j:int| 0<=j<name.spec_bytes().len() ==> id_char(#[trigger] name.spec_bytes()[j])
}

enum ProgramIssue { Id, Empty }

fn program_issue(name:&str,program:&str)->(issue:Option<ProgramIssue>)
    ensures issue==if !legal_name(name) {Some(ProgramIssue::Id)}
        else if program.spec_bytes().len()==0 {Some(ProgramIssue::Empty)} else {None},
{
    if !valid_id(name.as_bytes()) {return Some(ProgramIssue::Id);}
    if program.as_bytes().len()==0 {return Some(ProgramIssue::Empty);}
    None
}

fn profile_limits<'a,L:FnOnce()->Result<(),String>,A:FnOnce(&'a str)->Result<(),String>>(
    registered:bool,local:L,base:Option<&'a str>,adoption:A,timeout:u64,output:usize)->(out:Result<(),String>)
    requires !registered ==> local.requires(()),
        forall|s:&'a str| base==Some(s) ==> adoption.requires((s,)),
    ensures (!registered && (out matches Err(e) && local.ensures((),Err(e)))) ||
        ((registered || exists|v:()| local.ensures((),Ok(v))) &&
            ((out matches Err(e) && (base matches Some(s) && adoption.ensures((s,),Err(e)))) ||
            ((base.is_none() || exists|s:&'a str,v:()| base==Some(s) && adoption.ensures((s,),Ok(v))) &&
                if timeout>0 && 0<output<=67108864 {out==Ok(())}
                else {out matches Err(e) && e@=="invalid operation bounds"@}))),
{
    if !registered {
        let _valid=local()?;
        assert(local.ensures((),Ok(_valid)));
    }
    if let Some(s)=base {
        let _admitted=adoption(s)?;
        assert(adoption.ensures((s,),Ok(_admitted)));
    }
    if !operation_bounds(timeout,output) {return Err("invalid operation bounds".to_string());}
    Ok(())
}

/// A selected registration owns the entire endpoint. No error is a fallback.
fn tool_source<'a,S,T,R:FnOnce(&'a String)->Result<S,String>,D:FnOnce(&S)->Result<T,String>,L:FnOnce()->Result<T,String>>(
    config:Option<&'a String>,read:R,registered:D,local:L)->(out:Result<(Option<S>,T),String>)
    requires forall|path:&'a String| config==Some(path) ==> read.requires((path,)),
        forall|s:&S| registered.requires((s,)),config.is_none() ==> local.requires(()),
    ensures match config {
        None=>match out {Ok((None,t))=>local.ensures((),Ok(t)),Err(e)=>local.ensures((),Err(e)),_=>false},
        Some(path)=>match out {
            Ok((Some(s),t))=>read.ensures((path,),Ok(s)) && registered.ensures((&s,),Ok(t)),
            Ok((None,_))=>false,
            Err(e)=>read.ensures((path,),Err(e)) ||
                exists|s:S| read.ensures((path,),Ok(s)) && registered.ensures((&s,),Err(e)),
        },
    },
{
    if let Some(path)=config {
        let snapshot=read(path)?;
        let tools=registered(&snapshot)?;
        Ok((Some(snapshot),tools))
    } else { Ok((None,local()?)) }
}

enum ToolError {Id,Duplicate}

fn registered_tool<T,F:FnOnce()->T>(tools:&mut RepairTable<T>,name:&str,copy:F)
    ->(out:Result<(),ToolError>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(old(tools)),copy.requires(()),
    ensures vstd::std_specs::btree::btree_map_inv(final(tools)),
        if !legal_name(name) {out==Err(ToolError::Id)}
        else if exists|k:String| #[trigger] old(tools)@.contains_key(k) && k@==name@ {
            out==Err(ToolError::Duplicate)
        } else {out==Ok(()) && exists|k:String,v:T| k@==name@ && copy.ensures((),v)
            && final(tools)@==old(tools)@.insert(k,v)},
{
    if !valid_id(name.as_bytes()) {return Err(ToolError::Id);}
    let key=name.to_string();
    let value=copy();
    if !first_declaration(tools,key,value) {return Err(ToolError::Duplicate);}
    assert(tools@==old(tools)@.insert(key,value));
    Ok(())
}

fn local_tool<'a,T,F:FnOnce(&'a String,&'a String,&'static str)->T>(
    tools:&mut RepairTable<T>,name:&'a String,program:&'a String,render:F)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(old(tools)),render.requires((name,program,"--version")),
    ensures vstd::std_specs::btree::btree_map_inv(final(tools)),
        !plan_exists(old(tools),name) ==> exists|k:String,t:T| k@==name@ && render.ensures((name,program,"--version"),t)
            && final(tools)@==old(tools)@.insert(k,t),
{
    let value=render(name,program,"--version");
    let key=name.clone();
    let _fresh=first_declaration(tools,key,value);
    assert(_fresh ==> tools@==old(tools)@.insert(key,value));
}

#[derive(Clone,Copy)]
enum RegistryField {Tool,Input,Environment}

fn registry_node(nodes:&mut Tools,field:RegistryField,name:Option<&str>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(nodes)),
    ensures vstd::std_specs::btree::btree_set_inv(final(nodes)),
        final(nodes).deep_view()==match name {
            None=>old(nodes).deep_view(),
            Some(s)=>old(nodes).deep_view().insert((match field {
                RegistryField::Tool=>"tool:"@,RegistryField::Input=>"input:"@,
                RegistryField::Environment=>"environment:"@,
            })+s@),
        },
{
    if let Some(s)=name {
        let mut node=match field {
            RegistryField::Tool=>"tool:",RegistryField::Input=>"input:",
            RegistryField::Environment=>"environment:",
        }.to_string();
        node.push_str(s);
        nodes.insert(node);
    }
}

/// Carry every project into the script pass, without pre-reading a later field.
fn operation_groups<'a,T:'a,S,R:Fn(&'static str)->Result<&'a [T],String>,
    F:Fn(S,&'static str,&'a T)->Result<S,String>>(start:S,read:R,step:F)->(out:Result<S,String>)
    requires read.requires(("projects",)),read.requires(("scripts",)),
        forall|s:S,t:&'a T| step.requires((s,"projects",t)) && step.requires((s,"scripts",t)),
    ensures (out matches Err(e) && read.ensures(("projects",),Err(e))) ||
        exists|projects:&'a [T],state:Result<S,String>| read.ensures(("projects",),Ok(projects)) &&
            #[trigger] row_result(projects@,start,"projects",&step,state) && match state {
                Err(e)=>out==Err(e),
                Ok(s)=>(out matches Err(e) && read.ensures(("scripts",),Err(e))) ||
                    exists|scripts:&'a [T]| read.ensures(("scripts",),Ok(scripts)) &&
                        #[trigger] row_result(scripts@,s,"scripts",&step,out),
            },
{
    let projects=read("projects")?;
    let state=fold_rows(projects,start,"projects",&step);
    let s=state?;
    let scripts=read("scripts")?;
    fold_rows(scripts,s,"scripts",&step)
}

enum ActionError { Contract(String),Id,Tool,Argument,Duplicate }

/// The contract is checked before action identity. A rejected declaration is
/// never made available to a later test binding.
fn admit_action<T,V,F:FnOnce(&T)->Result<(),String>>(ops:&mut OperationTable<Option<T>>,
    owner:&str,op:&str,tool:&String,argv:Vec<String>,contract:Option<T>,
    registered:bool,tools:&RepairTable<V>,local:&RepairTable<String>,validate:F)
    ->(out:Result<(),ActionError>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(old(ops)),vstd::std_specs::btree::btree_map_inv(tools),
        vstd::std_specs::btree::btree_map_inv(local),forall|c:&T| validate.requires((c,)),
    ensures vstd::std_specs::btree::btree_map_inv(final(ops)),
        (out matches Err(ActionError::Contract(e)) && (contract matches Some(c) && validate.ensures((&c,),Err(e)))) ||
        ((contract.is_none() || exists|c:T,v:()| contract==Some(c) && validate.ensures((&c,),Ok(v))) &&
            if !legal_name(op) {out==Err(ActionError::Id)}
            else if !authoritative_tool_present(registered,plan_exists(tools,tool),plan_exists(local,tool)) {
                out==Err(ActionError::Tool)
            } else if exists|i:int| 0<=i<argv.len() && contains_nul((#[trigger] argv@[i])@) {
                out==Err(ActionError::Argument)
            } else if exists|k:String| #[trigger] old(ops)@.contains_key(k) && k@==op@ {
                out==Err(ActionError::Duplicate)
            } else {
                out==Ok(()) && exists|k:String,o:String,t:String| k@==op@ && o@==owner@ && t@==tool@
                    && final(ops)@==old(ops)@.insert(k,(o,t,argv,contract))
            }),
{
    if let Some(c)=&contract {
        match validate(c) {
            Err(e)=>return Err(ActionError::Contract(e)),
            Ok(_valid)=>{assert(validate.ensures((c,),Ok(_valid)));}
        }
    }
    if !valid_id(op.as_bytes()) {return Err(ActionError::Id);}
    match action_issue(registered,tools.contains_key(tool),local.contains_key(tool),&argv) {
        Some(ActionIssue::Tool)=>return Err(ActionError::Tool),
        Some(ActionIssue::Argument)=>return Err(ActionError::Argument),
        None=>{}
    }
    let k=op.to_string();
    let o=owner.to_string();
    let t=tool.clone();
    if !first_declaration(ops,k,(o,t,argv,contract)) {return Err(ActionError::Duplicate);}
    assert(ops@==old(ops)@.insert(k,(o,t,argv,contract)));
    Ok(())
}

enum BindingError<'a> { Test,Operation(&'a String) }

spec fn admitted_binding<T>(ops:&OperationTable<T>,binding:Seq<String>,i:int)->bool {
    plan_exists(ops,&binding[i]) && !(exists|j:int| 0<=j<i && binding[j]@==binding[i]@)
}

fn check_binding<'a,T>(test:&String,binding:&'a [String],nodes:&Tools,ops:&OperationTable<T>)
    ->(out:Result<(),BindingError<'a>>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(nodes),vstd::std_specs::btree::btree_map_inv(ops),
        vstd::laws_cmp::obeys_cmp::<&'a String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<&'a String>(),
    ensures if !(exists|s:&str| s@==test@ && edge_namespace(s.spec_bytes(),b"test:"@)) ||
        !nodes.deep_view().contains(test@) || binding.len()==0 {out==Err(BindingError::Test)}
        else {match out {
            Ok(())=>forall|i:int| 0<=i<binding.len() ==> admitted_binding(ops,binding@,i),
            Err(BindingError::Test)=>false,
            Err(BindingError::Operation(k))=>exists|i:int| 0<=i<binding.len() && *k==binding@[i] &&
                !admitted_binding(ops,binding@,i) && forall|j:int| 0<=j<i ==> admitted_binding(ops,binding@,j),
        }},
{
    let s=test.as_str();
    assert forall|t:&str| t@==test@ implies t.spec_bytes()==s.spec_bytes() by {}
    if !test_binding(has_namespace(s.as_bytes(),b"test:"),nodes.contains(test),binding.len()) {
        return Err(BindingError::Test);
    }
    assert(exists|t:&str| t@==test@ && edge_namespace(t.spec_bytes(),b"test:"@));
    let mut seen=std::collections::BTreeSet::<&String>::new();
    for i in 0..binding.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            (exists|t:&str| t@==test@ && edge_namespace(t.spec_bytes(),b"test:"@)),
            nodes.deep_view().contains(test@),binding.len()>0,
            vstd::laws_cmp::obeys_cmp::<&'a String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<&'a String>(),
            vstd::std_specs::btree::btree_set_inv(&seen),vstd::std_specs::btree::btree_map_inv(ops),
            forall|j:int| 0<=j<i ==> admitted_binding(ops,binding@,j),
            forall|k:Seq<char>| #[trigger] seen.deep_view().contains(k) <==>
                exists|j:int| 0<=j<i && binding@[j]@==k,
    {
        let op=&binding[i];
        assert(seen.deep_view().contains(op@) <==> exists|j:int| 0<=j<i && binding@[j]@==op@);
        if !bound_operation(ops.contains_key(op),seen.insert(op)) {
            assert(!admitted_binding(ops,binding@,i as int));
            assert(exists|k:int| 0<=k<binding.len() && *op==binding@[k] &&
                !admitted_binding(ops,binding@,k) && forall|j:int| 0<=j<k ==> admitted_binding(ops,binding@,j));
            return Err(BindingError::Operation(op));
        }
    }
    Ok(())
}

fn project_nodes(owners:&mut RepairTable<String>,nodes:&mut Tools,prefix:&str,name:&str)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(old(owners)),vstd::std_specs::btree::btree_set_inv(old(nodes)),
    ensures vstd::std_specs::btree::btree_map_inv(final(owners)),vstd::std_specs::btree::btree_set_inv(final(nodes)),
        final(owners).deep_view()==old(owners).deep_view().insert(name@,prefix@+":"@+name@),
        final(nodes).deep_view()==old(nodes).deep_view().insert("script:"@+name@).insert("project:"@+name@),
{
    let mut owner=prefix.to_string();
    owner.push_str(":");
    owner.push_str(name);
    owners.insert(name.to_string(),owner);
    let mut script="script:".to_string();
    script.push_str(name);
    nodes.insert(script);
    let mut project="project:".to_string();
    project.push_str(name);
    nodes.insert(project);
}

pub fn profile_environment<F:FnOnce()->bool>(registered:bool, inherited:usize, allowed:F)
    -> (out:Result<(), &'static str>)
    requires !registered || inherited == 0 ==> allowed.requires(()),
    ensures if registered && inherited > 0 {
        out == Err("registered environments select inherited inputs in registration_config")
    } else {
        (allowed.ensures((),true) && out == Ok(())) ||
        (allowed.ensures((),false) && out == Err("invalid or overlapping inherited operation environment key"))
    },
{
    if registered && inherited != 0 {
        return Err("registered environments select inherited inputs in registration_config");
    }
    if !allowed() { return Err("invalid or overlapping inherited operation environment key"); }
    Ok(())
}

pub fn facts_path(needed:bool, path:Option<&str>) -> (out:Result<Option<&str>, &'static str>)
    ensures out == if !needed { Ok(None) } else if path is None {
        Err("v2 requires facts_config")
    } else { Ok(path) },
{
    if !needed { return Ok(None); }
    if path.is_none() { return Err("v2 requires facts_config"); }
    Ok(path)
}

/// A directory declaration removes exactly one trailing ASCII slash.
fn artifact_end(path:&[u8])->(end:usize)
    ensures end==if path.len()>0 && path@.last()==47u8 {path.len()-1} else {path.len() as int},
{
    if path.len()>0 && path[path.len()-1]==b'/' {path.len()-1} else {path.len()}
}

pub fn require_artifacts(count:usize) -> (out:Result<(), &'static str>)
    ensures out == if count == 0 { Err("artifact declarations required") } else { Ok(()) },
{
    if count == 0 { Err("artifact declarations required") } else { Ok(()) }
}

pub fn report_directory(declared:bool) -> (out:Result<(), &'static str>)
    ensures out == if declared { Ok(()) } else { Err("report must reside in declared artifact directory") },
{
    if declared { Ok(()) } else { Err("report must reside in declared artifact directory") }
}

pub fn profile_version(schema: &str, facts: bool) -> (needs_facts: Result<bool, &'static str>)
    ensures needs_facts == if schema@ == "chrono-ci-check/v1"@ {
        if facts { Err("v1 cannot declare facts_config, including null") } else { Ok(false) }
    } else if schema@ == "chrono-ci-check/v2"@ { Ok(true) }
    else if schema@ == "chrono-ci-check/v3"@ { Ok(false) }
    else { Err("unsupported CI profile") },
{
    if schema == "chrono-ci-check/v1" {
        if facts { return Err("v1 cannot declare facts_config, including null"); }
        Ok(false)
    } else if schema == "chrono-ci-check/v2" { Ok(true) }
    else if schema == "chrono-ci-check/v3" { Ok(false) }
    else { Err("unsupported CI profile") }
}

pub fn operation_bounds(timeout: u64, output: usize) -> (ok: bool)
    ensures ok == (timeout > 0 && 0 < output <= 67108864),
{
    timeout != 0 && output != 0 && output <= 64 * 1024 * 1024
}

fn owner_registry(owners:std::collections::BTreeSet<String>)
    -> (out:Result<std::collections::BTreeSet<String>,&'static str>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(&owners),
    ensures out == if owners@.len() == 0 { Err("empty owner registry") } else { Ok(owners) },
{
    if owners.len() == 0 { return Err("empty owner registry"); }
    Ok(owners)
}

spec fn regular_mode(mode:&str)->bool {
    mode@ == "100644"@ || mode@ == "100755"@
}

fn regular_children(rows:&[&str])->(ok:bool)
    ensures ok == forall|i:int| 0 <= i < rows.len() ==> regular_mode(rows@[i]),
{
    for i in 0..rows.len()
        invariant forall|j:int| 0 <= j < i ==> regular_mode(rows@[j]),
    {
        if !regular_blob_mode(rows[i]) {return false;}
    }
    true
}

spec fn upward(bytes:Seq<u8>,i:int)->bool {
    0<=i && i+3<=bytes.len() && bytes[i]==46 && bytes[i+1]==46 && bytes[i+2]==47
}

spec fn stripped(bytes:Seq<u8>,n:usize)->bool {
    3*n<=bytes.len() && !upward(bytes,3*n) &&
        forall|j:int| 0<=j<n ==> #[trigger] upward(bytes,3*j)
}

/// Strip exactly the leading parent components. The native Path iterator
/// supplies the corresponding ancestor, or None for an escape.
fn alias_base<T,F:FnOnce(usize)->Option<T>>(target:&[u8],ancestor:F)->(out:Option<(T,usize)>)
    requires forall|i:usize| ancestor.requires((i,)),
    ensures exists|n:usize| #[trigger] stripped(target@,n) &&
        match out {
            None=>ancestor.ensures((n,),None),
            Some((base,start))=>start==3*n && ancestor.ensures((n,),Some(base)),
        },
{
    let mut n=0usize;
    let mut start=0usize;
    while target.len()-start>=3 && target[start]==b'.' && target[start+1]==b'.' && target[start+2]==b'/'
        invariant start==3*n<=target.len(),
            forall|j:int| 0<=j<n ==> #[trigger] upward(target@,3*j),
        decreases target.len()-start,
    {
        assert(upward(target@,3*n));
        start+=3;
        n+=1;
    }
    assert(stripped(target@,n));
    match ancestor(n) {None=>None,Some(base)=>Some((base,start))}
}

/// An exact regular file wins. Otherwise require a nonempty directory
/// with no gitlink, symlink or other nonregular descendant.
/// In Git path order '/' is immediately followed by '0'. The half-open
/// range therefore includes every nested path but no sibling.
fn alias_target<'a,F:FnOnce(String,String)->Vec<&'a str>>(name:&str,mode:Option<&str>,children:F)->(ok:bool)
    requires forall|lo:String,hi:String| children.requires((lo,hi)),
    ensures if mode matches Some(m) && regular_mode(m) {ok}
        else {exists|lo:String,hi:String,rows:Vec<&str>| children.ensures((lo,hi),rows) &&
            lo@==name@+"/"@ && hi@==name@+"0"@ &&
            ok == (rows.len() > 0 && forall|i:int| 0 <= i < rows.len() ==> regular_mode(rows@[i]))},
{
    if matches!(mode,Some(m) if regular_blob_mode(m)) {return true;}
    let mut lo=name.to_string();
    let mut hi=name.to_string();
    lo.push_str("/");
    hi.push_str("0");
    let rows=children(lo,hi);
    alias_directory(rows.len() > 0,regular_children(&rows))
}

pub fn alias_directory(children: bool, regular: bool) -> (valid: bool)
    ensures valid == (children && regular),
{
    children && regular
}

pub fn repair_complete(added_missing: bool, covers_tree: bool) -> (ok: bool)
    ensures ok == (added_missing && covers_tree),
{
    added_missing && covers_tree
}

pub fn test_binding(namespace: bool, registered: bool, operations: usize) -> (ok: bool)
    ensures ok == (namespace && registered && operations > 0),
{
    namespace && registered && operations > 0
}

pub fn bound_operation(known: bool, first: bool) -> (ok: bool)
    ensures ok == (known && first),
{
    known && first
}

#[cfg(verus_keep_ghost)]
type InventoryTree = std::collections::BTreeMap<String,(String,String)>;

spec fn regular_at(tree:&InventoryTree,path:&String) -> bool {
    tree.deep_view().contains_key(path@) && (
        tree.deep_view()[path@].0 == "100644"@ || tree.deep_view()[path@].0 == "100755"@)
}

fn has_regular_file(tree:&InventoryTree,path:&String) -> (ok:bool)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(tree),
    ensures ok == regular_at(tree,path),
{
    match tree.get(path) {
        Some((mode,_))=>regular_blob_mode(mode),
        None=>false,
    }
}

/// Preserve the declared order, followed by FILEMAP then the project registry.
fn missing_required_file<'a>(tree:&InventoryTree,inputs:&'a [String],filemap:&'a String,projects:&'a String)
    -> (bad:Option<&'a String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(tree),
    ensures
        (exists|i:int| 0 <= i < inputs.len() && bad == Some(&inputs@[i]) &&
            !regular_at(tree,&inputs@[i]) && forall|j:int| 0 <= j < i ==> regular_at(tree,&inputs@[j])) ||
        ((forall|i:int| 0 <= i < inputs.len() ==> regular_at(tree,&inputs@[i])) &&
            bad == if !regular_at(tree,filemap) {Some(filemap)}
                else if !regular_at(tree,projects) {Some(projects)} else {None}),
{
    for i in 0..inputs.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(tree),
            forall|j:int| 0 <= j < i ==> regular_at(tree,&inputs@[j]),
    {
        if !has_regular_file(tree,&inputs[i]) {return Some(&inputs[i]);}
    }
    if !has_regular_file(tree,filemap) {return Some(filemap);}
    if !has_regular_file(tree,projects) {return Some(projects);}
    None
}

/// Exactly the successful prefix, including the state passed between rows.
#[verifier::prophetic]
spec fn row_prefix<'a,T:'a,S,C,F:Fn(S,C,&'a T)->Result<S,String>>(
    rows:Seq<T>,start:S,context:C,step:&F,n:nat,state:S)->bool
    decreases n,
{
    if n==0 {state==start} else {
        n<=rows.len() && exists|prior:S| row_prefix(rows,start,context,step,(n-1) as nat,prior) &&
            #[trigger] step.ensures((prior,context,&rows[n-1]),Ok(state))
    }
}

#[verifier::prophetic]
spec fn row_result<'a,T:'a,S,C,F:Fn(S,C,&'a T)->Result<S,String>>(
    rows:Seq<T>,start:S,context:C,step:&F,out:Result<S,String>)->bool
{
    match out {
        Ok(state)=>row_prefix(rows,start,context,step,rows.len(),state),
        Err(e)=>exists|i:nat,prior:S| i<rows.len() &&
            #[trigger] row_prefix(rows,start,context,step,i,prior) &&
            step.ensures((prior,context,&rows[i as int]),Err(e)),
    }
}

/// Both the file index and each edge bucket consume rows in document order.
fn fold_rows<'a,T,S,C:Copy,F:Fn(S,C,&'a T)->Result<S,String>>(
    rows:&'a [T],start:S,context:C,step:&F)->(out:Result<S,String>)
    requires forall|s:S,t:&'a T| step.requires((s,context,t)),
    ensures row_result(rows@,start,context,step,out),
{
    let mut state=start;
    for i in 0..rows.len()
        invariant forall|s:S,t:&'a T| step.requires((s,context,t)),
            row_prefix(rows@,start,context,step,i as nat,state),
    {
        let ghost prior=state;
        state=match step(state,context,&rows[i]) {
            Ok(next)=>next,Err(e)=>return Err(e),
        };
        assert(row_prefix(rows@,start,context,step,i as nat,prior));
        assert(step.ensures((prior,context,&rows@[i as int]),Ok(state)));
        assert(row_prefix(rows@,start,context,step,(i+1) as nat,state)) by {reveal_with_fuel(row_prefix,2);}
    }
    Ok(state)
}

fn edge_source<'a,F:FnOnce()->Result<&'a str,String>>(file:Option<&String>,declared:F)
    -> (out:Result<String,String>)
    requires file.is_none() ==> declared.requires(()),
    ensures match file {
        Some(path)=>out matches Ok(name) && name@=="file:"@+path@,
        None=>match out {
            Ok(name)=>exists|s:&'a str| declared.ensures((),Ok(s)) && s@==name@,
            Err(e)=>declared.ensures((),Err(e)),
        }
    },
{
    if let Some(path)=file {return Ok(file_seed(path.as_str()));}
    Ok(declared()?.to_string())
}

type Graph = std::collections::BTreeSet<EdgeKey>;

#[verifier::prophetic]
spec fn bucket_result<'a,'b,T:'a,F:Fn(Graph,Option<&'b String>,&'a T)->Result<Graph,String>>(
    rows:Result<&'a [T],String>,graph:Graph,file:Option<&'b String>,add:&F,out:Result<Graph,String>)->bool
{
    match rows {
        Err(e)=>out==Err(e),
        Ok(rows)=>row_result(rows@,graph,file,add,out),
    }
}

#[verifier::prophetic]
spec fn file_graph<'a,'b,T:'a,R:Fn(&'b String)->Result<&'a [T],String>,
    F:Fn(Graph,Option<&'b String>,&'a T)->Result<Graph,String>>(
    paths:Seq<&'b String>,read:&R,add:&F,n:nat,out:Result<Graph,String>)->bool
    decreases n,
{
    if n==0 {out matches Ok(g) && g@==Set::empty()} else {
        n<=paths.len() && exists|g:Graph,rows:Result<&'a [T],String>|
            file_graph(paths,read,add,(n-1) as nat,Ok(g)) && read.ensures((paths[n-1],),rows) &&
            #[trigger] bucket_result(rows,g,Some(paths[n-1]),add,out)
    }
}

/// A project row may only follow all file buckets, sharing the same graph.
/// No malformed later array can mask an earlier row rejection.
fn edge_graph<'a,'b,T:'a,R:Fn(&'b String)->Result<&'a [T],String>,P:FnOnce()->Result<&'a [T],String>,
    F:Fn(Graph,Option<&'b String>,&'a T)->Result<Graph,String>>(
    paths:&[&'b String],read:R,project:P,add:F)->(out:Result<Graph,String>)
    requires vstd::laws_cmp::obeys_cmp::<EdgeKey>(),
        forall|i:int| 0<=i<paths.len() ==> read.requires((paths@[i],)),project.requires(()),
        forall|s:Graph,p:Option<&'b String>,t:&'a T| add.requires((s,p,t)),
    ensures (out.is_err() && exists|n:nat| n<=paths.len() && file_graph(paths@,&read,&add,n,out)) ||
        exists|g:Graph,rows:Result<&'a [T],String>| file_graph(paths@,&read,&add,paths@.len(),Ok(g)) &&
            project.ensures((),rows) && #[trigger] bucket_result(rows,g,None,&add,out),
{
    let mut graph=Graph::new();
    for i in 0..paths.len()
        invariant forall|j:int| 0<=j<paths.len() ==> read.requires((paths@[j],)),
            forall|s:Graph,p:Option<&'b String>,t:&'a T| add.requires((s,p,t)),
            file_graph(paths@,&read,&add,i as nat,Ok(graph)),
    {
        let path=paths[i];
        let rows=read(path);
        let next=match rows {
            Err(e)=>Err(e),Ok(values)=>fold_rows(values,graph,Some(path),&add),
        };
        assert(bucket_result(rows,graph,Some(path),&add,next));
        assert(read.ensures((paths@[i as int],),rows));
        assert(exists|g:Graph,r:Result<&'a [T],String>|
            file_graph(paths@,&read,&add,i as nat,Ok(g)) && read.ensures((path,),r) &&
            #[trigger] bucket_result(r,g,Some(path),&add,next));
        assert(file_graph(paths@,&read,&add,(i+1) as nat,next)) by {
            let n=(i+1) as nat;
            assert(paths@[n-1]==path);
            assert(file_graph(paths@,&read,&add,(n-1) as nat,Ok(graph)));
            assert(bucket_result(rows,graph,Some(paths@[n-1]),&add,next));
        }
        graph=next?;
    }
    let rows=project();
    let out=match rows {
        Err(e)=>Err(e),Ok(values)=>fold_rows(values,graph,None,&add),
    };
    assert(bucket_result(rows,graph,None,&add,out));
    out
}

enum InventoryIssue<'a> { Tracked(&'a String,TrackedIssue), Link(String), Required(&'a String) }

#[verifier::prophetic]
spec fn link_result<'a,L:Fn(&'a String)->Result<(),String>>(link:&L,p:&'a String,e:Option<String>)->bool {
    match e { Some(error)=>link.ensures((p,),Err(error)),None=>exists|v:()| link.ensures((p,),Ok(v)) }
}

/// Tracked omissions and artifact conflicts precede link inspection.
/// Required regular inputs come last, even on the historical endpoint.
fn check_inventory<'a,T,A:Fn(&'a String)->bool,L:Fn(&'a String)->Result<(),String>,
    R:FnOnce()->Option<&'a String>>(tree:&[&'a String],files:&RepairTable<T>,defer:bool,
    artifact:A,paths:&[&'a String],link:L,required:R)->(out:Result<(),InventoryIssue<'a>>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(files),
        forall|p:&'a String| artifact.requires((p,)),
        forall|i:usize| i<paths.len() ==> link.requires((paths@[i as int],)),
        required.requires(()),
    ensures match out {
        Err(InventoryIssue::Tracked(p,issue))=>exists|i:int| 0<=i<tree.len() && p==tree@[i] &&
            tracked_row(p,files,defer,&artifact,Some(issue)) &&
            forall|j:int| 0<=j<i ==> tracked_row(tree@[j],files,defer,&artifact,None),
        _=>(forall|i:int| 0<=i<tree.len() ==> tracked_row(tree@[i],files,defer,&artifact,None)) &&
            match out {
                Err(InventoryIssue::Link(e))=>exists|i:usize| i<paths.len() && link_result(&link,paths@[i as int],Some(e)) &&
                    forall|j:usize| j<i ==> link_result(&link,paths@[j as int],None),
                _=>(forall|j:usize| j<paths.len() ==> link_result(&link,paths@[j as int],None)) &&
                    match out {
                        Err(InventoryIssue::Required(p))=>required.ensures((),Some(p)),
                        Ok(())=>required.ensures((),None),
                        _=>false,
                    },
            },
    },
{
    if let Some((p,issue))=inventory_conflict(tree,files,defer,artifact) {
        return Err(InventoryIssue::Tracked(p,issue));
    }
    let probe=&link;
    let check=|i:usize| -> (e:Option<String>)
        requires i<paths.len(),
        ensures link_result(probe,paths@[i as int],e),
    {
        match probe(paths[i]) {
            Err(e)=>Some(e),
            Ok(_v)=>{assert(probe.ensures((paths@[i as int],),Ok(_v)));None}
        }
    };
    if let Err((_i,e))=verify_in_order(paths.len(),check) {
        assert(link_result(&link,paths@[_i as int],Some(e)));
        assert forall|j:usize| j<_i implies link_result(&link,paths@[j as int],None) by {
            assert(check.ensures((j,),None));
        }
        return Err(InventoryIssue::Link(e));
    }
    assert forall|j:usize| j<paths.len() implies link_result(&link,paths@[j as int],None) by {
        assert(check.ensures((j,),None));
    }
    if let Some(p)=required() {return Err(InventoryIssue::Required(p));}
    Ok(())
}

enum FileIssue { Owner, Surface, Field(String), Duplicate }

/// A malformed later field or duplicate path cannot mask an unknown owner.
/// The insert callback consumes the row only after all fields are accepted.
fn file_declaration<'a,S:FnOnce()->Result<bool,String>,C:FnOnce()->Result<&'a str,String>,I:FnOnce()->bool>(
    owners:&std::collections::BTreeSet<String>,owner:&String,surface:S,cost:C,insert:I)
    -> (out:Result<(),FileIssue>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(owners),
        owners.deep_view().contains(owner@) ==> surface.requires(()),
        owners.deep_view().contains(owner@) && surface.ensures((),Ok(true)) ==> cost.requires(()),
        owners.deep_view().contains(owner@) && surface.ensures((),Ok(true)) &&
            (exists|s:&str| cost.ensures((),Ok(s)))
            ==> insert.requires(()),
    ensures if !owners.deep_view().contains(owner@) {out == Err(FileIssue::Owner)}
        else {
            (out matches Err(FileIssue::Field(e)) && surface.ensures((),Err(e))) ||
            (surface.ensures((),Ok(false)) && out == Err(FileIssue::Surface)) ||
            (surface.ensures((),Ok(true)) && (
                (out matches Err(FileIssue::Field(e)) && cost.ensures((),Err(e))) ||
                ((exists|s:&str| cost.ensures((),Ok(s))) && (
                    (insert.ensures((),true) && out == Ok(())) ||
                    (insert.ensures((),false) && out == Err(FileIssue::Duplicate))
                ))
            ))
        },
{
    if !owners.contains(owner) {return Err(FileIssue::Owner);}
    match surface() {
        Err(e)=>return Err(FileIssue::Field(e)),
        Ok(false)=>return Err(FileIssue::Surface),
        Ok(true)=>{}
    }
    match cost() {
        Err(e)=>return Err(FileIssue::Field(e)),
        Ok(_value)=>{assert(cost.ensures((),Ok(_value)));}
    }
    if !insert() {return Err(FileIssue::Duplicate);}
    Ok(())
}

pub fn known_surface(name: &str) -> (ok: bool)
    ensures ok == (name@ == "product"@ || name@ == "test"@ || name@ == "documentation"@
        || name@ == "membership"@ || name@ == "instruction-policy"@ || name@ == "judge-policy"@
        || name@ == "judge-implementation"@),
{
    name == "product" || name == "test" || name == "documentation" || name == "membership"
        || name == "instruction-policy" || name == "judge-policy" || name == "judge-implementation"
}

pub enum LinkAction { Read, Missing, WrongMode, Plain }

pub fn link_action(mode: &str, declaration: Option<bool>) -> (action: LinkAction)
    ensures action == if mode@ == "120000"@ {
        if declaration == Some(true) { LinkAction::Read } else { LinkAction::Missing }
    } else if declaration.is_some() { LinkAction::WrongMode } else { LinkAction::Plain },
{
    if mode == "120000" {
        if declaration == Some(true) { LinkAction::Read } else { LinkAction::Missing }
    } else if declaration.is_some() { LinkAction::WrongMode } else { LinkAction::Plain }
}

enum LinkIssue<'a> { Absent, Missing, WrongMode(&'a str), Observation(String), Mismatch }

/// Preserve the pinned blob read/decoding error. Only a byte-exact target
/// may proceed to the tree resolver, whose rejection must also propagate.
fn verify_link<'a,R:FnOnce()->Result<String,String>,V:FnOnce(&'a str)->Result<(),String>>(
    mode:Option<&'a str>,declaration:Option<Option<&'a str>>,read:R,validate:V)
    -> (out:Result<(),LinkIssue<'a>>)
    requires read.requires(()),
        forall|t:&'a str| declaration==Some(Some(t)) ==> validate.requires((t,)),
    ensures match mode {
        None=>out==Err(LinkIssue::Absent),
        Some(m) if m@!="120000"@=>out==if declaration.is_some() {Err(LinkIssue::WrongMode(m))} else {Ok(())},
        Some(_)=>match declaration {
        Some(Some(target))=>
        (out matches Err(LinkIssue::Observation(e)) && read.ensures((),Err(e))) ||
        (exists|actual:String| read.ensures((),Ok(actual)) && if actual@ != target@ {
            out == Err(LinkIssue::Mismatch)
        } else { match out {
            Ok(())=>exists|v:()| validate.ensures((target,),Ok(v)),
            Err(LinkIssue::Observation(e))=>validate.ensures((target,),Err(e)),
            _=>false,
        }}),
        _=>out==Err(LinkIssue::Missing),
        },
    },
{
    let Some(m)=mode else {return Err(LinkIssue::Absent);};
    let declared=match declaration {None=>None,Some(t)=>Some(t.is_some())};
    match link_action(m,declared) {
        LinkAction::Plain=>return Ok(()),
        LinkAction::Missing=>return Err(LinkIssue::Missing),
        LinkAction::WrongMode=>return Err(LinkIssue::WrongMode(m)),
        LinkAction::Read=>{},
    }
    let target=declaration.unwrap().unwrap();
    let actual=match read() {
        Ok(value)=>value,
        Err(e)=>return Err(LinkIssue::Observation(e)),
    };
    if actual.as_str() != target {return Err(LinkIssue::Mismatch);}
    match validate(target) {
        Ok(_value)=>{assert(validate.ensures((target,),Ok(_value))); Ok(())},
        Err(e)=>Err(LinkIssue::Observation(e)),
    }
}

pub enum EdgeAction { Unsupported, WrongJudge, Trigger, Unresolved, Unbound, WrongTest, Insert }

pub open spec fn edge_policy(kind:&str,judge:bool,test:bool,source:bool,target:bool,bound:bool)->EdgeAction {
    edge_decision(kind@,judge,test,source,target,bound)
}

pub open spec fn edge_decision(kind:Seq<char>,judge:bool,test:bool,source:bool,target:bool,bound:bool)->EdgeAction {
    if kind == "judge-trigger"@ {
        if judge { EdgeAction::Trigger } else { EdgeAction::WrongJudge }
    } else if kind != "compile"@ && kind != "build-input"@ && kind != "runtime-input"@ && kind != "test-execution"@ {
        EdgeAction::Unsupported
    } else if !source || !target { EdgeAction::Unresolved }
    else if kind == "test-execution"@ && (!test || !bound) { EdgeAction::Unbound }
    else if kind != "test-execution"@ && test { EdgeAction::WrongTest }
    else { EdgeAction::Insert }
}

pub fn edge_action(kind: &str, judge: bool, test: bool, source: bool, target: bool, bound: bool)
    -> (action: EdgeAction)
    ensures action == edge_policy(kind,judge,test,source,target,bound),
{
    if kind == "judge-trigger" { return if judge { EdgeAction::Trigger } else { EdgeAction::WrongJudge }; }
    let execution = kind == "test-execution";
    if !execution && kind != "compile" && kind != "build-input" && kind != "runtime-input" {
        return EdgeAction::Unsupported;
    }
    if !source || !target { return EdgeAction::Unresolved; }
    if execution && (!test || !bound) { return EdgeAction::Unbound; }
    if !execution && test { return EdgeAction::WrongTest; }
    EdgeAction::Insert
}

spec fn edge_namespace(to:Seq<u8>,prefix:Seq<u8>)->bool {
    prefix.len() <= to.len() && to.take(prefix.len() as int) == prefix
}

fn has_namespace(to:&[u8],prefix:&[u8])->(ok:bool)
    ensures ok == edge_namespace(to@,prefix@),
{
    if prefix.len() > to.len() {return false;}
    for i in 0..prefix.len()
        invariant prefix.len() <= to.len(),
            forall|j:int| 0 <= j < i ==> prefix@[j] == to@[j],
    {
        if prefix[i] != to[i] {
            assert(to@.take(prefix.len() as int)[i as int] == to@[i as int]);
            return false;
        }
    }
    assert(prefix@ =~= to@.take(prefix.len() as int));
    true
}

enum EdgeIssue { Unsupported, WrongJudge, Unresolved(String), Unbound, WrongTest, Duplicate(String) }

/// Triggers are consumed outside the graph. Preserve the source on errors
/// that need it, without cloning a source for every successful insertion.
fn record_edge(edges:&mut std::collections::BTreeSet<EdgeKey>,nodes:&std::collections::BTreeSet<String>,
    bindings:&std::collections::BTreeMap<String,Vec<String>>,edge:EdgeKey)
    -> (out:Result<(),EdgeIssue>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::laws_cmp::obeys_cmp::<EdgeKey>(),vstd::laws_cmp::obeys_cmp_deep_eq::<EdgeKey>(),vstd::std_specs::btree::btree_set_inv(old(edges)),
        vstd::std_specs::btree::btree_set_inv(nodes),vstd::std_specs::btree::btree_map_inv(bindings),
    ensures vstd::std_specs::btree::btree_set_inv(final(edges)), ({
        let to=vstd::utf8::encode_utf8(edge.2@);
        let action=edge_decision(edge.1@,edge_namespace(to,b"judge:"@),edge_namespace(to,b"test:"@),
            nodes.deep_view().contains(edge.0@),nodes.deep_view().contains(edge.2@),plan_exists(bindings,&edge.2));
        final(edges).deep_view() == (if action is Insert {old(edges).deep_view().insert(edge.deep_view())}
            else {old(edges).deep_view()}) &&
        out == match action {
            EdgeAction::Unsupported=>Err(EdgeIssue::Unsupported),
            EdgeAction::WrongJudge=>Err(EdgeIssue::WrongJudge),
            EdgeAction::Unresolved=>Err(EdgeIssue::Unresolved(edge.0)),
            EdgeAction::Unbound=>Err(EdgeIssue::Unbound),
            EdgeAction::WrongTest=>Err(EdgeIssue::WrongTest),
            EdgeAction::Trigger=>Ok(()),
            EdgeAction::Insert=>if old(edges).deep_view().contains(edge.deep_view()) {
                Err(EdgeIssue::Duplicate(edge.0))
            } else {Ok(())},
        }
    }),
{
    let to=edge.2.as_str().as_bytes();
    let action=edge_action(edge.1.as_str(),has_namespace(to,b"judge:"),has_namespace(to,b"test:"),
        nodes.contains(&edge.0),nodes.contains(&edge.2),bindings.contains_key(&edge.2));
    match action {
        EdgeAction::Unsupported=>Err(EdgeIssue::Unsupported),
        EdgeAction::WrongJudge=>Err(EdgeIssue::WrongJudge),
        EdgeAction::Unresolved=>Err(EdgeIssue::Unresolved(edge.0)),
        EdgeAction::Unbound=>Err(EdgeIssue::Unbound),
        EdgeAction::WrongTest=>Err(EdgeIssue::WrongTest),
        EdgeAction::Trigger=>Ok(()),
        EdgeAction::Insert=>{
            if edges.contains(&edge) {return Err(EdgeIssue::Duplicate(edge.0));}
            edges.insert(edge);
            Ok(())
        },
    }
}

pub open spec fn id_char(c: u8) -> bool {
    48 <= c <= 57 || 65 <= c <= 90 || 97 <= c <= 122 || c == 46 || c == 95 || c == 45
}

pub fn valid_id(bytes: &[u8]) -> (ok: bool)
    ensures ok == (bytes.len() > 0 && forall|j:int| 0 <= j < bytes.len() ==> id_char(#[trigger] bytes@[j])),
{
    let mut i = 0usize;
    while i < bytes.len()
        invariant i <= bytes.len(), forall|j:int| 0 <= j < i ==> id_char(#[trigger] bytes@[j]),
        decreases bytes.len() - i,
    {
        let c = bytes[i];
        if !(b'0' <= c && c <= b'9' || b'A' <= c && c <= b'Z' || b'a' <= c && c <= b'z'
            || c == b'.' || c == b'_' || c == b'-') { return false; }
        i += 1;
    }
    i != 0
}

pub open spec fn artifact_string(name: Seq<char>, path: &str, directory: bool) -> bool {
    exists|s:&str| s@ == name && artifact_match(s.spec_bytes(), path.spec_bytes(), directory)
}

pub fn artifact_declared(entries: &[String], path: &str, directory: bool) -> (ok: bool)
    ensures ok == (exists|j:int| 0 <= j < entries.len()
        && artifact_string((#[trigger] entries@[j])@, path, directory)),
{
    let mut i = 0usize;
    while i < entries.len()
        invariant i <= entries.len(), forall|j:int| 0 <= j < i ==>
            !artifact_string((#[trigger] entries@[j])@, path, directory),
        decreases entries.len() - i,
    {
        let name = entries[i].as_str();
        if artifact_matches(name.as_bytes(), path.as_bytes(), directory) {
            assert(artifact_string(entries@[i as int]@, path, directory));
            return true;
        }
        assert forall|s:&str| s@ == name@ implies s.spec_bytes() == name.spec_bytes() by {}
        i += 1;
    }
    false
}

spec fn artifact_path(entries:Seq<String>,path:&String) -> bool {
    exists|p:&str| p@ == path@ && exists|j:int| 0 <= j < entries.len() &&
        artifact_string((#[trigger] entries[j])@,p,false)
}

/// Preserve the reader's ordering. Return exactly the first path that
/// matches neither an exact artifact nor a declared artifact directory.
fn first_untracked(paths:&[String],entries:&[String]) -> (out:Option<String>)
    ensures match out {
        None=>forall|i:int| 0 <= i < paths.len() ==> artifact_path(entries@,&paths@[i]),
        Some(p)=>exists|i:int| 0 <= i < paths.len() && p@ == paths@[i]@ &&
            !artifact_path(entries@,&paths@[i]) &&
            forall|j:int| 0 <= j < i ==> artifact_path(entries@,&paths@[j]),
    },
{
    for i in 0..paths.len()
        invariant forall|j:int| 0 <= j < i ==> artifact_path(entries@,&paths@[j]),
    {
        let path=paths[i].as_str();
        if !artifact_declared(entries,path,false) {
            assert forall|s:&str| s@ == path@ implies s.spec_bytes() == path.spec_bytes() by {}
            return Some(paths[i].clone());
        }
        assert(artifact_path(entries@,&paths@[i as int]));
    }
    None
}

spec fn replacement_missing(target: &Option<String>, selected: &std::collections::BTreeSet<String>,
    tests: &std::collections::BTreeMap<String,String>) -> bool {
    match target {
        None => false,
        Some(name) => selected.deep_view().contains(name@)
            && !tests.deep_view().contains_pair(name@, "passed"@),
    }
}

spec fn replacement_rows(before: Seq<CheckResult>, after: Seq<CheckResult>,
    failures: Seq<(&String,&Option<String>)>) -> bool {
    after.len() == before.len() + failures.len() && after.take(before.len() as int) == before &&
    forall|j:int| 0 <= j < failures.len() ==> {
        let row = #[trigger] after[before.len() + j];
        row.id@ == "replacement:"@ + failures[j].0@ && row.status == Status::Failed &&
            row.cause@ == "required replacement did not execute successfully"@ && row.exit_code == None
    }
}

/// Keep the execution prefix and append one failure per affected retirement, in map order.
fn append_replacements(results: &mut Vec<CheckResult>, removed: &[(&String,&Option<String>)],
    selected: &std::collections::BTreeSet<String>, tests: &std::collections::BTreeMap<String,String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(selected), vstd::std_specs::btree::btree_map_inv(tests),
    ensures replacement_rows(old(results)@,final(results)@,
        removed@.filter(|row:(&String,&Option<String>)| replacement_missing(row.1,selected,tests))),
{
    let ghost failed = |row:(&String,&Option<String>)| replacement_missing(row.1,selected,tests);
    assert(old(results)@.take(old(results)@.len() as int) =~= old(results)@);
    for i in 0..removed.len()
        invariant
            vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(selected), vstd::std_specs::btree::btree_map_inv(tests),
            failed == (|row:(&String,&Option<String>)| replacement_missing(row.1,selected,tests)),
            replacement_rows(old(results)@,results@,removed@.take(i as int).filter(failed)),
    {
        let entry = removed[i];
        let missing = match entry.1 {
            None => false,
            Some(name) => {
                let status = match tests.get(name) { Some(s) => Some(s.as_str()), None => None };
                failed_replacement(selected.contains(name), status)
            },
        };
        proof {
            assert(missing == failed(entry));
            assert(removed@.take(i+1) =~= removed@.take(i as int).push(entry));
            removed@.take(i as int).lemma_filter_push(entry,failed);
        }
        if missing {
            let mut id = "replacement:".to_string();
            id.push_str(entry.0.as_str());
            results.push(CheckResult {
                id, status:Status::Failed,
                cause:"required replacement did not execute successfully".to_string(), exit_code:None,
            });
            assert(results@.take(old(results)@.len() as int) =~= old(results)@);
        }
    }
    assert(removed@.take(removed.len() as int) =~= removed@);
}

pub fn failed_replacement(selected: bool, status: Option<&str>) -> (failed: bool)
    ensures failed == (selected && !(status matches Some(value) && value@ == "passed"@)),
{
    selected && match status { Some(value) => value != "passed", None => true }
}

pub fn repair_file_allowed(mode: &str, next_mode: &str, oid: &str, next_oid: &str,
    path: &str, filemap: &str, sibling: bool) -> (ok: bool)
    ensures ok == (mode@ == next_mode@ && (oid@ == next_oid@ || path@ == filemap@ || sibling)),
{
    mode == next_mode && (oid == next_oid || path == filemap || sibling)
}


/// A direct operation can only import a named variable distinct from its
/// ownership descriptor and literal input map.
pub fn inherited_key_allowed(key: &[u8], reserved: bool, literal: bool) -> (ok: bool)
    ensures ok == (key.len() > 0 && !reserved && !literal &&
        forall|i:int| 0 <= i < key.len() ==> key@[i] != 0 && key@[i] != 61),
{
    if key.is_empty() || reserved || literal { return false; }
    let mut i = 0usize;
    while i < key.len()
        invariant i <= key.len(), forall|j:int| 0 <= j < i ==> key@[j] != 0 && key@[j] != 61,
        decreases key.len() - i,
    {
        if key[i] == 0 || key[i] == 61 { return false; }
        i += 1;
    }
    true
}
pub open spec fn hex_byte(byte: u8) -> bool {
    48 <= byte <= 57 || 97 <= byte <= 102
}

pub open spec fn oid_format(bytes: Seq<u8>) -> bool {
    ((bytes.len() == 40 || bytes.len() == 64)
        && (forall|i:int| 0 <= i < bytes.len() ==> hex_byte(#[trigger] bytes[i]))
        && (exists|i:int| 0 <= i < bytes.len() && #[trigger] bytes[i] != 48u8))
}

pub fn valid_oid_bytes(bytes: &[u8]) -> (valid: bool)
    ensures valid == oid_format(bytes@),
{
    if bytes.len() != 40 && bytes.len() != 64 { return false; }
    let mut nonzero = false;
    let mut index = 0;
    while index < bytes.len()
        invariant index <= bytes.len(),
            forall|i:int| 0 <= i < index ==> hex_byte(#[trigger] bytes@[i]),
            nonzero == (exists|i:int| 0 <= i < index && #[trigger] bytes@[i] != 48u8),
        decreases bytes.len()-index,
    {
        let byte = bytes[index];
        if !(48 <= byte && byte <= 57 || 97 <= byte && byte <= 102) { return false; }
        if byte != 48 { nonzero = true; }
        index += 1;
    }
    nonzero
}
}
