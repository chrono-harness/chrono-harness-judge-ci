//! The published routes plan and projects receipt consumed by CI. The installed
//! route planner checks their identities and business invariants during replay.
#[cfg(not(verus_keep_ghost))]
use serde::{Deserialize, Serialize};
#[cfg(not(verus_keep_ghost))]
use serde_json::Value;
#[cfg(not(verus_keep_ghost))]
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

verus! {
#[cfg_attr(not(verus_keep_ghost),derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize))]
#[cfg_attr(not(verus_keep_ghost),serde(deny_unknown_fields))]
pub struct OutputContract {
    version: String,
    commit: String,
}

#[cfg(verus_keep_ghost)]
impl DeepView for OutputContract {
    type V=(Seq<char>,Seq<char>);
    closed spec fn deep_view(&self)->Self::V {
        (self.version@,self.commit@)
    }
}

pub(crate) fn contract_copy(source:&Option<OutputContract>)->(out:Option<OutputContract>)
    ensures out.deep_view()==source.deep_view(),
{
    match source {
        None=>None,
        Some(c)=>Some(OutputContract {version:c.version.clone(),commit:c.commit.clone()}),
    }
}

/// The installed registration and routes commands validate these public declarations.
#[cfg_attr(not(verus_keep_ghost),derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize))]
#[cfg_attr(not(verus_keep_ghost),serde(deny_unknown_fields))]
pub struct Method {
    pub owner: String,
    pub operation: String,
    pub tool: String,
    pub argv: Vec<String>,
    #[cfg_attr(not(verus_keep_ghost),serde(default, skip_serializing_if = "Option::is_none"))]
    pub output_contract: Option<OutputContract>,
}

#[cfg(verus_keep_ghost)]
pub type MethodView=(Seq<char>,Seq<char>,Seq<char>,Seq<Seq<char>>,Option<(Seq<char>,Seq<char>)>);

#[cfg(verus_keep_ghost)]
impl DeepView for Method {
    type V=MethodView;
    open spec fn deep_view(&self)->MethodView {
        (self.owner@,self.operation@,self.tool@,self.argv.deep_view(),self.output_contract.deep_view())
    }
}
}

#[cfg(not(verus_keep_ghost))]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompiledArtifact {
    path: Vec<u8>,
    sha256: Vec<u8>,
    length: u64,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RegisteredAction {
    pub operation: String,
    pub tool: String,
    pub argv: Vec<String>,
    pub output_contract: Option<OutputContract>,
}

#[cfg(not(verus_keep_ghost))]
/// Published process receipt. Preserve the producer's defaults during replay,
/// including completeness flags on historical inline records.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessResult {
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    pub environment: BTreeMap<String, String>,
    pub environment_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ownership_fds: Option<String>,
    pub stdin_sha256: String,
    pub stdout_bytes: Vec<u8>,
    pub stderr_bytes: Vec<u8>,
    #[serde(default)]
    stdout_complete: bool,
    #[serde(default)]
    stderr_complete: bool,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    pub failure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure_record: Option<ErrorRecord>,
    pub exit_code: i32,
    #[serde(default)]
    owned_work_joined: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit_signal: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub executable: PathBuf,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    launcher_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    child_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "crate::route_wire::timeout_wire::optional::deserialize")]
    timeout_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output_limit_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) launch_original: Option<Value>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Serialize, Deserialize)]
enum ErrorSchema {
    #[serde(rename = "chrono-error/v1")]
    V1,
}
#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorRecord {
    schema: ErrorSchema,
    error: ErrorNode,
}
#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorNode {
    #[serde(rename = "type")]
    error_type: String,
    code: String,
    message: String,
    context: BTreeMap<String, Value>,
    source: Option<Box<ErrorNode>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    traceback: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    related: Vec<RelatedError>,
}
#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelatedError {
    role: String,
    error: ErrorNode,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub program: String,
    pub path: PathBuf,
    pub basename: String,
    pub sha256: String,
    #[serde(serialize_with = "crate::route_wire::timeout_wire::observation")]
    pub version: ProcessResult,
}

verus! {
#[cfg_attr(not(verus_keep_ghost),derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize))]
#[cfg_attr(not(verus_keep_ghost),serde(deny_unknown_fields))]
pub struct Plan {
    pub operations: Vec<String>,
    #[cfg_attr(not(verus_keep_ghost),serde(with = "crate::route_wire::timeout_wire"))]
    pub timeout_seconds: u64,
    pub output_limit_bytes: usize,
    #[cfg_attr(not(verus_keep_ghost),serde(default, skip_serializing_if = "BTreeMap::is_empty"))]
    pub operation_bounds: std::collections::BTreeMap<String, Bounds>,
}

#[cfg_attr(not(verus_keep_ghost),derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize))]
#[cfg_attr(not(verus_keep_ghost),serde(deny_unknown_fields))]
pub struct Bounds {
    #[cfg_attr(not(verus_keep_ghost),serde(with = "crate::route_wire::timeout_wire"))]
    timeout_seconds: u64,
    output_limit_bytes: usize,
}

#[cfg(verus_keep_ghost)]
pub type PlanView=(Seq<Seq<char>>,u64,usize,Map<String,Bounds>);

#[cfg(verus_keep_ghost)]
impl DeepView for Plan {
    type V=PlanView;
    open spec fn deep_view(&self)->PlanView {
        (self.operations.deep_view(),self.timeout_seconds,self.output_limit_bytes,self.operation_bounds@)
    }
}
}

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scheduling {
    max_running: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    priority: Vec<String>,
    resources: Vec<String>,
    claims: BTreeMap<String, Claims>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    resources: Vec<String>,
    outputs: Vec<String>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Execution {
    schema: String,
    pub identity: String,
    pub binding: Value,
    pub root: PathBuf,
    pub environment: BTreeMap<String, String>,
    pub selected: BTreeMap<String, Plan>,
    pub operations: Vec<Operation>,
    pub tools: BTreeMap<String, Tool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduling: Option<Scheduling>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Operation {
    pub method: Method,
    predecessors: BTreeSet<String>,
    #[serde(with = "crate::route_wire::timeout_wire")]
    timeout_seconds: u64,
    pub output_limit_bytes: usize,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    pub plan: String,
    pub operation: String,
    method: String,
    #[serde(serialize_with = "crate::route_wire::timeout_wire::observation")]
    pub process: ProcessResult,
    pub compiler_dependency: Option<Result<Vec<u8>, String>>,
    pub compiler_artifact: Option<Result<CompiledArtifact, String>>,
    digest: String,
}

/// Public execution bounds use JSON numbers in the interoperable range and
/// canonical decimal strings above it so a v1 JCS transport preserves them.
#[cfg(not(verus_keep_ghost))]
pub(crate) mod timeout_wire {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    // verus-boundary c2abc40338addf353b4b0faaa44be16ae763d78f3879375b1ec3712fa0e10ee9 Write a Serde integer or decimal string as selected by decimal_timeout.
    pub fn serialize<S: Serializer>(seconds: &u64, s: S) -> Result<S::Ok, S::Error> {
        if !super::decimal_timeout(*seconds) {
            s.serialize_u64(*seconds)
        } else {
            s.collect_str(seconds)
        }
    }

    // verus-boundary c16b300697eb6249254ff8a70616a78c4716931e19d8572e3c1551438d2ddda0 Serialize the native process record using decimal_timeout for large timeouts.
    pub fn observation<S: Serializer>(
        process: &crate::route_wire::ProcessResult,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        use serde::Serialize;
        if let Some(seconds) = process
            .timeout_seconds
            .filter(|n| super::decimal_timeout(*n))
        {
            let mut value = serde_json::to_value(process).map_err(serde::ser::Error::custom)?;
            value["timeout_seconds"] = serde_json::Value::String(seconds.to_string());
            value.serialize(s)
        } else {
            process.serialize(s)
        }
    }

    pub mod optional {
        use super::*;
        #[derive(Deserialize)]
        struct Wrapped(#[serde(deserialize_with = "super::deserialize")] u64);

        // verus-boundary 9187af3605138b352b009dcbf6eed2265705d1085de72fb31dfe709e15e5169c Decode a nullable Serde field through the same timeout wire parser.
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
            Ok(Option::<Wrapped>::deserialize(d)?.map(|wrapped| wrapped.0))
        }
    }

    // verus-boundary ab00b4a745d0ff61af4e9cc495484ddb0af50ce1036d7a332d8145ffa9c58ed7 Parse a Serde number or string, checking decimal rendering with canonical_timeout.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Timeout {
            Number(u64),
            Decimal(String),
        }
        match Timeout::deserialize(d)? {
            Timeout::Number(value) => Ok(value),
            Timeout::Decimal(text) => text
                .parse::<u64>()
                .ok()
                .filter(|n| super::canonical_timeout(*n, &n.to_string(), &text))
                .ok_or_else(|| D::Error::custom("invalid exact timeout")),
        }
    }
}

#[cfg(not(verus_keep_ghost))]
use vstd::prelude::verus;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

verus! {
pub fn canonical_timeout(n: u64, decimal: &str, supplied: &str) -> (ok: bool)
    ensures ok == (n as int >= 9007199254740992 && decimal@ == supplied@),
{
    decimal_timeout(n) && decimal == supplied
}

/// Only JSON's interoperable integer range can use a number token on the v2 wire.
pub fn decimal_timeout(seconds: u64) -> (use_text: bool)
    ensures use_text == (seconds as int >= 9007199254740992),
{ seconds >= 9007199254740992u64 }
}
