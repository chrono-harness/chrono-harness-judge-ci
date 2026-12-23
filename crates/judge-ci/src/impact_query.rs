#[cfg(not(verus_keep_ghost))]
use crate::Policy;
#[cfg(not(verus_keep_ghost))]
use crate::observed::CommandSpec;
#[cfg(not(verus_keep_ghost))]
use serde::{Deserialize, Serialize, de::DeserializeOwned};
#[cfg(not(verus_keep_ghost))]
use serde_json::Value;
#[cfg(not(verus_keep_ghost))]
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[cfg(not(verus_keep_ghost))]
#[derive(Serialize)]
pub(crate) struct Edge<'a> {
    pub from: &'a str,
    pub kind: &'a str,
    pub to: &'a str,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Finding {
    code: String,
    level: String,
    message: String,
    delta_refs: Vec<String>,
    causes: Vec<String>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reachability {
    pub selected_tests: BTreeSet<String>,
    pub reached: BTreeSet<String>,
    pub edges: Vec<Value>,
    pub closure: Option<Value>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Obligations {
    pub tests: Vec<String>,
    pub retired_tests: Vec<String>,
    pub findings: Vec<Finding>,
    pub reached: BTreeSet<String>,
    pub changed_paths: Option<Vec<String>>,
    pub git_facts: Value,
}

#[cfg(not(verus_keep_ghost))]
impl Obligations {
    // verus-boundary c2d8b642557b3e825a17feee1da08cd6cf140f7b71b71df2fe990359f55bb48f Extract Serde finding levels for has_error and preserve the original findings in its diagnostic.
    pub fn require_valid(&self, error: &str) -> Result<(), String> {
        if has_error(
            &self
                .findings
                .iter()
                .map(|f| f.level.as_str())
                .collect::<Vec<_>>(),
        ) {
            return Err(format!(
                "{error}: {}",
                serde_json::to_string(&self.findings).map_err(|e| e.to_string())?
            ));
        }
        Ok(())
    }
}

#[cfg(not(verus_keep_ghost))]
pub type Invoke<'a> =
    dyn Fn(&Path, CommandSpec, &[u8]) -> Result<(i32, Vec<u8>, Vec<u8>), String> + Sync + 'a;

#[cfg(not(verus_keep_ghost))]
pub struct Query<'a> {
    pub(crate) invoke: &'a Invoke<'a>,
    root: &'a Path,
    timeout: u64,
    limit: usize,
    env: BTreeMap<String, String>,
}

#[cfg(not(verus_keep_ghost))]
impl<'a> Query<'a> {
    // verus-boundary 547db6b7a99ff02d594ff0fa8eebc61999a99c41942c6ba302afe3bf28ae173e Bind policy time and output limits to the native search path.
    pub fn scoped(root: &'a Path, policy: &Policy) -> Result<Self, String> {
        Ok(Self {
            invoke: &run_bound,
            root,
            timeout: policy.operation_timeout_seconds,
            limit: policy.operation_output_limit_bytes,
            env: search_path()?,
        })
    }

    // verus-boundary 2da180722a1c912fec2818046e1c5b1b679343b465855277cebd0239b5ab7a79 Decode protocol limits from JSON and capture the process search path.
    pub fn full(root: &'a Path, config: &Value) -> Result<Self, String> {
        Ok(Self {
            invoke: &run_bound,
            root,
            env: search_path()?,
            timeout: config["protocol"]["timeout_seconds"]
                .as_u64()
                .ok_or("missing full query timeout")?,
            limit: config["protocol"]["stdout_limit_bytes"]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or("missing full query output limit")?,
        })
    }

    /// Only endpoint scheduling observes the host environment afresh. Pass
    /// precisely the non-null inherited inputs from CI's bound Git reader.
    // verus-boundary 3b5c8820cd4de74dab5b398e8824dc274452e39362918d5561ec1b8b56facbe4 Decode the optional inherited map as unique keys in reverse order for apply_inherited.
    pub fn with_git_environment(mut self, observation: &Value) -> Result<Self, String> {
        if !observation.is_null() {
            let inherited: BTreeMap<String, Option<String>> =
                serde_json::from_value(observation["environment"]["inherited"].clone())
                    .map_err(|e| e.to_string())?;
            apply_inherited(&mut self.env, inherited.into_iter().rev().collect());
        }
        Ok(self)
    }

    // verus-boundary 9fa1b9debbec470a8ba897b6c2310aabb4e2632a05c84e22ef0956b622e49741 Pass the scoped process callback to read_with, using the same launch owner for registered full queries.
    pub fn read<T: DeserializeOwned>(
        &self,
        program: &str,
        operation: &str,
        request: &Value,
    ) -> Result<T, String> {
        self.read_with(program, operation, request, |command, input| {
            (self.invoke)(self.root, command, input)
        })
    }

    // verus-boundary 0a32f94c32be597ad3a6cc37bc75aa0708e20ff8191d81dad81f6ceefdfb5ad8 Serialize the command with output_limit and decode the bytes admitted by query_stream.
    pub fn read_with<T: DeserializeOwned>(
        &self,
        program: &str,
        operation: &str,
        request: &Value,
        invoke: impl FnOnce(CommandSpec, &[u8]) -> Result<(i32, Vec<u8>, Vec<u8>), String>,
    ) -> Result<T, String> {
        let command = CommandSpec {
            program: program.into(),
            args: vec![operation.into()],
            env: self.env.clone(),
            timeout_seconds: self.timeout,
            output_limit_bytes: output_limit(operation, self.limit),
        };
        let input = serde_json::to_vec(request).map_err(|e| e.to_string())?;
        let (exit, stdout, stderr) = invoke(command, &input)?;
        let stdout = query_stream(exit, stdout, stderr).map_err(|stderr| {
            String::from_utf8(stderr).map_or_else(
                |error| error.to_string(),
                |cause| format!("{program} {operation} exited {exit}: {}", cause.trim_end()),
            )
        })?;
        crate::codec::decode(&stdout)
    }
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary d517836cf96e571f398b7030c2c22665188e638adf5dd21e22c126f8a716d62e Read the OS search path as a UTF-8 process input.
fn search_path() -> Result<BTreeMap<String, String>, String> {
    Ok(BTreeMap::from([(
        "PATH".into(),
        std::env::var("PATH").map_err(|e| e.to_string())?,
    )]))
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 6e10d62acd729c19dc3f5e5d3e42682bc4b5bed869b91ec3780d0b33de5582cf Resolve and hash the executable, run the installed observer and send its failure and child output to process_streams.
pub(crate) fn run_bound(
    root: &Path,
    mut command: CommandSpec,
    input: &[u8],
) -> Result<(i32, Vec<u8>, Vec<u8>), String> {
    let path = crate::files::resolve_program(root, &command.program, None)?;
    let digest = crate::files::file_identity(&path)?.0;
    command.program = path.to_str().ok_or("non-UTF8 query executable")?.into();
    let runner = crate::observed::installed(root)?;
    let output = crate::observed::run(
        root,
        &runner,
        &command,
        input,
        &digest,
        std::time::Duration::from_secs(command.timeout_seconds),
    )?;
    process_streams(
        output.failure,
        (output.exit_code, output.stdout_bytes, output.stderr_bytes),
    )
}

use vstd::prelude::*;
verus! {
type Inherited = (String,Option<String>);

spec fn with_inherited(env:Map<Seq<char>,Seq<char>>,rows:Seq<Inherited>) -> Map<Seq<char>,Seq<char>>
    decreases rows.len(),
{
    if rows.len()==0 { env } else {
        let (k,v)=rows.last();
        let next=match v { Some(s) => env.insert(k@,s@), None => env.remove(k@) };
        with_inherited(next,rows.drop_last())
    }
}

/// Consume the bindings without cloning potentially large input strings.
/// An explicit null removes a key. An empty string remains a value.
fn apply_inherited(env:&mut std::collections::BTreeMap<String,String>, mut rows:Vec<Inherited>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(old(env)),
    ensures final(env).deep_view() == with_inherited(old(env).deep_view(),rows@),
{
    let ghost goal=with_inherited(env.deep_view(),rows@);
    while !rows.is_empty()
        invariant vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(env),
            with_inherited(env.deep_view(),rows@)==goal,
        decreases rows.len(),
    {
        let ghost before=rows@;
        let (key,value)=rows.pop().unwrap();
        match value {
            Some(text) => { env.insert(key,text); },
            None => { env.remove(&key); },
        }
        assert(rows@ =~= before.drop_last());
    }
}

/// A runner failure takes precedence even when the child produced decodable bytes.
pub fn process_streams<T>(failure:Option<String>, streams:T) -> (out:Result<T,String>)
    ensures out == match failure { Some(error) => Err(error), None => Ok(streams) },
{
    match failure { Some(error) => Err(error), None => Ok(streams) }
}

/// Tree projections, impact closures and source plans can cover every path.
pub fn output_limit(operation: &str, configured: usize) -> (limit: usize)
    ensures limit == if operation@ == "filemap-tree-view-v1"@ || operation@ == "closure-v1"@
        || operation@ == "source-plan-v1"@ { 67108864usize } else { configured },
{
    if operation == "filemap-tree-view-v1" || operation == "closure-v1" || operation == "source-plan-v1" {
        64 * 1024 * 1024
    } else { configured }
}

pub fn has_error(levels: &[&str]) -> (reject: bool)
    ensures reject == (exists|i:int| 0 <= i < levels.len() && (#[trigger] levels@[i])@ == "error"@),
{
    let mut i = 0usize;
    while i < levels.len()
        invariant i <= levels.len(), forall|j:int| 0 <= j < i ==> (#[trigger] levels@[j])@ != "error"@,
        decreases levels.len() - i,
    {
        if levels[i] == "error" { return true; }
        i += 1;
    }
    false
}

/// Only the successful child produces the stdout which may be decoded.
pub fn query_stream(exit: i32, stdout: Vec<u8>, stderr: Vec<u8>)
    -> (reply: Result<Vec<u8>, Vec<u8>>)
    ensures reply == if exit == 0 { Ok(stdout) } else { Err(stderr) },
{
    if exit == 0 { Ok(stdout) } else { Err(stderr) }
}
}
