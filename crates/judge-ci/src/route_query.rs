//! Read scoped operation declarations and tool observations from the host's routes release.
#[cfg(not(verus_keep_ghost))]
use super::route_wire::{Execution, Operation};
#[cfg(not(verus_keep_ghost))]
use crate::Snapshot;
#[cfg(not(verus_keep_ghost))]
use crate::route_wire::Tool;
#[cfg(not(verus_keep_ghost))]
use crate::route_wire::{Method, Plan};
#[cfg(not(verus_keep_ghost))]
use serde::{Deserialize, Serialize};
#[cfg(not(verus_keep_ghost))]
use serde_json::{Value, json};
#[cfg(not(verus_keep_ghost))]
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::Stdio,
};

#[cfg(not(verus_keep_ghost))]
#[derive(Serialize)]
pub(super) struct Graph<'a> {
    pub selected: &'a BTreeSet<String>,
    pub plans: &'a BTreeMap<String, Plan>,
    pub methods: &'a BTreeMap<String, Vec<Method>>,
    pub execute: &'a BTreeMap<String, String>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ordered {
    pub selected: BTreeMap<String, Plan>,
    pub operations: Vec<Operation>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FullOperations {
    selected: BTreeMap<String, Plan>,
    pub operations: Vec<Operation>,
    pub methods: BTreeMap<String, Vec<Method>>,
    pub required_units: Option<Vec<String>>,
}

/// Schedule and collect against the same interpreted endpoint, including retired bindings.
#[cfg(not(verus_keep_ghost))]
// verus-boundary dc5cfc0aa2aaebbb5f30431634ee6bc8de90d136a364925c906216c3eefba8d2 Decode the full route response and pass its ordered key, plan and assignment comparisons to selected_plans and required_units.
pub(super) fn full_operations(
    root: &Path,
    query: &crate::impact_query::Query<'_>,
    filemap: &Value,
    projects: &Value,
    actions: &BTreeMap<String, Vec<String>>,
    selected: &BTreeSet<String>,
    execution_units: Option<&Value>,
) -> Result<FullOperations, String> {
    let response: FullOperations = query.read(
        "chrono-judge-routes",
        "full-operations-v1",
        &json!({"selected":selected, "test_operations":actions, "filemap":filemap,
            "projects":projects, "execution_units":execution_units}),
    )?;
    selected_plans(response.selected.keys().eq(selected.iter()), true)
        .map_err(ReplyMismatch::message)?;
    for (test, plan) in &response.selected {
        let declared: Plan = serde_json::from_value(filemap["execution_plans"][test].clone())
            .map_err(|error| error.to_string())?;
        selected_plans(true, plan == &declared).map_err(ReplyMismatch::message)?;
    }
    let expected_units = execution_units
        .map(|block| {
            let units = serde_json::from_value(block["units"].clone())
                .map_err(|error| error.to_string())?;
            crate::units::required(root, &units, selected)
        })
        .transpose()?;
    required_units(&expected_units, &response.required_units).map_err(ReplyMismatch::message)?;
    Ok(response)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 4bfd92b0c488806511ad19197ae971d3cb855070ed7498b1a0fece466b99e16e Read the optional registered program from JSON and resolve it in the host filesystem.
pub(super) fn installed(
    root: &Path,
    tools: &BTreeMap<String, Value>,
    name: &str,
) -> Result<PathBuf, String> {
    let program = match tools.get(name) {
        Some(tool) => tool["program"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("invalid registered {name} program"))?,
        None => name,
    };
    crate::files::resolve_program(root, program, None)
}

#[cfg(not(verus_keep_ghost))]
impl Graph<'_> {
    // verus-boundary 833dcdbf1640ec0498a754888d47f2aead02fd185012dd0a99b6c3ae0876b6dc Compare ordered map keys and native Plan values for selected_plans.
    fn check_selection(&self, selected: &BTreeMap<String, Plan>) -> Result<(), ReplyMismatch> {
        let keys_match = selected.keys().eq(self.selected.iter());
        let plans_match = keys_match
            && selected
                .iter()
                .all(|(id, plan)| self.plans.get(id) == Some(plan));
        selected_plans(keys_match, plans_match)
    }

    // verus-boundary fc8eafbd368eaffe8758647dac7d222c16d6e9d3bf14d1a025b650c00e678e36 Read scoped operations from the installed routes process and call check_selection on its native plan map.
    pub fn ordered(
        &self,
        root: &Path,
        program: &Path,
        binding: Option<&Value>,
    ) -> Result<Ordered, String> {
        let result: Ordered = read(
            root,
            program,
            "scoped-operations-v1",
            &json!({"graph":self,"binding":binding}),
        )?;
        self.check_selection(&result.selected)
            .map_err(ReplyMismatch::message)?;
        Ok(result)
    }

    // verus-boundary 727feffb93926c599ac6f7af5ee0da1651e09262c7fed6fb1033498afacb1458 Encode the scheduling request, replay the scoped plan, and pass canonical Path and native plan comparisons to prepared_plan.
    pub fn prepare(
        &self,
        root: &Path,
        snapshot: &Snapshot,
        binding: Value,
        report_path: &str,
        declarations: &Value,
        environment: &BTreeMap<String, String>,
        reused: &BTreeMap<String, Tool>,
    ) -> Result<Execution, String> {
        let program = installed(root, &snapshot.tools, "chrono-judge-routes")?;
        let request = json!({"graph":self,"binding":binding,"report_path":report_path,"declarations":declarations,
            "environment":environment,"reused":reused,"scheduling":snapshot.scheduling});
        let plan: Execution = read(root, &program, "prepare-scoped-plan-v1", &request)?;
        check_scoped_plan(root, &program, &plan, &binding, report_path)?;
        let root_matches = plan.root == root.canonicalize().map_err(|e| e.to_string())?;
        let selection_matches = root_matches && self.check_selection(&plan.selected).is_ok();
        prepared_plan(
            root_matches,
            selection_matches,
            plan.scheduling == snapshot.scheduling,
        )
        .map_err(ReplyMismatch::message)?;
        Ok(plan)
    }
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanIdentity {
    plan: String,
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 2eb25b64c28297931d8a59223faa75732ec6e45d0672bbb065b02e8b9e8c1b61 Decode the route process replay and translate plan_identity to its protocol message.
pub(super) fn check_scoped_plan(
    root: &Path,
    program: &Path,
    plan: &Execution,
    binding: &Value,
    report_path: &str,
) -> Result<(), String> {
    let reply: PlanIdentity = read(
        root,
        program,
        "check-scoped-plan-v1",
        &json!({"plan":plan, "binding":binding, "report_path":report_path}),
    )?;
    plan_identity(&plan.identity, &reply.plan).map_err(|error| error.message().into())
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptChecks {
    plan: String,
    operations: BTreeMap<String, Option<String>>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Serialize)]
pub struct Replay<'a, P, T> {
    plan: &'a P,
    receipts: BTreeMap<&'a str, &'a T>,
}

/// One replay for all receipts. The caller still reports the first error in plan order.
#[cfg(not(verus_keep_ghost))]
// verus-boundary c559f129d4ca73589a80b412f715aa782b799b867e8aa2b69950795ea5f0a60d Collect successful pairs into the wire map, request one typed replay and supply its plan and every key lookup to receipt_operations.
pub fn check_receipts<'a, P, T, S>(
    plan: &'a P,
    identity: &str,
    operations: &[S],
    name: impl Fn(&S) -> &str,
    receipts: Vec<(&'a str, &'a T)>,
    query: impl FnOnce(&str, &Replay<'a, P, T>) -> Result<ReceiptChecks, String>,
) -> Result<BTreeMap<String, Option<String>>, String> {
    let reply = query(
        "check-plan-receipts-v1",
        &Replay {
            plan,
            receipts: receipts.into_iter().collect(),
        },
    )?;
    receipt_operations(
        identity,
        &reply.plan,
        operations,
        reply.operations.len(),
        |op| reply.operations.contains_key(name(op)),
    )
    .map_err(ReplyMismatch::message)?;
    Ok(reply.operations)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 92208d04981d28447875459161d62511788b91150c9004765fa03ad642181330 Capture the executable identity, run the routes process with a concurrent JSON writer and decode its response.
pub(super) fn read<T: serde::de::DeserializeOwned>(
    root: &Path,
    program: &Path,
    operation: &str,
    request: &(impl Serialize + Sync),
) -> Result<T, String> {
    let digest = crate::files::file_identity(program)?.0;
    // Each tool observation has its own registered bounds. Join the complete
    // preparation even when a plan must observe several tools in sequence.
    let mut command = crate::storage::command(&crate::observed::installed(root)?, program)?;
    command
        .arg(operation)
        .current_dir(root)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| format!("start {}: {e}", program.display()))?;
    let stdin = child.stdin.take().unwrap();
    let (output, sent) = std::thread::scope(|scope| {
        let writer = scope.spawn(|| serde_json::to_writer(stdin, &request));
        (child.wait_with_output(), writer.join())
    });
    let output = output.map_err(|e| e.to_string())?;
    if !output.status.success() {
        let reason = String::from_utf8_lossy(&output.stderr);
        return Err(if reason.is_empty() {
            format!("routes {operation} {}", output.status)
        } else {
            reason.strip_suffix('\n').unwrap_or(&reason).to_owned()
        });
    }
    sent.map_err(|_| "routes request writer panicked")?
        .map_err(|e| e.to_string())?;
    if !equal_text(&crate::files::file_identity(program)?.0, &digest) {
        return Err("E_PLAN_BINDING: routes executable changed".into());
    }
    crate::codec::decode(&output.stdout)
}

#[cfg(not(verus_keep_ghost))]
#[derive(Serialize)]
pub(super) struct SourceEndpoint<'a> {
    pub commit: &'a str,
    pub filemap: &'a Value,
    pub projects: &'a Value,
    pub artifacts: Vec<String>,
}

#[cfg(not(verus_keep_ghost))]
impl<'a> SourceEndpoint<'a> {
    // verus-boundary 4f3d71ccda55a8ea1665f8ff2a379a32a5a00405d99a93388714c3a0c4218294 Borrow deserialized snapshot documents and copy artifact paths into a scoped wire endpoint.
    pub fn scoped(commit: &'a str, snapshot: &'a Snapshot) -> Self {
        Self {
            commit,
            filemap: &snapshot.filemap,
            projects: &snapshot.registry,
            artifacts: snapshot.policy.artifacts.clone(),
        }
    }

    // verus-boundary 43fbca1750faa17c55466404c975ba90776c899966b078fe0c80fd1eacc027d1 Request artifact directories from the runner for the supplied registered documents.
    pub fn registered(
        root: &Path,
        commit: &'a str,
        config: &'a Value,
        filemap: &'a Value,
        projects: &'a Value,
    ) -> Result<Self, String> {
        Ok(Self {
            commit,
            filemap,
            projects,
            artifacts: crate::runtime_session::Session::query(
                root,
                "judge-evidence-v1",
                json!({"operation":"artifact-directories", "config":config}),
            )?,
        })
    }
}

/// The route planner owns proof admission. Keep its real Git observations in the
/// same sequence as the caller's facts, and accept them only for the same binding.
#[cfg(not(verus_keep_ghost))]
// verus-boundary fb4feb106ed26529b3f7c8914b93abe34117924967457d3d349af054729fea59 Serialize source-plan-v1 using adoption_allowed and forward the typed process reply to GitEvidence::admit.
pub(super) fn source_plan(
    query: &crate::impact_query::Query<'_>,
    program: &str,
    config: &str,
    adoption: Option<Value>,
    previous: Option<SourceEndpoint<'_>>,
    candidate: SourceEndpoint<'_>,
    affected: &BTreeSet<String>,
    methods: &BTreeMap<String, Vec<Method>>,
    operations: &[Operation],
    facts: &Value,
    evidence: &mut crate::source_observations::GitEvidence,
) -> Result<(), String> {
    let (binding, offset) = crate::source_observations::binding(facts)?;
    let git = offset.map(|_| json!({"config":config, "git_facts":binding}));
    let mut request = json!({
        "git":git, "previous":previous, "candidate":candidate, "affected":affected,
        "methods":methods, "operations":operations
    });
    if let Some(adoption) = adoption {
        if !adoption_allowed(previous.is_some(), offset.is_some()) {
            return Err("E_PLAN_BINDING: adoption requires a bound first registration".into());
        }
        request["adoption"] = adoption;
    }
    let reply = query.read(program, "source-plan-v1", &request)?;
    evidence.admit(
        previous.map(|e| e.commit),
        candidate.commit,
        &binding,
        offset,
        reply,
    )
}

#[cfg(verus_keep_ghost)]
use super::verified_text::equal_text;
#[cfg(not(verus_keep_ghost))]
use crate::verified_collection::verified_text::equal_text;
use vstd::prelude::*;

verus! {
pub fn adoption_allowed(has_previous: bool, bound: bool) -> (ok: bool)
    ensures ok == (!has_previous && bound),
{
    bound && !has_previous
}

impl ReplyMismatch {
    fn message(self) -> (error: &'static str)
        ensures error == match self {
            Self::Selection => "E_PLAN_BINDING: routes selected different test plans",
            Self::RequiredUnits => "E_UNIT_ASSIGNMENT: routes returned different required units",
            Self::PreparedPlan => "E_PLAN_BINDING: prepared plan differs from request",
            Self::PlanIdentity => "E_PLAN_IDENTITY: routes returned a different plan",
            Self::ReceiptOperations => "E_PLAN_BINDING: routes returned different receipt operations",
        },
    {
        match self {
            Self::Selection => "E_PLAN_BINDING: routes selected different test plans",
            Self::RequiredUnits => "E_UNIT_ASSIGNMENT: routes returned different required units",
            Self::PreparedPlan => "E_PLAN_BINDING: prepared plan differs from request",
            Self::PlanIdentity => "E_PLAN_IDENTITY: routes returned a different plan",
            Self::ReceiptOperations => {
                "E_PLAN_BINDING: routes returned different receipt operations"
            }
        }
    }
}

pub enum ReplyMismatch {
    Selection,
    RequiredUnits,
    PreparedPlan,
    PlanIdentity,
    ReceiptOperations,
}

/// The native adapters compare keys from ordered collections and the typed plans they decoded.
pub fn selected_plans(keys_match: bool, plans_match: bool) -> (result: Result<(), ReplyMismatch>)
    ensures result == if keys_match && plans_match { Ok(()) } else { Err(ReplyMismatch::Selection) },
{
    if keys_match && plans_match { Ok(()) } else { Err(ReplyMismatch::Selection) }
}

/// A prepared reply must bind all three observations after the identity replay succeeds.
pub fn prepared_plan(root_matches: bool, selection_matches: bool, scheduling_matches: bool)
    -> (result: Result<(), ReplyMismatch>)
    ensures result == if root_matches && selection_matches && scheduling_matches {
        Ok(())
    } else {
        Err(ReplyMismatch::PreparedPlan)
    },
{
    if root_matches && selection_matches && scheduling_matches {
        Ok(())
    } else {
        Err(ReplyMismatch::PreparedPlan)
    }
}

pub open spec fn same_unit_sequence(want: Seq<String>, got: Seq<String>) -> bool {
    want.len() == got.len()
        && forall|i: int| 0 <= i < want.len()
            ==> (#[trigger] want[i])@ == got[i]@
}

fn unit_sequence_matches(want: &[String], got: &[String]) -> (matches: bool)
    ensures matches == same_unit_sequence(want@, got@),
{
    if want.len() != got.len() { return false; }
    let mut i = 0;
    while i < want.len()
        invariant i <= want.len(), want.len() == got.len(),
            forall|j: int| 0 <= j < i ==> (#[trigger] want@[j])@ == got@[j]@,
        decreases want.len() - i,
    {
        if !equal_text(want[i].as_str(), got[i].as_str()) {
            proof {
                assert(!same_unit_sequence(want@, got@)) by {
                    if same_unit_sequence(want@, got@) {
                        assert(want@[i as int]@ == got@[i as int]@);
                    }
                }
            }
            return false;
        }
        i += 1;
    }
    true
}

pub fn required_units(expected: &Option<Vec<String>>, actual: &Option<Vec<String>>)
    -> (result: Result<(), ReplyMismatch>)
    ensures result == if match (expected, actual) {
        (None, None) => true,
        (Some(want), Some(got)) => same_unit_sequence(want@, got@),
        _ => false,
    } { Ok(()) } else { Err(ReplyMismatch::RequiredUnits) },
{
    let matches = match (expected, actual) {
        (None, None) => true,
        (Some(want), Some(got)) => unit_sequence_matches(want.as_slice(), got.as_slice()),
        _ => false,
    };
    if matches { Ok(()) } else { Err(ReplyMismatch::RequiredUnits) }
}

pub fn plan_identity(expected: &str, actual: &str) -> (result: Result<(), ReplyMismatch>)
    ensures result == if expected@ == actual@ { Ok(()) } else { Err(ReplyMismatch::PlanIdentity) },
{
    if equal_text(expected, actual) { Ok(()) } else { Err(ReplyMismatch::PlanIdentity) }
}

/// Each replay must name the requested plan and have the same number of operation keys.
pub fn receipt_header(expected: &str, actual: &str, planned: usize, returned: usize) -> (bound: bool)
    ensures bound == (expected@ == actual@ && planned == returned),
{
    equal_text(expected, actual) && planned == returned
}

/// Check the header before looking up every planned operation in the reply map.
pub fn receipt_operations<T, F>(expected: &str, actual: &str, planned: &[T], returned: usize, present: F)
    -> (result: Result<(), ReplyMismatch>)
    where F: Fn(&T) -> bool,
    requires forall|row: &T| present.requires((row,)),
    ensures match result {
        Ok(()) => expected@ == actual@ && planned.len() == returned
            && forall|i: int| 0 <= i < planned.len()
                ==> #[trigger] present.ensures((&planned@[i],), true),
        Err(ReplyMismatch::ReceiptOperations) => expected@ != actual@ || planned.len() != returned
            || exists|i: int| 0 <= i < planned.len()
                && #[trigger] present.ensures((&planned@[i],), false),
        _ => false,
    },
{
    if !receipt_header(expected, actual, planned.len(), returned) {
        return Err(ReplyMismatch::ReceiptOperations);
    }
    let mut i = 0;
    while i < planned.len()
        invariant i <= planned.len(), forall|row: &T| present.requires((row,)),
            forall|j: int| 0 <= j < i ==> #[trigger] present.ensures((&planned@[j],), true),
        decreases planned.len() - i,
    {
        if !present(&planned[i]) {
            return Err(ReplyMismatch::ReceiptOperations);
        }
        i += 1;
    }
    Ok(())
}
}
