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
pub struct Ordered {
    pub(super) selected: BTreeMap<String, Plan>,
    pub(super) operations: Vec<Operation>,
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
// verus-boundary fd552e0f620ac22364a4e2b048496b8cc8294483d97f1f68c4d6242534ddcde5 Decode the full reply, project ordered map entries and bind FILEMAP decoding and the optional evidence query to check_full_reply.
pub(super) fn full_operations(
    root: &Path,
    query: &crate::impact_query::Query<'_>,
    filemap: &Value,
    projects: &Value,
    actions: &BTreeMap<String, Vec<String>>,
    selected: &BTreeSet<String>,
    execution_units: Option<&Value>,
) -> Result<FullOperations, String> {
    let response = query.read::<FullOperations>(
        "chrono-judge-routes",
        "full-operations-v1",
        &json!({"selected":selected, "test_operations":actions, "filemap":filemap,
            "projects":projects, "execution_units":execution_units}),
    );
    admit_ordered(response, |reply| {
        let rows: Vec<_> = reply.selected.iter().collect();
        check_full_reply(
            reply.selected.keys().eq(selected.iter()),
            rows.len(),
            |index| {
                let (test, plan) = rows[index];
                let declared: Plan =
                    serde_json::from_value(filemap["execution_plans"][test].clone())
                        .map_err(|error| error.to_string())?;
                Ok(plan == &declared)
            },
            execution_units,
            |block| {
                let units = serde_json::from_value(block["units"].clone())
                    .map_err(|error| error.to_string())?;
                crate::units::required(root, &units, selected)
            },
            &reply.required_units,
        )
    })
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 94869396ef464c2e94fb8c84a239e14bf41114c4f64045db6343a6f51779e30f Supply optional JSON registration to registered_program and resolve the accepted executable on the host.
pub(super) fn installed(
    root: &Path,
    tools: &BTreeMap<String, Value>,
    name: &str,
) -> Result<PathBuf, String> {
    let program = registered_program(name, tools.get(name).map(|tool| tool["program"].as_str()))
        .ok_or_else(|| format!("invalid registered {name} program"))?;
    crate::files::resolve_program(root, program, None)
}

#[cfg(not(verus_keep_ghost))]
impl Graph<'_> {
    // verus-boundary 65bb63afe8dc6bb0577a6f29847cd438cc6d39d540fa69bbf58e0205b380687b Project ordered map keys and typed Plan equality into selection_rows.
    fn check_selection(&self, selected: &BTreeMap<String, Plan>) -> Result<(), ReplyMismatch> {
        let expected: Vec<_> = self.selected.iter().map(String::as_str).collect();
        let actual: Vec<_> = selected.iter().collect();
        selection_rows(&expected, &actual, |id, plan| {
            self.plans.get(id) == Some(plan)
        })
    }

    // verus-boundary 0b931481b60511bbbd70035c6b18b2db92c1563c7b3487f0107b857011675195 Send the scoped graph and binding through the routes callback and pass the original reply through admit_ordered and check_selection.
    pub fn ordered(
        &self,
        root: &Path,
        program: &Path,
        binding: Option<&Value>,
        request: impl FnOnce(&Path, &Path, &str, &Value) -> Result<Ordered, String>,
    ) -> Result<Ordered, String> {
        let result = request(
            root,
            program,
            "scoped-operations-v1",
            &json!({"graph":self,"binding":binding}),
        );
        admit_ordered(result, |reply| {
            self.check_selection(&reply.selected)
                .map_err(|error| error.message().to_string())
        })
    }

    // verus-boundary 16c539acc0dbfe3ee3cbba9e306ddb206cd1ba1109f7686a25597d7bf7d74170 Encode the scheduling request and replay its identity before accept_preparation consults the canonical host root, selection and scheduling.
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
        accept_preparation(
            check_scoped_plan(
                &plan,
                &plan.identity,
                &binding,
                report_path,
                |operation, request| read(root, &program, operation, request),
            ),
            || Ok(plan.root == root.canonicalize().map_err(|e| e.to_string())?),
            || self.check_selection(&plan.selected).is_ok(),
            plan.scheduling == snapshot.scheduling,
        )?;
        Ok(plan)
    }
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanIdentity {
    plan: String,
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 1cb9a893b4c0fbb4d6fce9c7628e778dd2837933df62d65fbfbf7a24f41bfd56 Pass the serialized plan, binding and report path to the scoped replay query and translate plan_identity to its protocol error.
pub fn check_scoped_plan(
    plan: &impl Serialize,
    identity: &str,
    binding: &Value,
    report_path: &str,
    query: impl FnOnce(&str, &Value) -> Result<PlanIdentity, String>,
) -> Result<(), String> {
    let reply = query(
        "check-scoped-plan-v1",
        &json!({"plan":plan, "binding":binding, "report_path":report_path}),
    )?;
    plan_identity(identity, &reply.plan).map_err(|error| error.message().into())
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
// verus-boundary 202fa0487b822bf41aff63b092c4337f2227f2cbfd18202635e3e2981d964851 Bind one Routes exchange to the registered process, join its writer and consume successful, identity-checked replies through accept_reply.
pub(super) fn read<T: serde::de::DeserializeOwned>(
    root: &Path,
    program: &Path,
    operation: &str,
    request: &(impl Serialize + Sync),
) -> Result<T, String> {
    let digest = crate::files::file_identity(program)?.0;
    let bytes = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    let exchange = chrono_bulk::Exchange::new(
        operation,
        &bytes,
        67_108_864,
        67_108_864,
        chrono_bulk::MAX_BYTES,
        chrono_bulk::MAX_BYTES,
    )?;
    let mut environment = BTreeMap::new();
    exchange.configure(&mut environment);
    // Each tool observation has its own registered bounds. Join the complete
    // preparation even when a plan must observe several tools in sequence.
    let mut command = crate::storage::command_with_environment(
        &crate::observed::installed(root)?,
        program,
        Some(&environment),
    )?;
    command
        .arg(operation)
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| format!("start {}: {e}", program.display()))?;
    use std::io::Write;
    let mut stdin = child.stdin.take().unwrap();
    let input = exchange.input(&bytes);
    let (output, sent) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || stdin.write_all(input));
        (child.wait_with_output(), writer.join())
    });
    let output = output.map_err(|e| e.to_string())?;
    accept_reply(
        output.status.success(),
        || {
            let reason = String::from_utf8_lossy(&output.stderr);
            if reason.is_empty() {
                format!("routes {operation} {}", output.status)
            } else {
                reason.strip_suffix('\n').unwrap_or(&reason).to_owned()
            }
        },
        || {
            sent.map_err(|_| "routes request writer panicked")?
                .map_err(|e| e.to_string())
        },
        &digest,
        || Ok(crate::files::file_identity(program)?.0),
        || crate::codec::decode(&exchange.finish(output.stdout)?),
    )
}

#[cfg(not(verus_keep_ghost))]
#[derive(Serialize)]
pub struct SourceEndpoint<'a> {
    pub commit: &'a str,
    pub filemap: &'a Value,
    pub projects: &'a Value,
    pub artifacts: Vec<String>,
}

#[cfg(not(verus_keep_ghost))]
impl<'a> SourceEndpoint<'a> {
    // verus-boundary 754db1aca137390d4191046ba003ed7c77c63de2ae40756b2f2531124d03ee25 Borrow deserialized snapshot documents and copy artifact paths into a scoped wire endpoint.
    pub(super) fn scoped(commit: &'a str, snapshot: &'a Snapshot) -> Self {
        Self {
            commit,
            filemap: &snapshot.filemap,
            projects: &snapshot.registry,
            artifacts: snapshot.policy.artifacts.clone(),
        }
    }

    // verus-boundary c1bfc3425d3c09eb43e096508bd603a8c9356ee8ff4eaa60e1ca3c3d0825f641 Query each endpoint's artifact directories and borrow its documents in both_endpoints order.
    pub fn registered(
        root: &Path,
        before: (&'a str, &'a crate::PlanningEndpoint),
        after: (&'a str, &'a crate::PlanningEndpoint),
        query: impl Fn(&Path, &'static str, Value) -> Result<Vec<String>, String>,
    ) -> Result<(Self, Self), String> {
        crate::scheduling_git::both_endpoints(before, after, |_, (commit, doc)| {
            Ok(Self {
                commit,
                filemap: &doc.filemap,
                projects: &doc.projects,
                artifacts: query(
                    root,
                    "judge-evidence-v1",
                    json!({"operation":"artifact-directories", "config":doc.config}),
                )?,
            })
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
use super::unit_admission::verify_in_order;
#[cfg(verus_keep_ghost)]
use super::verified_text::equal_text;
#[cfg(not(verus_keep_ghost))]
use crate::collect::verify_in_order;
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

/// Only an absent registration permits lookup by the default name.
pub fn registered_program<'a>(name:&'a str, registered:Option<Option<&'a str>>) -> (out:Option<&'a str>)
    ensures out == match registered {
        None => Some(name),
        Some(Some(value)) if value@ != ""@ => Some(value),
        _ => None,
    },
{
    match registered {
        None => Some(name),
        Some(Some(value)) if !equal_text(value,"") => Some(value),
        _ => None,
    }
}

/// Only an accepted selection can return the operations from this very reply.
pub fn admit_ordered<T,F:FnOnce(&T)->Result<(),String>>(reply:Result<T,String>, check:F)
    -> (out:Result<T,String>)
    requires forall|v:&T| reply == Ok(*v) ==> check.requires((v,)),
    ensures match reply {
        Err(e) => out == Err::<T,String>(e),
        Ok(v) => (check.ensures((&v,),Ok(())) && out == Ok(v)) ||
            (out matches Err(e) && check.ensures((&v,),Err(e))),
    },
{
    let value = reply?;
    check(&value)?;
    Ok(value)
}

/// Compare all ordered keys before invoking the typed plan comparisons.
pub fn selection_rows<'a,P,F:Fn(&'a String,&'a P)->bool>(
    expected: &[&str], actual: &[(&'a String,&'a P)], same: F,
) -> (out: Result<(),ReplyMismatch>)
    requires forall|i:int| 0 <= i < actual.len() ==> same.requires((actual@[i].0,actual@[i].1)),
    ensures match out {
        Ok(()) => expected.len() == actual.len() && forall|i:int| 0 <= i < actual.len()
            ==> actual@[i].0@ == expected@[i]@ && same.ensures((actual@[i].0,actual@[i].1),true),
        Err(ReplyMismatch::Selection) => expected.len() != actual.len() ||
            (exists|i:int| 0 <= i < actual.len() && actual@[i].0@ != expected@[i]@)
            || (exists|i:int| 0 <= i < actual.len() && same.ensures((actual@[i].0,actual@[i].1),false)),
        _ => false,
    },
{
    if expected.len() != actual.len() { return Err(ReplyMismatch::Selection); }
    for i in 0..actual.len()
        invariant expected.len() == actual.len(),
            forall|j:int| 0 <= j < i ==> actual@[j].0@ == expected@[j]@,
    {
        if !equal_text(actual[i].0.as_str(),expected[i]) { return Err(ReplyMismatch::Selection); }
    }
    for i in 0..actual.len()
        invariant expected.len() == actual.len(),
            forall|j:int| 0 <= j < actual.len() ==> actual@[j].0@ == expected@[j]@,
            forall|j:int| 0 <= j < actual.len() ==> same.requires((actual@[j].0,actual@[j].1)),
            forall|j:int| 0 <= j < i ==> same.ensures((actual@[j].0,actual@[j].1),true),
    {
        if !same(actual[i].0,actual[i].1) { return Err(ReplyMismatch::Selection); }
    }
    Ok(())
}

pub fn accept_preparation<R:FnOnce()->Result<bool,String>, S:FnOnce()->bool>(
    replay: Result<(),String>, root:R, selection:S, scheduling:bool,
) -> (out:Result<(),String>)
    requires replay is Ok ==> root.requires(()),
        replay is Ok && root.ensures((),Ok(true)) ==> selection.requires(()),
    ensures match replay {
        Err(e) => out == Err(e),
        Ok(()) => (out matches Err(e) && root.ensures((),Err(e)))
            || (out == Ok(()) && root.ensures((),Ok(true)) && selection.ensures((),true) && scheduling)
            || ((out matches Err(e) && e@ == "E_PLAN_BINDING: prepared plan differs from request"@)
                && (root.ensures((),Ok(false)) || (root.ensures((),Ok(true))
                    && (selection.ensures((),false) || !scheduling)))),
    },
{
    replay?;
    let matched = root()?;
    match prepared_plan(matched,matched && selection(),scheduling) {
        Ok(()) => Ok(()),
        Err(e) => Err(e.message().to_string()),
    }
}

/// Preserve process, writer and replacement failures in their original order.
pub fn accept_reply<T,F:FnOnce()->String,W:FnOnce()->Result<(),String>,
    I:FnOnce()->Result<String,String>,D:FnOnce()->Result<T,String>>(
    success:bool, reason:F, sent:W, digest:&str, observed:I, decode:D,
) -> (out:Result<T,String>)
    requires !success ==> reason.requires(()), success ==> sent.requires(()),
        success && sent.ensures((),Ok(())) ==> observed.requires(()),
        forall|s:String| success && sent.ensures((),Ok(())) && observed.ensures((),Ok(s))
            && s@ == digest@ ==> decode.requires(()),
    ensures if !success { out matches Err(e) && reason.ensures((),e) }
        else { (out matches Err(e) && sent.ensures((),Err(e))) ||
            (sent.ensures((),Ok(())) && ((out matches Err(e) && observed.ensures((),Err(e)))
                || (exists|s:String| observed.ensures((),Ok(s)) && if s@ == digest@ {
                    decode.ensures((),out)
                } else { out matches Err(e) && e@ == "E_PLAN_BINDING: routes executable changed"@ }))) },
{
    if !success { return Err(reason()); }
    sent()?;
    let actual = observed()?;
    if !equal_text(actual.as_str(),digest) {
        return Err("E_PLAN_BINDING: routes executable changed".to_string());
    }
    decode()
}

/// A failed decode and a valid but different plan have distinct diagnostics.
fn plan_error(result:Result<bool,String>) -> (out:Option<String>)
    ensures match result {
        Err(error) => out == Some(error),
        Ok(false) => out matches Some(e) && e@ == "E_PLAN_BINDING: routes selected different test plans"@,
        Ok(true) => out is None,
    },
{
    match result {
        Err(e) => Some(e),
        Ok(ok) => match selected_plans(true,ok) {
            Err(reason) => Some(reason.message().to_string()),
            Ok(()) => None,
        },
    }
}

pub open spec fn assignment_result(want:Option<Vec<String>>,got:Option<Vec<String>>,verdict:Result<(),String>) -> bool {
    let same=match (want,got) {
        (None,None) => true,
        (Some(a),Some(b)) => same_unit_sequence(a@,b@),
        _ => false,
    };
    if same { verdict is Ok } else {
        verdict matches Err(e) && e@ == "E_UNIT_ASSIGNMENT: routes returned different required units"@
    }
}

#[verifier::prophetic]
pub open spec fn first_plan_error<F:Fn(usize)->Result<bool,String>>(
    read:F, i:usize, error:String,
) -> bool {
    (forall|j:usize| j < i ==> read.ensures((j,),Ok(true)))
        && (read.ensures((i,),Err(error)) || (read.ensures((i,),Ok(false))
            && error@ == "E_PLAN_BINDING: routes selected different test plans"@))
}

/// Compare every key before reading any declaration. Never let a later
/// decode error or a unit lookup displace the first failing plan.
pub fn check_full_reply<U,F:Fn(usize)->Result<bool,String> + Copy,Q:FnOnce(U)->Result<Vec<String>,String>>(
    keys:bool, count:usize, read:F, units:Option<U>, lookup:Q, got:&Option<Vec<String>>,
) -> (out:Result<(),String>)
    requires forall|i:usize| i < count ==> read.requires((i,)),
        units matches Some(u) ==> lookup.requires((u,)),
    ensures if !keys { out matches Err(e) && e@ == "E_PLAN_BINDING: routes selected different test plans"@ }
        else {
            (exists|i:usize,error:String| i < count && out == Err(error)
                && #[trigger] first_plan_error(read,i,error))
            || ((forall|i:usize| i < count ==> read.ensures((i,),Ok(true)))
                && match units {
                    None => assignment_result(None,*got,out),
                    Some(u) => (out matches Err(e) && lookup.ensures((u,),Err(e)))
                        || (exists|ids:Vec<String>| #[trigger] lookup.ensures((u,),Ok(ids))
                            && assignment_result(Some(ids),*got,out)),
                })
        },
{
    if let Err(reason)=selected_plans(keys,true) { return Err(reason.message().to_string()); }
    let check = |i:usize|
        -> (error:Option<String>)
        requires i < count,
        ensures match error {
            None => read.ensures((i,),Ok(true)),
            Some(e) => read.ensures((i,),Err(e)) ||
                (read.ensures((i,),Ok(false)) && e@ == "E_PLAN_BINDING: routes selected different test plans"@),
        },
    { plan_error(read(i)) };
    let rows = verify_in_order(count,check);
    if let Err((i,error))=rows {
        assert forall|j:usize| j<i implies read.ensures((j,),Ok(true)) by {
            assert(check.ensures((j,),None));
        }
        assert(check.ensures((i,),Some(error)));
        assert(i<count && first_plan_error(read,i,error));
        assert(exists|k:usize, e:String| k<count && e == error && #[trigger] first_plan_error(read,k,e));
        return Err(error);
    }
    assert forall|i:usize| i<count implies read.ensures((i,),Ok(true)) by {
        assert(check.ensures((i,),None));
    }
    let expected = match units {
        None => None,
        Some(u) => {
            let ids=lookup(u)?;
            assert(lookup.ensures((u,),Ok(ids)));
            Some(ids)
        },
    };
    match required_units(&expected,got) {
        Ok(()) => Ok(()),
        Err(reason) => Err(reason.message().to_string()),
    }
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
