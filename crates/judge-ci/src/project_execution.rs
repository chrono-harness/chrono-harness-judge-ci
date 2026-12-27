//! Consume the installed project executor. Child operations keep their own command limits.
#[cfg(not(verus_keep_ghost))]
use crate::route_query::installed;
#[cfg(not(verus_keep_ghost))]
use crate::route_wire::{Execution, Receipt};
#[cfg(not(verus_keep_ghost))]
use serde::{Deserialize, Serialize};
#[cfg(not(verus_keep_ghost))]
use serde_json::Value;
#[cfg(not(verus_keep_ghost))]
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
};
#[cfg(not(verus_keep_ghost))]
use tracing_tunnel::{TracingEvent, TracingEventReceiver};

#[cfg(not(verus_keep_ghost))]
#[derive(Serialize)]
struct RouteCommand {
    executable: PathBuf,
    sha256: String,
    timeout_seconds: u64,
    output_limit_bytes: usize,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Serialize)]
struct Request<'a> {
    plan: &'a Execution,
    routes: RouteCommand,
    diagnostics: Option<&'static str>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
pub(super) struct Operation {
    pub operation: String,
    pub status: String,
    pub error: Option<String>,
    pub receipt: Option<Receipt>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
pub(super) struct Results {
    plan: String,
    selected: Vec<String>,
    pub executed: Vec<Operation>,
    pub blocked: Vec<Operation>,
    pub operation_state: Option<Value>,
    pub tests: BTreeMap<String, String>,
}

/// Publish the project's original result only after its process and receipt match the execution.
#[cfg(not(verus_keep_ghost))]
// verus-boundary 55b98b508e9fbe1f4509cde4d4a7c890269b4815e0d47f7cc7e5f43a9ac71cb9 Read bounded native originals using retained_matches, remaining_limit and restore_stream, then compare canonical receipt digests.
pub(super) fn retained_result(
    root: &Path,
    operation: &Operation,
    receipt: &Receipt,
    report_limit: u64,
) -> Result<Value, String> {
    use crate::originals::{read_bounded, with_originals};
    use serde_json::json;

    let launch = receipt
        .process
        .launch_original
        .as_ref()
        .and_then(|original| original["path"].as_str())
        .and_then(|path| path.strip_suffix("/launch.json"))
        .ok_or("execution receipt has no retained launch")?;
    let path = format!("{launch}/result.json");
    let raw = read_bounded(root, &path, report_limit)?;
    let result: Value = serde_json::from_slice(&raw).map_err(|error| error.to_string())?;
    if !retained_matches(
        result["schema"].as_str(),
        result["operation"].as_str(),
        &operation.operation,
        result["status"].as_str(),
        &operation.status,
        result["error"] == json!(operation.error),
    ) {
        return Err(format!(
            "retained result differs from operation {}",
            operation.operation
        ));
    }
    let mut saved = result["receipt"].clone();
    let stream_limit = crate::collect::remaining_limit(report_limit, raw.len() as u64);
    let mut remaining = stream_limit;
    saved["process"] = with_originals(
        root,
        json!({"operation":"restore-scoped-process","process":saved["process"],"limit":stream_limit}),
        |original| {
            let read = read_bounded(root, &original.path, remaining);
            crate::collect::restore_stream(&mut remaining, read)
        },
    )?;
    let saved: Receipt = serde_json::from_value(saved).map_err(|error| error.to_string())?;
    if !equal_text(
        &crate::codec::digest(&saved)?,
        &crate::codec::digest(receipt)?,
    ) {
        return Err(format!(
            "retained receipt differs from operation {}",
            operation.operation
        ));
    }
    Ok(json!({"path":path,"sha256":crate::files::sha256(&raw),"length":raw.len()}))
}

#[cfg(not(verus_keep_ghost))]
impl Results {
    // verus-boundary a2c0a7159480c12d02c96d5cc9454b5b080c02015638719c4139ab648ef99b24 Borrow plan keys, declarations and provider rows for validate_reply and format its selected error and pending names.
    fn validate<'a>(&'a self, plan: &'a Execution) -> Result<(), String> {
        let project = |row: &'a Operation| ReplyRow {
            name: &row.operation,
            status: &row.status,
            receipt: row
                .receipt
                .as_ref()
                .map(|r| (r.operation.as_str(), r.plan.as_str())),
        };
        let planned: Vec<_> = plan
            .operations
            .iter()
            .map(|op| {
                (
                    op.method.operation.as_str(),
                    op.method.output_contract.is_some(),
                )
            })
            .collect();
        let expected: Vec<_> = plan.selected.keys().collect();
        let tests: Vec<_> = self.tests.keys().collect();
        validate_reply(
            &self.plan,
            &plan.identity,
            &self.selected,
            &expected,
            &tests,
            &planned,
            self.executed.iter().map(project).collect(),
            self.blocked.iter().map(project).collect(),
        )
        .map_err(|error| match error {
            ReplyError::Selection => {
                "E_PLAN_BINDING: projects returned a different plan or test selection".into()
            }
            ReplyError::Unexpected(name) => {
                format!("E_PLAN_BINDING: unexpected operation or receipt {name}")
            }
            ReplyError::Receipt(name, proof) => crate::verified_collection::coverage_cause(
                format!("E_RECEIPT_MISMATCH: no receipt for {name}"),
                proof,
            ),
            ReplyError::Missing(missing, proof) => {
                let names: BTreeSet<_> = missing.keys().copied().collect();
                crate::verified_collection::coverage_cause(
                    format!("E_PLAN_BINDING: missing project operations {names:?}"),
                    proof,
                )
            }
        })
    }
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
struct Reply {
    results: Results,
    diagnostic_error: Option<String>,
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 65e7a3a051bf66617b8f8aea6d6df990208cefa8f97b71b1bde63c64620e657a Decode strict JSON for notice_line and project keys, path and character observations for Notice::valid.
fn maintenance_notice(line: &[u8]) -> bool {
    notice_line(line, |bytes| {
        let body = crate::codec::json(bytes).ok()?;
        let fields = body.as_object()?;
        let keys: Vec<_> = fields.keys().map(String::as_str).collect();
        let path = |name: &str| {
            fields
                .get(name)
                .map(|v| (v.is_null(), v.as_str().map(|s| Path::new(s).is_absolute())))
        };
        Some(
            Notice {
                keys: &keys,
                schema: body["schema"].as_str(),
                owner: body["responsibility"].as_str(),
                completion: body["round_completion"].as_str(),
                disposal: body["disposal"].as_str(),
                reason: body["reason"]
                    .as_str()
                    .map(|s| (s.len(), s.chars().any(char::is_control))),
                root: path("activation_root"),
                socket: path("socket"),
                digest: fields.get("policy_sha256").map(Value::as_str),
                status: body["status"].as_str(),
                accepted: body["accepted"].as_bool(),
                error: fields.get("error").map(|v| v.as_str().map(str::len)),
            }
            .valid(),
        )
    })
}

/// Forward producer-owned wake receipts byte for byte. All other stderr
/// remains under the original strict project-diagnostic contract.
#[cfg(not(verus_keep_ghost))]
#[doc(hidden)]
// verus-boundary 93dd2fdac1576297635e303112809e61445858c099a9629128017cb34c2596d2 Read native diagnostic lines through diagnostic_route, then forward maintenance notices or decode trace events.
pub fn receive_project_diagnostics(
    reader: impl Read,
    mut notifications: impl Write,
    errors: &mut Vec<String>,
) -> Result<Vec<u8>, String> {
    let mut traces =
        TracingEventReceiver::new(Default::default(), Default::default(), Default::default());
    let mut diagnostic = Vec::new();
    let mut line = Vec::new();
    let mut input = BufReader::new(reader);
    while input
        .read_until(b'\n', &mut line)
        .map_err(|err| err.to_string())?
        > 0
    {
        match diagnostic_route(line.strip_prefix(b"chrono-trace-v1 "), || {
            maintenance_notice(&line)
        }) {
            DiagnosticRoute::Trace(bytes) => {
                let event = serde_json::from_slice::<TracingEvent>(bytes)
                    .map_err(|error| error.to_string());
                if let Err(error) =
                    event.and_then(|event| traces.try_receive(event).map_err(|e| e.to_string()))
                {
                    errors.push(error);
                }
            }
            DiagnosticRoute::Notice => {
                notifications
                    .write_all(&line)
                    .map_err(|error| error.to_string())?;
            }
            DiagnosticRoute::Other => diagnostic.extend_from_slice(&line),
        }
        line.clear();
    }
    Ok(diagnostic)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 84f106c00cf6f65ee41e80f8c9e0f8e247446f7781a49730637b1a3439ece1f0 Join one projects process and its workers. Recover the terminal exchange only after accept_projects admits the process and use admit_ordered with Results::validate.
pub(super) fn execute(
    root: &Path,
    plan: &Execution,
    tools: &BTreeMap<String, Value>,
    timeout_seconds: u64,
    output_limit_bytes: usize,
    errors: &mut Vec<String>,
) -> Result<Results, String> {
    let projects = installed(root, tools, "chrono-judge-projects")?;
    let routes = installed(root, tools, "chrono-judge-routes")?;
    let digest = crate::files::file_identity(&projects)?.0;
    let max_level = tracing::level_filters::LevelFilter::current();
    let diagnostics = max_level.into_level().map(|level| level.as_str());
    let request = Request {
        plan,
        routes: RouteCommand {
            sha256: crate::files::file_identity(&routes)?.0,
            executable: routes,
            timeout_seconds,
            output_limit_bytes,
        },
        diagnostics,
    };
    let payload = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    let exchange = chrono_bulk::Exchange::new(
        "execute-plan-v1",
        &payload,
        67_108_864,
        67_108_864,
        chrono_bulk::MAX_BYTES,
        chrono_bulk::MAX_BYTES,
    )?;
    let mut environment = plan.environment.clone();
    exchange.configure(&mut environment);
    let mut command = crate::storage::command_with_environment(
        &crate::observed::installed(root)?,
        &projects,
        Some(&environment),
    )?;
    command
        .arg("execute-plan-v1")
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| format!("start {}: {e}", projects.display()))?;
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let input = exchange.input(&payload);
    let (sent, reply, diagnostic) = std::thread::scope(|scope| {
        let send = scope.spawn(move || {
            stdin.write_all(input).map_err(|e| e.to_string())?;
            stdin.flush().map_err(|e| e.to_string())
        });
        let read = scope.spawn(move || -> std::io::Result<Vec<u8>> {
            let mut wire = Vec::new();
            // Keep one excess byte and drain the child before judging its exit.
            stdout.by_ref().take(67_108_864).read_to_end(&mut wire)?;
            std::io::copy(&mut stdout, &mut std::io::sink())?;
            Ok(wire)
        });
        let diagnostic =
            receive_project_diagnostics(stderr, crate::diagnostic_session::Stderr, errors);
        (send.join(), read.join(), diagnostic)
    });
    let status = child.wait().map_err(|e| e.to_string())?;
    let diagnostic = diagnostic.unwrap_or_else(|error| {
        errors.push(error);
        Vec::new()
    });
    let reply = accept_projects(
        status.success(),
        || {
            format!(
                "chrono-judge-projects execute-plan-v1 {status}: {}",
                String::from_utf8_lossy(&diagnostic)
            )
        },
        || sent.map_err(|_| "projects request writer panicked".to_string())?,
        || {
            crate::route_query::admit_ordered(
                reply
                    .map_err(|_| "projects result reader panicked")?
                    .map_err(|e| e.to_string())
                    .and_then(|wire| exchange.finish(wire))
                    .and_then(|body| {
                        serde_json::from_slice::<Reply>(&body).map_err(|e| e.to_string())
                    })
                    .map_err(|e| format!("invalid projects result: {e}")),
                |result| result.results.validate(plan),
            )
        },
        &digest,
        || Ok(crate::files::file_identity(&projects)?.0),
    )?;
    errors.extend(reply.diagnostic_error);
    if !diagnostic.is_empty() {
        errors.push(format!(
            "unexpected project execution diagnostic: {}",
            String::from_utf8_lossy(&diagnostic)
        ));
    }
    Ok(reply.results)
}

#[cfg(verus_keep_ghost)]
use super::{
    unit_admission::{digest, valid_digest},
    verified_text::equal_text,
};
#[cfg(not(verus_keep_ghost))]
use crate::collect::digest;
#[cfg(not(verus_keep_ghost))]
use crate::verified_collection::verified_text::equal_text;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::iter::IteratorSpec;

verus! {
pub enum DiagnosticRoute<T> { Trace(T), Notice, Other }

pub fn diagnostic_route<T,F:FnOnce()->bool>(trace:Option<T>, notice:F) -> (out:DiagnosticRoute<T>)
    requires trace is None ==> notice.requires(()),
    ensures match out {
        DiagnosticRoute::Trace(bytes) => trace == Some(bytes),
        DiagnosticRoute::Notice => trace is None && notice.ensures((),true),
        DiagnosticRoute::Other => trace is None && notice.ensures((),false),
    },
{
    if let Some(bytes) = trace { DiagnosticRoute::Trace(bytes) }
    else if notice() { DiagnosticRoute::Notice }
    else { DiagnosticRoute::Other }
}

/// Projects validates the returned plan before re-reading the executable.
pub fn accept_projects<T,F:FnOnce()->String,W:FnOnce()->Result<(),String>,
    R:FnOnce()->Result<T,String>,I:FnOnce()->Result<String,String>>(
    success:bool, reason:F, writer:W, read:R, digest:&str, observe:I,
) -> (out:Result<T,String>)
    requires !success ==> reason.requires(()), success ==> writer.requires(()),
        success && writer.ensures((),Ok(())) ==> read.requires(()),
        forall|t:T| success && writer.ensures((),Ok(())) && read.ensures((),Ok(t))
            ==> observe.requires(()),
    ensures if !success { out matches Err(e) && reason.ensures((),e) }
        else {
            let sent = writer.ensures((),Ok(()));
            let valid = sent && (exists|t:T| read.ensures((),Ok(t)));
            (out matches Err(e) && writer.ensures((),Err(e)))
            || (sent && (out matches Err(e) && read.ensures((),Err(e))))
            || (valid && (out matches Err(e) && observe.ensures((),Err(e))))
            || (valid && (exists|s:String| observe.ensures((),Ok(s)) &&
                if s@ == digest@ { out is Ok && read.ensures((),out) }
                else { out matches Err(e) && e@ == "E_PLAN_BINDING: projects program or result plan changed"@ }))
        },
{
    if !success { return Err(reason()); }
    writer()?;
    let result = read()?;
    let actual = observe()?;
    if !equal_text(actual.as_str(),digest) {
        return Err("E_PLAN_BINDING: projects program or result plan changed".to_string());
    }
    Ok(result)
}

pub open spec fn field_matches(value: Option<&str>, expected: &str) -> bool {
    value matches Some(s) && s@ == expected@
}

pub fn matches_field(value: Option<&str>, expected: &str) -> (ok: bool)
    ensures ok == field_matches(value, expected),
{
    match value { Some(s) => s == expected, None => false }
}

pub fn retained_matches(schema: Option<&str>, operation: Option<&str>, expected: &str,
    status: Option<&str>, state: &str, same_error: bool) -> (ok: bool)
    ensures ok == (field_matches(schema, "chrono-project-operation-result/v1")
        && field_matches(operation, expected) && field_matches(status, state) && same_error),
{
    matches_field(schema, "chrono-project-operation-result/v1")
        && matches_field(operation, expected) && matches_field(status, state) && same_error
}

pub fn plan_selected(actual: &str, expected: &str, selections: bool, tests: bool) -> (ok: bool)
    ensures ok == (actual@ == expected@ && selections && tests),
{
    actual == expected && selections && tests
}

pub fn receipt_bound(required: Option<bool>, operation: &str, plan: &str,
    receipt: Option<(&str, &str)>) -> (ok: bool)
    ensures ok == (required.is_some() && match receipt {
        None => true, Some((name,id)) => name@ == operation@ && id@ == plan@,
    }),
{
    required.is_some() && match receipt {
        None => true, Some((name,id)) => name == operation && id == plan,
    }
}

pub open spec fn known_field(name:&str) -> bool {
    name@ == "schema"@ || name@ == "reason"@ || name@ == "accepted"@
        || name@ == "round_completion"@ || name@ == "disposal"@ || name@ == "responsibility"@
        || name@ == "activation_root"@ || name@ == "policy_sha256"@ || name@ == "socket"@
        || name@ == "status"@ || name@ == "error"@
}

pub fn maintenance_field(name: &str) -> (ok: bool)
    ensures ok == known_field(name),
{
    name == "schema" || name == "reason" || name == "accepted" || name == "round_completion"
        || name == "disposal" || name == "responsibility" || name == "activation_root"
        || name == "policy_sha256" || name == "socket" || name == "status" || name == "error"
}

pub fn notice_header(schema: Option<&str>, owner: Option<&str>, completion: Option<&str>,
    disposal: Option<&str>, reason: Option<(usize,bool)>) -> (ok: bool)
    ensures ok == (field_matches(schema, "chrono-maintenance-request/v1")
        && field_matches(owner, "existing-owner-state") && field_matches(completion, "not-established")
        && field_matches(disposal, "not-attempted")
        && (reason matches Some((n,control)) && 0 < n <= 64 && !control)),
{
    matches_field(schema, "chrono-maintenance-request/v1") && matches_field(owner, "existing-owner-state")
        && matches_field(completion, "not-established") && matches_field(disposal, "not-attempted")
        && match reason { Some((n, control)) => n > 0 && n <= 64 && !control, None => false }
}

pub fn maintenance_outcome(status: Option<&str>, accepted: Option<bool>, root: bool,
    digest: bool, socket: bool, error: bool, error_len: Option<usize>) -> (ok: bool)
    ensures ok == ((field_matches(status, "requested") && accepted == Some(true) && root && digest && socket && !error)
        || (field_matches(status, "wake-failed") && accepted == Some(false) && (error_len matches Some(n) && n > 0))),
{
    match accepted {
        Some(true) => matches_field(status, "requested") && root && digest && socket && !error,
        Some(false) => matches_field(status, "wake-failed") && match error_len { Some(n) => n > 0, None => false },
        None => false,
    }
}


/// Unit reports retain their portable collection contract. Global reports can select local originals.
pub fn retained_global(selected: bool, scoped: bool) -> (retained: bool)
    ensures retained == (selected && !scoped),
{
    selected && !scoped
}

pub struct ReceiptGaps<'a> {
    pub proof: Option<&'a str>,
    pub ordinary: Option<&'a str>,
}

/// Consume a planned operation once and keep the first absent receipt in each class.
pub fn observe_receipt<'a>(pending: &mut std::collections::BTreeMap<&'a str,bool>,
    gaps: ReceiptGaps<'a>, operation:&'a str, plan:&str, status:&str,
    receipt:Option<(&str,&str)>) -> (out:Option<ReceiptGaps<'a>>)
    requires vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
        vstd::std_specs::btree::btree_map_inv(old(pending)),
    ensures vstd::std_specs::btree::btree_map_inv(final(pending)),
        final(pending).deep_view() == old(pending).deep_view().remove(operation@),
        ({
            let before = old(pending).deep_view();
            let bound = before.contains_key(operation@) && match receipt {
                None => true,
                Some((name,id)) => name@ == operation@ && id@ == plan@,
            };
            let missing = status@ == "passed"@ && receipt.is_none();
            match out {
                None => !bound,
                Some(next) => bound &&
                    next.proof == (if missing && before[operation@] && gaps.proof.is_none()
                        { Some(operation) } else { gaps.proof }) &&
                    next.ordinary == (if missing && !before[operation@] && gaps.ordinary.is_none()
                        { Some(operation) } else { gaps.ordinary }),
            }
        }),
{
    let required = pending.remove(&operation);
    if !receipt_bound(required,operation,plan,receipt) { return None; }
    let mut next = gaps;
    if needs_receipt(status,receipt.is_some()) {
        if required == Some(true) {
            if next.proof.is_none() { next.proof = Some(operation); }
        } else if next.ordinary.is_none() {
            next.ordinary = Some(operation);
        }
    }
    Some(next)
}

pub enum ReplyGap<'a> {
    Receipt(&'a str, bool),
    Operations(bool),
}

pub fn needs_receipt(status: &str, has_receipt: bool) -> (missing: bool)
    ensures missing == (status@ == "passed"@ && !has_receipt),
{
    equal_text(status, "passed") && !has_receipt
}

/// Select the original diagnosis after the plan and every returned identity match.
/// A missing proof stays visible when an ordinary operation also lacks its result.
pub fn reply_gap<'a>(
    proof_receipt: Option<&'a str>, ordinary_receipt: Option<&'a str>,
    missing_operations: bool, missing_proof: bool,
) -> (gap: Option<ReplyGap<'a>>)
    ensures match gap {
        Some(ReplyGap::Receipt(name, true)) => proof_receipt == Some(name),
        Some(ReplyGap::Operations(true)) => proof_receipt.is_none() && missing_proof,
        Some(ReplyGap::Receipt(name, false)) => proof_receipt.is_none() && !missing_proof
            && ordinary_receipt == Some(name),
        Some(ReplyGap::Operations(false)) => proof_receipt.is_none() && !missing_proof
            && ordinary_receipt.is_none() && missing_operations,
        None => proof_receipt.is_none() && ordinary_receipt.is_none()
            && !missing_operations && !missing_proof,
    },
{
    if let Some(name) = proof_receipt { return Some(ReplyGap::Receipt(name, true)); }
    if missing_proof { return Some(ReplyGap::Operations(true)); }
    if let Some(name) = ordinary_receipt { return Some(ReplyGap::Receipt(name, false)); }
    if missing_operations { Some(ReplyGap::Operations(false)) } else { None }
}

/// One borrowed view per returned operation. Preserve both provider lists
/// separately until the verified consumer fixes their order.
struct ReplyRow<'a> {
    name: &'a str,
    status: &'a str,
    receipt: Option<(&'a str,&'a str)>,
}

type Pending<'a> = std::collections::BTreeMap<&'a str,bool>;

enum ReplyError<'a> {
    Selection,
    Unexpected(&'a str),
    Receipt(&'a str,bool),
    Missing(Pending<'a>,bool),
}

spec fn same_keys(actual:Seq<String>, expected:Seq<&String>) -> bool {
    actual.len() == expected.len() &&
    forall|i:int| 0 <= i < expected.len() ==>
        actual[i]@ == expected[i]@
}

fn selection_matches(actual:&[String], expected:&[&String]) -> (ok:bool)
    ensures ok == same_keys(actual@,expected@),
{
    if actual.len() != expected.len() { return false; }
    for i in 0..expected.len()
        invariant actual.len() == expected.len(),
            forall|j:int| 0 <= j < i ==> actual@[j]@ == expected@[j]@,
    {
        if actual[i].as_str() != expected[i].as_str() {
            return false;
        }
    }
    true
}

// The same name appearing twice in the plan retains its last declared class,
// as in the original BTreeMap collection. A reply may consume it only once.
spec fn inventory(ops:Seq<(&str,bool)>, n:nat) -> Map<Seq<char>,bool>
    decreases n,
{
    if n == 0 { Map::empty() }
    else { inventory(ops,(n-1) as nat).insert(ops[n-1].0@,ops[n-1].1) }
}

fn pending_operations<'a>(ops:&[(&'a str,bool)]) -> (out:Pending<'a>)
    requires vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
    ensures vstd::std_specs::btree::btree_map_inv(&out), out.deep_view() == inventory(ops@,ops@.len()),
{
    let mut pending = Pending::new();
    proof { vstd::std_specs::btree::lemma_btree_map_deepview_dom(pending); }
    assert(pending.deep_view() =~= Map::<Seq<char>,bool>::empty());
    for i in 0..ops.len()
        invariant vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
            vstd::std_specs::btree::btree_map_inv(&pending),
            pending.deep_view() == inventory(ops@,i as nat),
    {
        pending.insert(ops[i].0,ops[i].1);
        assert(inventory(ops@,(i+1) as nat) ==
            inventory(ops@,i as nat).insert(ops@[i as int].0@,ops@[i as int].1));
    }
    pending
}

spec fn bound_row(pending:Map<Seq<char>,bool>, row:ReplyRow, plan:&str) -> bool {
    pending.contains_key(row.name@) && match row.receipt {
        None => true, Some((name,id)) => name@ == row.name@ && id@ == plan@,
    }
}

spec fn consume<'a>(pending:Map<Seq<char>,bool>, rows:Seq<ReplyRow<'a>>, plan:&str, n:nat)
    -> Result<(Map<Seq<char>,bool>,ReceiptGaps<'a>),&'a str>
    decreases n,
{
    if n == 0 { Ok((pending,ReceiptGaps{proof:None,ordinary:None})) }
    else { match consume(pending,rows,plan,(n-1) as nat) {
        Err(name) => Err(name),
        Ok((left,gaps)) => {
            let row = rows[n-1];
            let absent = row.status@ == "passed"@ && row.receipt.is_none();
            let is_proof = left[row.name@];
            if !bound_row(left,row,plan) { Err(row.name) }
            else { Ok((left.remove(row.name@),ReceiptGaps{
                proof: if absent && is_proof && gaps.proof.is_none() { Some(row.name) } else { gaps.proof },
                ordinary: if absent && !is_proof && gaps.ordinary.is_none() { Some(row.name) } else { gaps.ordinary },
            })) }
        },
    } }
}

fn missing_proof(pending:&Pending) -> (found:bool)
    requires vstd::laws_cmp::obeys_cmp::<&str>(), vstd::std_specs::btree::btree_map_inv(pending),
    ensures found == pending@.values().contains(true),
{
    let mut values = pending.values();
    let ghost all = values.remaining();
    let mut i = 0;
    while i < pending.len()
        invariant all.unref().to_set() == pending@.values(), i <= all.len() == pending.len(),
            values.remaining() == all.skip(i as int), forall|j:int| 0 <= j < i ==> !*all[j],
        decreases pending.len() - i,
    {
        let value = values.next().unwrap();
        if *value {
            assert(all.unref()[i as int] == true);
            assert(pending@.values().contains(true));
            return true;
        }
        i += 1;
        assert(values.remaining() =~= all.skip(i as int));
    }
    proof { if pending@.values().contains(true) {
        let j = choose|j:int| 0 <= j < all.len() && all.unref()[j];
        assert(*all[j]);
        assert(false);
    } }
    false
}

spec fn final_reply<'a>(left:Map<Seq<char>,bool>, gaps:ReceiptGaps<'a>, out:Result<(),ReplyError<'a>>) -> bool {
    let is_proof = left.values().contains(true);
    match out {
        Ok(()) => left.dom().is_empty() && gaps.proof.is_none() && gaps.ordinary.is_none(),
        Err(ReplyError::Receipt(id,true)) => gaps.proof == Some(id),
        Err(ReplyError::Receipt(id,false)) => gaps.proof.is_none() && !is_proof && gaps.ordinary == Some(id),
        Err(ReplyError::Missing(m,required)) => m.deep_view() == left && !left.dom().is_empty()
            && gaps.proof.is_none() && required == is_proof && (is_proof || gaps.ordinary.is_none()),
        _ => false,
    }
}

// Only the keys present in this map must compare by text. Distinct
// allocations of the same name do not create two outstanding obligations.
proof fn pending_facts(m:&Pending)
    requires vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
        vstd::std_specs::btree::btree_map_inv(m),
    ensures m@.dom().is_empty() == m.deep_view().dom().is_empty(),
        m@.values().contains(true) == m.deep_view().values().contains(true),
{
    reveal(vstd::std_specs::btree::btree_map_deep_view_impl);
    broadcast use Set::lemma_map_contains;
    vstd::std_specs::btree::lemma_btree_map_deepview_dom(*m);
    if !m@.dom().is_empty() {
        let key = choose|key:&str| m@.contains_key(key);
        assert(m.deep_view().contains_key(key@));
    }
    if !m.deep_view().dom().is_empty() {
        let dk = choose|dk:Seq<char>| m.deep_view().contains_key(dk);
        assert(exists|k:&str| m@.contains_key(k) && #[trigger] k.deep_view() == dk);
    }
    if m@.values().contains(true) {
        let k = choose|k:&str| m@.contains_key(k) && m@[k];
        let key = choose|key:&str| m@.contains_key(key) && #[trigger] key.deep_view() == k@;
        assert(key == k);
        assert(m.deep_view().contains_key(k@));
        assert(m.deep_view()[k@]);
        assert(m.deep_view().values().contains(true));
    }
    if m.deep_view().values().contains(true) {
        let dk = choose|dk:Seq<char>| m.deep_view().contains_key(dk) && m.deep_view()[dk];
        let key = choose|key:&str| m@.contains_key(key) && #[trigger] key.deep_view() == dk;
        assert(m@[key]);
        assert(m@.values().contains(true));
    }
}

fn validate_reply<'a>(actual:&str, plan:&str, selected:&[String], expected:&[&String],
    tests:&[&String], ops:&[(&'a str,bool)], executed:Vec<ReplyRow<'a>>, blocked:Vec<ReplyRow<'a>>)
    -> (out:Result<(),ReplyError<'a>>)
    requires vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
    ensures if actual@ != plan@ || !same_keys(selected@,expected@) || !same_keys(selected@,tests@) {
        out matches Err(ReplyError::Selection)
    } else {
        let rows = executed@ + blocked@;
        match consume(inventory(ops@,ops@.len()),rows,plan,rows.len()) {
            Err(name) => out == Err::<(),_>(ReplyError::Unexpected(name)),
            Ok((pending,gaps)) => final_reply(pending,gaps,out),
        }
    },
{
    if !plan_selected(actual,plan,selection_matches(selected,expected),selection_matches(selected,tests)) {
        return Err(ReplyError::Selection);
    }
    let mut pending = pending_operations(ops);
    let mut gaps = ReceiptGaps { proof: None, ordinary: None };
    let ghost both = executed@ + blocked@;
    let mut rows = executed;
    let mut tail = blocked;
    rows.append(&mut tail);
    let ghost initial = inventory(ops@,ops@.len());
    assert(rows@ == both);
    for i in 0..rows.len()
        invariant vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
            vstd::std_specs::btree::btree_map_inv(&pending),
            initial == inventory(ops@,ops@.len()), rows@ == both, both == executed@ + blocked@,
            actual@ == plan@, same_keys(selected@,expected@), same_keys(selected@,tests@),
            consume(initial,rows@,plan,i as nat) == Ok::<_,&str>((pending.deep_view(),gaps)),
    {
        let row = &rows[i];
        let ghost before = pending.deep_view();

        let Some(next) = observe_receipt(&mut pending,gaps,row.name,plan,row.status,row.receipt) else {
            assert(!bound_row(before,*row,plan));
            assert(consume(initial,rows@,plan,(i+1) as nat) == Err::<_,&str>(row.name));
            proof { first_invalid(initial,rows@,plan,(i+1) as nat,rows@.len(),row.name); }
            assert(consume(inventory(ops@,ops@.len()),both,plan,both.len()) == Err::<_,&str>(row.name));
            assert(both == executed@ + blocked@);
            return Err(ReplyError::Unexpected(row.name));
        };
        gaps = next;
        assert(consume(initial,rows@,plan,(i+1) as nat) == Ok::<_,&str>((pending.deep_view(),gaps)));
    }
    let is_proof = missing_proof(&pending);
    proof { pending_facts(&pending); }
    match reply_gap(gaps.proof,gaps.ordinary,!pending.is_empty(),is_proof) {
        Some(ReplyGap::Receipt(name,required)) => Err(ReplyError::Receipt(name,required)),
        Some(ReplyGap::Operations(required)) => Err(ReplyError::Missing(pending,required)),
        None => Ok(()),
    }
}

proof fn first_invalid<'a>(initial:Map<Seq<char>,bool>, rows:Seq<ReplyRow<'a>>, plan:&str,
    n:nat, end:nat, name:&'a str)
    requires n <= end, consume(initial,rows,plan,n) == Err::<_,&str>(name),
    ensures consume(initial,rows,plan,end) == Err::<_,&str>(name),
    decreases end-n,
{
    if n < end { first_invalid(initial,rows,plan,n,(end-1) as nat,name); }
}

/// Only an exact envelope is eligible for strict JSON decoding. Decode
/// failures and non-object payloads remain ordinary diagnostics.
fn notice_line<'a,F:FnOnce(&'a [u8])->Option<bool>>(line:&'a [u8], decode:F) -> (valid:bool)
    requires forall|s:&'a [u8]| decode.requires((s,)),
    ensures ({
        let prefix:&[u8] = b"W_MAINTENANCE_ACTIVATION: ";
        if !line.starts_with(prefix) { !valid } else {
            exists|payload:&'a [u8],answer:Option<bool>| #[trigger] decode.ensures((payload,),answer)
                && payload@ == line@.skip(prefix@.len() as int) && valid == (answer == Some(true))
        }
    }),
{
    let prefix:&[u8] = b"W_MAINTENANCE_ACTIVATION: ";
    if !line.starts_with(prefix) { return false; }
    let (_,payload) = line.split_at(prefix.len());
    matches!(decode(payload),Some(true))
}

// A missing field, an explicit null and a value of the wrong type have
// different meanings. Preserve the observations until status is known.
type PathFact = Option<(bool,Option<bool>)>;

struct Notice<'a> {
    keys:&'a [&'a str],
    schema:Option<&'a str>,
    owner:Option<&'a str>,
    completion:Option<&'a str>,
    disposal:Option<&'a str>,
    reason:Option<(usize,bool)>,
    root:PathFact,
    socket:PathFact,
    digest:Option<Option<&'a str>>,
    status:Option<&'a str>,
    accepted:Option<bool>,
    error:Option<Option<usize>>,
}

spec fn valid_path(path:PathFact) -> bool {
    match path { None => true, Some((null,absolute)) => null || absolute == Some(true) }
}

fn notice_path(path:PathFact) -> (ok:bool)
    ensures ok == valid_path(path),
{
    match path { None => true, Some((null,absolute)) => null || matches!(absolute,Some(true)) }
}

impl Notice<'_> {
    fn valid(&self) -> (ok:bool)
        ensures ok == (
            (forall|i:int| 0 <= i < self.keys.len() ==> known_field(self.keys@[i]))
            && field_matches(self.schema,"chrono-maintenance-request/v1")
            && field_matches(self.owner,"existing-owner-state")
            && field_matches(self.completion,"not-established")
            && field_matches(self.disposal,"not-attempted")
            && (self.reason matches Some((n,control)) && 0 < n <= 64 && !control)
            && valid_path(self.root) && valid_path(self.socket)
            && (self.digest.is_none() || (self.digest matches Some(Some(s)) && valid_digest(s)))
            && ((field_matches(self.status,"requested") && self.accepted == Some(true)
                && self.root.is_some() && self.digest.is_some() && self.socket.is_some() && self.error.is_none())
              || (field_matches(self.status,"wake-failed") && self.accepted == Some(false)
                && (self.error matches Some(Some(n)) && n > 0)))
        ),
    {
        for i in 0..self.keys.len()
            invariant forall|j:int| 0 <= j < i ==> known_field(self.keys@[j]),
        {
            if !maintenance_field(self.keys[i]) { return false; }
        }
        if !notice_header(self.schema,self.owner,self.completion,self.disposal,self.reason)
            || !notice_path(self.root) || !notice_path(self.socket) { return false; }
        match self.digest {
            Some(None) => return false,
            Some(Some(s)) if !digest(s) => return false,
            _ => {},
        }
        let len = match self.error { Some(n) => n, None => None };
        maintenance_outcome(self.status,self.accepted,self.root.is_some(),self.digest.is_some(),
            self.socket.is_some(),self.error.is_some(),len)
    }
}

}
