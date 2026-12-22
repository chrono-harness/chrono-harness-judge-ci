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
    // verus-boundary 78948ac39e5a50663ad455ea4640f4ebc6dc83e32c76d07662cfdd56a5fa52eb Project ordered execution and blocked rows into plan_selected, observe_receipt and reply_gap and render the matching coverage error.
    fn validate(&self, plan: &Execution) -> Result<(), String> {
        if !plan_selected(
            &self.plan,
            &plan.identity,
            self.selected.iter().eq(plan.selected.keys()),
            self.tests.keys().eq(plan.selected.keys()),
        ) {
            return Err(
                "E_PLAN_BINDING: projects returned a different plan or test selection".into(),
            );
        }
        let mut missing: BTreeMap<_, _> = plan
            .operations
            .iter()
            .map(|op| {
                (
                    op.method.operation.as_str(),
                    op.method.output_contract.is_some(),
                )
            })
            .collect();
        let mut gaps = ReceiptGaps {
            proof: None,
            ordinary: None,
        };
        for row in self.executed.iter().chain(&self.blocked) {
            let Some(next) = observe_receipt(
                &mut missing,
                gaps,
                &row.operation,
                &plan.identity,
                &row.status,
                row.receipt
                    .as_ref()
                    .map(|r| (r.operation.as_str(), r.plan.as_str())),
            ) else {
                return Err(format!(
                    "E_PLAN_BINDING: unexpected operation or receipt {}",
                    row.operation
                ));
            };
            gaps = next;
        }
        let gap = reply_gap(
            gaps.proof,
            gaps.ordinary,
            !missing.is_empty(),
            missing.values().any(|required| *required),
        );
        match gap {
            Some(ReplyGap::Receipt(name, proof)) => {
                return Err(crate::verified_collection::coverage_cause(
                    format!("E_RECEIPT_MISMATCH: no receipt for {name}"),
                    proof,
                ));
            }
            Some(ReplyGap::Operations(proof)) => {
                let names: BTreeSet<_> = missing.keys().copied().collect();
                return Err(crate::verified_collection::coverage_cause(
                    format!("E_PLAN_BINDING: missing project operations {names:?}"),
                    proof,
                ));
            }
            None => {}
        }
        Ok(())
    }
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
struct Reply {
    results: Results,
    diagnostic_error: Option<String>,
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary e84b631d470899fa1d6af8aef3731e3c477bfb96e8db545fbd221f1682b89ea6 Decode strict JSON, measure native path and control-character facts and apply the field, header, digest and outcome checks.
fn maintenance_notice(line: &[u8]) -> bool {
    let Some(bytes) = line.strip_prefix(b"W_MAINTENANCE_ACTIVATION: ") else {
        return false;
    };
    let Ok(body) = crate::codec::json(bytes) else {
        return false;
    };
    let Some(fields) = body.as_object() else {
        return false;
    };
    if fields.keys().any(|name| !maintenance_field(name))
        || !notice_header(
            body["schema"].as_str(),
            body["responsibility"].as_str(),
            body["round_completion"].as_str(),
            body["disposal"].as_str(),
            body["reason"]
                .as_str()
                .map(|s| (s.len(), s.chars().any(char::is_control))),
        )
    {
        return false;
    }
    for path in ["activation_root", "socket"] {
        if let Some(value) = fields.get(path) {
            if !value.is_null() && !value.as_str().is_some_and(|s| Path::new(s).is_absolute()) {
                return false;
            }
        }
    }
    if let Some(digest) = fields.get("policy_sha256") {
        if !digest.as_str().is_some_and(crate::collect::digest) {
            return false;
        }
    }
    maintenance_outcome(
        body["status"].as_str(),
        body["accepted"].as_bool(),
        fields.contains_key("activation_root"),
        fields.contains_key("policy_sha256"),
        fields.contains_key("socket"),
        fields.contains_key("error"),
        body["error"].as_str().map(str::len),
    )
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
// verus-boundary b04f9c5a5f5f97721cf0c8b926fd84d7ec8b89859d077416215e22d470f4f42a Join the projects process and its stream workers and provide their outcomes to accept_projects and admit_ordered with Results::validate.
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
    let mut command = crate::storage::command(&crate::observed::installed(root)?, &projects)?;
    command
        .arg("execute-plan-v1")
        .env_clear()
        .envs(&plan.environment)
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| format!("start {}: {e}", projects.display()))?;
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let (sent, reply, diagnostic) = std::thread::scope(|scope| {
        let send = scope.spawn(move || {
            serde_json::to_writer(&mut stdin, &request).map_err(|e| e.to_string())?;
            stdin.flush().map_err(|e| e.to_string())
        });
        let read = scope.spawn(move || serde_json::from_reader::<_, Reply>(BufReader::new(stdout)));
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
use super::verified_text::equal_text;
#[cfg(not(verus_keep_ghost))]
use crate::verified_collection::verified_text::equal_text;
use vstd::prelude::*;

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

pub fn maintenance_field(name: &str) -> (ok: bool)
    ensures ok == (name@ == "schema"@ || name@ == "reason"@ || name@ == "accepted"@
        || name@ == "round_completion"@ || name@ == "disposal"@ || name@ == "responsibility"@
        || name@ == "activation_root"@ || name@ == "policy_sha256"@ || name@ == "socket"@
        || name@ == "status"@ || name@ == "error"@),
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

}
