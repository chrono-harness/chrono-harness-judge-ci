//! 现役 CI 的执行结果转换、终态与离线结果集合合同。
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::string::StringSliceAdditionalSpecFns;
#[path = "ordered_rows.rs"]
pub(crate) mod ordered_rows;
#[path = "verified_text.rs"]
pub mod verified_text;
use self::verified_text::equal_text;

#[cfg(verus_keep_ghost)]
#[path = "main.rs"]
pub mod cli;

#[path = "result_types.rs"]
pub mod result_types;
use result_types::{CheckResult, Status};

#[cfg(verus_keep_ghost)]
#[path = "project_execution.rs"]
pub mod reply_validation;
#[cfg(not(verus_keep_ghost))]
pub mod reply_validation {
    pub use crate::project_execution::{
        ReceiptGaps, ReplyGap, accept_projects, needs_receipt, observe_receipt, plan_selected,
        receipt_bound, reply_gap, retained_global, retained_matches,
    };
}

#[cfg(verus_keep_ghost)]
#[path = "files.rs"]
pub mod file_counts;
#[cfg(not(verus_keep_ghost))]
pub mod file_counts {
    pub use crate::files::{
        file_identity, first_file, program_search, regular_input, relative_bytes, resolve_program,
        stream_byte_count,
    };
}

#[cfg(verus_keep_ghost)]
#[path = "source_binding.rs"]
pub mod output_contracts;
#[cfg(not(verus_keep_ghost))]
pub mod output_contracts {
    pub use crate::source_binding::{
        BindingMethod, compiler_outputs, compiler_required, native_original, native_outputs,
        output_original,
    };
}

#[cfg(verus_keep_ghost)]
#[path = "route_wire.rs"]
pub mod timeout_bounds;
#[cfg(not(verus_keep_ghost))]
pub mod timeout_bounds {
    pub use crate::route_wire::decimal_timeout;
}

#[cfg(verus_keep_ghost)]
#[path = "collect.rs"]
pub mod unit_admission;
#[cfg(not(verus_keep_ghost))]
pub mod unit_admission {
    pub use crate::collect::{
        FileRejection, after_success, bind_receipt, check_environment, decode_unit_input,
        expand_batch, expand_record, file_read_cap, outside, restore_input, restore_reference,
        restore_stream, supplied_receipts, take_error, tool_consumers, tools_match,
        unique_declaration, verify_in_order,
    };
}
#[cfg(verus_keep_ghost)]
#[path = "units.rs"]
pub mod unit_protocol;
#[cfg(not(verus_keep_ghost))]
pub mod unit_protocol {
    pub use crate::units::{
        assignment_affected, assignment_inputs, changed_assignments, decorate, scope_protocol,
        separate_reports, unit_assignment, unit_schema, valid_limit,
    };
}

#[cfg(verus_keep_ghost)]
#[path = "observed.rs"]
pub mod observation;
#[cfg(not(verus_keep_ghost))]
pub use crate::observed as observation;
pub use observation::{
    ObservedFailure, ObservedFrame, STDERR_TAG, STDOUT_TAG, TERMINAL_TAG, finish_observation,
    observed_frame, observed_process_matches, observed_stream_matches,
};

#[cfg(verus_keep_ghost)]
#[path = "impact_query.rs"]
pub mod fixed_query;
#[cfg(not(verus_keep_ghost))]
pub use crate::impact_query as fixed_query;
#[cfg(verus_keep_ghost)]
#[path = "project_pairs.rs"]
pub mod pairs;
#[cfg(not(verus_keep_ghost))]
pub use crate::project_pairs as pairs;

#[cfg(verus_keep_ghost)]
#[path = "originals.rs"]
pub mod original_sizes;
#[cfg(not(verus_keep_ghost))]
pub mod original_sizes {
    pub use crate::originals::{
        bounded_original, compact_candidate, needs_original, original_read_cap,
        original_size_allowed, retain_observation, saved_identity,
    };
}
pub use original_sizes::{bounded_original, original_read_cap, original_size_allowed};
#[cfg(verus_keep_ghost)]
#[path = "requirements.rs"]
pub mod original_identity;
#[cfg(not(verus_keep_ghost))]
pub mod original_identity {
    pub use crate::requirements::{
        admitted_report, profile_matches, read_reports, report_path_matches,
    };
}
pub use original_identity::{admitted_report, profile_matches, report_path_matches};
#[cfg(verus_keep_ghost)]
#[path = "full_registration.rs"]
pub mod registration_reply;
#[cfg(not(verus_keep_ghost))]
pub mod registration_reply {
    pub use crate::full_registration::{
        Outcome, accept_transition, collection_inputs, collection_runner_binding, collection_scope,
        endpoints_match, final_projection, finish_migration, projection_matches,
    };
}
#[cfg(verus_keep_ghost)]
#[path = "route_query.rs"]
pub mod route_reply;
#[cfg(not(verus_keep_ghost))]
pub mod route_reply {
    pub use crate::route_query::{
        PlanIdentity, accept_preparation, accept_reply, admit_ordered, check_full_reply,
        check_scoped_plan, registered_program, selection_rows,
    };
    pub use crate::route_query::{ReceiptChecks, Replay, check_receipts};
    pub use crate::route_query::{
        ReplyMismatch, adoption_allowed, plan_identity, prepared_plan, receipt_header,
        receipt_operations, required_units, selected_plans,
    };
}

#[cfg(verus_keep_ghost)]
#[path = "codec.rs"]
pub mod session_frame;
#[cfg(not(verus_keep_ghost))]
pub mod session_frame {
    pub use crate::codec::complete_line;
}
#[cfg(verus_keep_ghost)]
#[path = "diagnostic_session.rs"]
pub mod diagnostic_status;
#[cfg(not(verus_keep_ghost))]
pub mod diagnostic_status {
    #[doc(hidden)]
    pub use crate::diagnostic_session::session;
    pub use crate::diagnostic_session::{
        Reply, Setup, diagnostic_exit, finish, logging_enabled, setup, terminal_matches,
    };
}
#[cfg(verus_keep_ghost)]
#[path = "scheduling_git.rs"]
pub mod git_terminal;
#[cfg(not(verus_keep_ghost))]
pub mod git_terminal {
    pub use crate::scheduling_git::{endpoint_name, supported_entry, terminal_error, valid_origin};
}
#[cfg(verus_keep_ghost)]
#[path = "runtime_session/originals.rs"]
pub mod original_ack;
#[cfg(not(verus_keep_ghost))]
pub mod original_ack {
    pub use crate::runtime_session::originals::admitted_bytes;
}
#[cfg(verus_keep_ghost)]
#[path = "runtime_session.rs"]
pub mod session_result;
#[cfg(not(verus_keep_ghost))]
pub mod session_result {
    pub use crate::runtime_session::{finish_reply, one_reply, session_exit};
}
#[cfg(verus_keep_ghost)]
#[path = "storage.rs"]
pub mod retained_session;
#[cfg(not(verus_keep_ghost))]
pub mod retained_session {
    pub use crate::storage::{
        CloseFailure, bind_descriptors, close_last, close_result, descriptor_batch,
        descriptor_carrier, descriptor_header, descriptor_offset, reuse_or_open, use_and_close,
    };
}

#[cfg(verus_keep_ghost)]
#[path = "lib.rs"]
pub mod judge_request;
#[cfg(not(verus_keep_ghost))]
pub mod judge_request {
    pub use crate::{
        EdgeAction, LinkAction, Publication, admitted_plan, artifact_declared, compact_receipts,
        edge_action, failed_replacement, inherited_key_allowed, link_action, operation_bounds,
        plan_change, publication, publish_receipt, scoped_binding, selected_report,
        valid_oid_bytes,
    };
}
#[cfg(verus_keep_ghost)]
#[path = "wire.rs"]
pub mod request_wire;
#[cfg(not(verus_keep_ghost))]
pub mod request_wire {
    pub use crate::wire::{
        Evaluation, Scope, adopted_base_matches, evaluation, first_registration,
        initial_parent_allowed, request_header, scope_matches, scoped_base,
    };
}
#[cfg(verus_keep_ghost)]
#[path = "source_observations.rs"]
pub mod git_rows;
#[cfg(not(verus_keep_ghost))]
pub mod git_rows {
    pub use crate::source_observations::external_rows;
}
#[cfg(verus_keep_ghost)]
#[path = "trace_source.rs"]
pub mod trace_metadata;
#[cfg(not(verus_keep_ghost))]
pub mod trace_metadata {
    pub use crate::trace_source::publish_metadata;
}

verus! {

/// Preserve the receipt and forward its original stdout only when a passed
/// operation declares compiler output. Other present receipts carry no stdout.
pub fn binding_original<'a, T>(
    state: &str, compiler_output: bool, original: Option<(T, &'a [u8])>,
) -> (out: Option<(T, &'a [u8])>)
    ensures match (original, out) {
        (None, None) => true,
        (Some((receipt, bytes)), Some((identity, sent))) => identity == receipt
            && if compiler_output && state@ == "passed"@ { sent == bytes } else { sent.len() == 0 },
        _ => false,
    },
{
    match original {
        None => None,
        Some((receipt, raw)) => {
            let stdout: &[u8] = if compiler_output {
                match admitted_report(raw, state, "passed") { Some(bytes) => bytes, None => &[] }
            } else { &[] };
            Some((receipt, stdout))
        },
    }
}

/// A plan with missing inputs stays blocked before any route query.
pub fn can_validate_selected_plan(blocked: &[String]) -> (ready: bool)
    ensures ready == (blocked.len() == 0),
{
    blocked.is_empty()
}

/// A blocked replacement must not be routed. Only the admitted order feeds source planning.
pub fn validate_source_plan<T,O:FnOnce()->Result<T,String>,S:FnOnce(T)->Result<(),String>>(
    blocked:&[String], order:O, source:S,
) -> (result:Result<(),String>)
    requires blocked.len() == 0 ==> order.requires(()),
        forall|v:T| blocked.len() == 0 && order.ensures((),Ok(v)) ==> source.requires((v,)),
    ensures if blocked.len() > 0 { result == Ok(()) }
        else { (result matches Err(e) && order.ensures((),Err(e))) ||
            exists|v:T| order.ensures((),Ok(v)) && source.ensures((v,),result) },
{
    if !can_validate_selected_plan(blocked) { return Ok(()); }
    source(order()?)
}

/// Both scoped consumers reject blocked obligations before consulting the unit registry.
pub fn required_selection<U,T,F:FnOnce(U)->Result<T,String>,B:FnOnce()->String>(
    blocked:&[String], units:Option<U>, missing:&str, select:F, explain:B,
) -> (out:Result<T,String>)
    requires blocked.len() > 0 ==> explain.requires(()),
        forall|u:U| blocked.len() == 0 && units == Some(u) ==> select.requires((u,)),
    ensures if blocked.len() > 0 {
        out matches Err(e) && explain.ensures((),e)
    } else { match units {
        None => out matches Err(e) && e@ == missing@,
        Some(u) => select.ensures((u,),out),
    } },
{
    if !can_validate_selected_plan(blocked) { return Err(explain()); }
    match units { Some(u) => select(u), None => Err(missing.to_string()) }
}

/// Registered hosts admit action references only from their full configuration.
pub open spec fn authoritative_tool_present(
    registered: bool, registration_contains: bool, profile_contains: bool,
) -> bool {
    if registered { registration_contains } else { profile_contains }
}

pub fn action_tool_allowed(
    registered: bool, registration_contains: bool, profile_contains: bool,
) -> (allowed: bool)
    ensures allowed == authoritative_tool_present(
        registered, registration_contains, profile_contains,
    ),
{
    if registered { registration_contains } else { profile_contains }
}

pub enum ActionIssue { Tool, Argument }

pub open spec fn contains_nul(value:Seq<char>) -> bool {
    exists|s:&str| s@ == value && s.spec_bytes().contains(0u8)
}

/// An unknown tool takes precedence over any invalid argument.
pub fn action_issue(registered:bool, configured:bool, local:bool, argv:&[String])
    -> (issue:Option<ActionIssue>)
    ensures issue == if !authoritative_tool_present(registered,configured,local) {
        Some(ActionIssue::Tool)
    } else if exists|i:int| 0 <= i < argv.len() && contains_nul((#[trigger] argv@[i])@) {
        Some(ActionIssue::Argument)
    } else { None },
{
    if !action_tool_allowed(registered,configured,local) { return Some(ActionIssue::Tool); }
    let mut i = 0usize;
    while i < argv.len()
        invariant authoritative_tool_present(registered,configured,local),
            i <= argv.len(), forall|j:int| 0 <= j < i ==> !contains_nul((#[trigger] argv@[j])@),
        decreases argv.len() - i,
    {
        let arg = argv[i].as_str();
        if arg.as_bytes().contains(&0u8) {
            assert(contains_nul(argv@[i as int]@));
            return Some(ActionIssue::Argument);
        }
        assert forall|s:&str| s@ == arg@ implies s.spec_bytes() == arg.spec_bytes() by {}
        i += 1;
    }
    None
}

pub open spec fn operation_status(state: Seq<char>) -> Status {
    if state == "passed"@ { Status::Passed }
    else if state == "blocked"@ { Status::Blocked }
    else { Status::Failed }
}

pub open spec fn operation_exit(state: Seq<char>, observed: Option<i32>) -> Option<i32> {
    match observed {
        Some(code) => if state == "passed"@ || code != 0 { Some(code) } else { None },
        None => None,
    }
}

pub open spec fn operation_cause(error: &Option<String>) -> Seq<char> {
    match error {
        Some(cause) => cause@,
        None => "registered command completed with matching receipt"@,
    }
}

/// 直接生成现役 CheckResult；失败回执中的零退出只留在原回执，不冒充失败退出。
pub fn operation_result(
    operation: &str, state: &str, error: &Option<String>, observed: Option<i32>,
) -> (row: CheckResult)
    ensures row.id@ == operation@,
        row.status == operation_status(state@),
        row.cause@ == operation_cause(error),
        row.exit_code == operation_exit(state@, observed),
{
    let passed = equal_text(state, "passed");
    let status = if passed { Status::Passed }
        else if equal_text(state, "blocked") { Status::Blocked }
        else { Status::Failed };
    let cause = match error {
        Some(cause) => cause.clone(),
        None => "registered command completed with matching receipt".to_string(),
    };
    let exit_code = match observed {
        Some(code) => if passed || code != 0 { Some(code) } else { None },
        None => None,
    };
    CheckResult { id: operation.to_string(), status, cause, exit_code }
}

pub open spec fn source_binding_failed<T>(state: Seq<char>, binding: &Result<T, String>) -> bool {
    state == "passed"@ && binding.is_err()
}

/// 源码绑定失败不能沿用原 passed；原进程及其真实零退出仍保留在原回执。
pub fn operation_result_with_sources<T>(
    operation: &str, state: &str, error: &Option<String>, observed: Option<i32>,
    binding: Result<T, String>,
) -> (row: CheckResult)
    ensures row.id@ == operation@,
        row.status == if source_binding_failed(state@, &binding) { Status::Failed }
            else { operation_status(state@) },
        row.cause@ == match binding {
            Err(cause) => if state@ == "passed"@ { cause@ } else { operation_cause(error) },
            Ok(_) => operation_cause(error),
        },
        row.exit_code == if source_binding_failed(state@, &binding) {
            operation_exit("failed"@, observed)
        } else { operation_exit(state@, observed) },
{
    match binding {
        Err(cause) => {
            if equal_text(state, "passed") {
                proof {
                    reveal_strlit("failed"); reveal_strlit("passed"); reveal_strlit("blocked");
                    assert("failed"@[0] != "passed"@[0]);
                    assert("failed"@.len() != "blocked"@.len());
                }
                operation_result(operation, "failed", &Some(cause), observed)
            } else { operation_result(operation, state, error, observed) }
        },
        Ok(_) => operation_result(operation, state, error, observed),
    }
}

pub fn coverage_cause(cause: String, required: bool) -> (result: String)
    ensures result@ == if required { "E_VERUS_COVERAGE: "@ + cause@ } else { cause@ },
{
    if required { "E_VERUS_COVERAGE: ".to_string().concat(cause.as_str()) } else { cause }
}

/// A required compiler operation that failed or was blocked cannot establish source coverage.
pub fn coverage_result(mut row: CheckResult, required_proof: bool) -> (result: CheckResult)
    ensures result.id@ == row.id@, result.status == row.status, result.exit_code == row.exit_code,
        result.cause@ == if required_proof && (row.status == Status::Failed || row.status == Status::Blocked) {
            "E_VERUS_COVERAGE: "@ + row.cause@
        } else { row.cause@ },
{
    row.cause = coverage_cause(row.cause, required_proof && matches!(row.status, Status::Failed | Status::Blocked));
    row
}

/// Replay and the public response must use the same evidence format.
pub fn execution_labels(initial: bool, retain: bool, scoped: bool)
    -> (out: (bool, &'static str, &'static str))
    ensures out.0 == (retain && !scoped),
        out.1@ == if initial { "initial-inventory"@ } else { "delta"@ },
        out.2@ == if out.0 { "chrono-ci-executions/retained-results-v1"@ }
            else { "chrono-ci-executions/v2"@ },
{
    let local = reply_validation::retained_global(retain, scoped);
    let mode = if initial { "initial-inventory" } else { "delta" };
    let schema = if local { "chrono-ci-executions/retained-results-v1" }
        else { "chrono-ci-executions/v2" };
    (local, mode, schema)
}

/// The inventory has passed. Number blocked obligations from one, in their
/// original order. The caller formats the supplied ordinal for the wire.
pub fn inventory_rows<F:Fn(usize)->String>(blocked: &[String], label: F)
    -> (rows: Vec<CheckResult>)
    requires forall|n:usize| n > 0 ==> label.requires((n,)),
    ensures rows.len() == 1 + blocked.len(),
        rows[0].id@ == "ci.inventory"@ && rows[0].status == Status::Passed &&
        rows[0].cause@ == "fixed candidate and registered endpoint inventory validated"@ &&
        rows[0].exit_code.is_none(),
        forall|j:int| 1 <= j < rows.len() ==> {
            let r = #[trigger] rows@[j];
            r.status == Status::Blocked && r.cause@ == blocked@[j-1]@ &&
            r.exit_code.is_none() && label.ensures((j as usize,), r.id)
        },
{
    let mut rows = vec![CheckResult {
        id:"ci.inventory".to_string(), status:Status::Passed,
        cause:"fixed candidate and registered endpoint inventory validated".to_string(), exit_code:None,
    }];
    for i in 0..blocked.len()
        invariant
            forall|n:usize| n > 0 ==> label.requires((n,)),
            rows.len() == 1 + i,
            rows[0].id@ == "ci.inventory"@ && rows[0].status == Status::Passed &&
            rows[0].cause@ == "fixed candidate and registered endpoint inventory validated"@ &&
            rows[0].exit_code.is_none(),
            forall|j:int| 1 <= j < rows.len() ==> {
                let r = #[trigger] rows@[j];
                r.status == Status::Blocked && r.cause@ == blocked@[j-1]@ &&
                r.exit_code.is_none() && label.ensures((j as usize,), r.id)
            },
    {
        let id = label(rows.len());
        rows.push(CheckResult {id, status:Status::Blocked, cause:blocked[i].clone(), exit_code:None});
    }
    rows
}

/// Keep every execution or replacement row ahead of the global exclusions.
pub fn append_not_required(rows: &mut Vec<CheckResult>, names: &[&str])
    ensures final(rows).len() == old(rows).len() + names.len(),
        final(rows)@.take(old(rows).len() as int) == old(rows)@,
        forall|j:int| old(rows).len() <= j < final(rows).len() ==> {
            let r = #[trigger] final(rows)@[j];
            r.id@ == names@[j-old(rows).len()]@ && r.status == Status::NotRequired &&
            r.cause@ == "outside explicit DELTA execution closure"@ && r.exit_code.is_none()
        },
{
    assert(rows@.take(old(rows).len() as int) =~= old(rows)@);
    for i in 0..names.len()
        invariant rows.len() == old(rows).len() + i,
            rows@.take(old(rows).len() as int) == old(rows)@,
            forall|j:int| old(rows).len() <= j < rows.len() ==> {
                let r = #[trigger] rows@[j];
                r.id@ == names@[j-old(rows).len()]@ && r.status == Status::NotRequired &&
                r.cause@ == "outside explicit DELTA execution closure"@ && r.exit_code.is_none()
            },
    {
        rows.push(CheckResult {
            id:names[i].to_string(), status:Status::NotRequired,
            cause:"outside explicit DELTA execution closure".to_string(), exit_code:None,
        });
        assert(rows@.take(old(rows).len() as int) =~= old(rows)@);
    }
}

pub open spec fn report_failure(rows: Seq<CheckResult>) -> bool {
    exists|i: int| 0 <= i < rows.len()
        && ((#[trigger] rows[i]).status == Status::Failed || rows[i].status == Status::Blocked)
}

pub open spec fn report_status(rows: Seq<CheckResult>) -> Status {
    if report_failure(rows) { Status::Failed } else { Status::Passed }
}

/// 本地／单元和离线汇总使用同一真实结果列表，失败或阻断均不能生成通过。
pub fn first_failure(rows: &Vec<CheckResult>) -> (found: Option<usize>)
    ensures found.is_some() == report_failure(rows@),
        match found {
            Some(i) => i < rows.len() && (rows[i as int].status == Status::Failed
                    || rows[i as int].status == Status::Blocked)
                && forall|j: int| 0 <= j < i ==> (#[trigger] rows[j]).status != Status::Failed
                    && rows[j].status != Status::Blocked,
            None => true,
        },
{
    let mut i = 0;
    while i < rows.len()
        invariant 0 <= i <= rows.len(),
            forall|j: int| 0 <= j < i ==> (#[trigger] rows[j]).status != Status::Failed
                && rows[j].status != Status::Blocked,
        decreases rows.len() - i,
    {
        if matches!(rows[i].status, Status::Failed | Status::Blocked) {
            assert(report_failure(rows@));
            return Some(i);
        }
        i += 1;
    }
    None
}

pub fn response_status(rows: &Vec<CheckResult>) -> (status: Status)
    ensures status == report_status(rows@),
{
    if first_failure(rows).is_some() { Status::Failed } else { Status::Passed }
}

pub open spec fn all_not_required(rows: Seq<CheckResult>) -> bool {
    forall|i: int| 0 <= i < rows.len() ==> (#[trigger] rows[i]).status == Status::NotRequired
}

fn only_not_required(rows: &Vec<CheckResult>) -> (all: bool)
    ensures all == all_not_required(rows@),
{
    let mut index = 0;
    while index < rows.len()
        invariant
            0 <= index <= rows.len(),
            forall|j: int| 0 <= j < index ==> (#[trigger] rows[j]).status == Status::NotRequired,
        decreases rows.len() - index,
    {
        if !matches!(rows[index].status, Status::NotRequired) {
            assert(!all_not_required(rows@));
            return false;
        }
        index += 1;
    }
    true
}

/// The collection reads the recorded status and the exit of the same unit process.
pub fn unit_outcome_matches(rows: &Vec<CheckResult>, reported: Status, exit: i32) -> (ok: bool)
    ensures ok == (rows.len() > 0
        && report_failure(rows@) == (reported == Status::Failed || reported == Status::Blocked)
        && report_failure(rows@) == (exit != 0)
        && all_not_required(rows@) == (reported == Status::NotRequired)),
{
    if rows.is_empty() { return false; }
    let failed = first_failure(rows).is_some();
    failed == matches!(reported, Status::Failed | Status::Blocked)
        && failed == (exit != 0)
        && only_not_required(rows) == matches!(reported, Status::NotRequired)
}

/// 原异常产生唯一库存失败记录；状态与该实际记录同源。
pub fn inventory_failure(cause: String) -> (failure: (Status, Vec<CheckResult>))
    ensures failure.0 == report_status(failure.1@), failure.0 == Status::Failed,
        failure.1.len() == 1, failure.1[0].id@ == "ci.inventory"@,
        failure.1[0].status == Status::Failed, failure.1[0].cause@ == cause@,
        failure.1[0].exit_code.is_none(),
{
    let rows = vec![CheckResult {
        id: "ci.inventory".to_string(), status: Status::Failed, cause, exit_code: None,
    }];
    assert(report_failure(rows@));
    (Status::Failed, rows)
}

/// Replace the provisional inventory row without losing any completed units.
pub fn rejected_collection(mut rows: Vec<CheckResult>, cause: String)
    -> (response: (Status, Vec<CheckResult>))
    ensures response.0 == Status::Failed, report_status(response.1@) == Status::Failed,
        response.1.len() > 0, response.1@[0].id@ == "ci.inventory"@,
        response.1@[0].cause == cause, response.1@[0].status == Status::Failed,
        response.1.len() == if rows.len() == 0 { 1int } else { rows.len() as int },
        forall|i:int| 1 <= i < rows.len() ==> response.1@[i] == rows@[i],
{
    let row = CheckResult { id: "ci.inventory".to_string(), status: Status::Failed, cause, exit_code: None };
    if rows.len() == 0 { rows.push(row); }
    else { rows.set(0, row); }
    assert(rows@[0].status == Status::Failed);
    assert(report_failure(rows@));
    (Status::Failed, rows)
}

pub enum CollectionCheck { Storage, Snapshot }

fn append_failure(rows:&mut Vec<CheckResult>, id:&str, cause:String)
    ensures final(rows).len() == old(rows).len() + 1,
        final(rows)@.drop_last() == old(rows)@, final(rows)@.last().status == Status::Failed,
        final(rows)@.last().id@ == id@, final(rows)@.last().cause == cause,
        final(rows)@.last().exit_code.is_none(), report_status(final(rows)@) == Status::Failed,
{
    rows.push(CheckResult { id: id.to_string(), status: Status::Failed, cause, exit_code: None });
    assert(report_failure(rows@));
}

/// The first infrastructure failure still rejects a clean collection. Once a
/// rejection exists, preserve its rows and evidence and append the late cause.
pub fn collection_check(rows:&mut Vec<CheckResult>, checked:Result<(),String>, stage:CollectionCheck)
    -> (out:Result<(),String>)
    ensures match checked {
        Ok(()) => out == Ok(()) && final(rows)@ == old(rows)@,
        Err(error) => if report_failure(old(rows)@) {
            out == Ok(()) && final(rows).len() == old(rows).len() + 1 &&
            final(rows)@.drop_last() == old(rows)@ && final(rows)@.last().status == Status::Failed &&
            final(rows)@.last().cause == error && final(rows)@.last().exit_code.is_none() &&
            report_status(final(rows)@) == Status::Failed &&
            final(rows)@.last().id@ == match stage {
                CollectionCheck::Storage => "ci.retained-originals"@,
                CollectionCheck::Snapshot => "ci.post-snapshot"@,
            }
        } else { out == Err(error) && final(rows)@ == old(rows)@ },
    },
{
    if let Err(error) = checked {
        if first_failure(rows).is_none() { return Err(error); }
        let id = match stage {
            CollectionCheck::Storage => "ci.retained-originals",
            CollectionCheck::Snapshot => "ci.post-snapshot",
        };
        append_failure(rows,id,error);
    }
    Ok(())
}

pub fn post_snapshot(rows: &mut Vec<CheckResult>, checked: Result<(),String>)
    ensures match checked {
        Ok(()) => final(rows)@ == old(rows)@,
        Err(error) => final(rows).len() == old(rows).len() + 1 &&
            final(rows)@.drop_last() == old(rows)@ && final(rows)@.last().status == Status::Failed &&
            final(rows)@.last().id@ == "ci.post-snapshot"@ && final(rows)@.last().cause == error &&
            report_status(final(rows)@) == Status::Failed,
    },
{
    if let Err(error) = checked {
        append_failure(rows,"ci.post-snapshot",error);
    }
}

/// The sealed policy alone enables diagnostics. A tool path only overrides the default.
pub fn diagnostic_program<T>(policy: Option<&T>, configured: Option<&String>)
    -> (program: Option<String>)
    ensures match policy {
        None => program is None,
        Some(_) => program is Some && match configured {
            Some(path) => program.unwrap()@ == path@,
            None => program.unwrap()@ == "chrono-diagnostics"@,
        },
    },
{
    if policy.is_none() { return None; }
    Some(match configured {
        Some(path) => path.clone(),
        None => "chrono-diagnostics".to_string(),
    })
}

/// A failing reader must not hide earlier diagnostics or replace the opening evidence.
pub fn finish_reader<E, T, D, F, O, M>(
    evidence: E, closed: Result<T, String>, errors: &mut Vec<D>, finish: F, opening: O, encode: M,
) -> (facts: T)
    where F: FnOnce(E, T) -> T, O: FnOnce(E) -> T, M: FnOnce(&'static str, String) -> D,
    requires match closed {
        Ok(value) => finish.requires((evidence, value)),
        Err(error) => opening.requires((evidence,)) && encode.requires(("E_GIT_FACTS", error)),
    },
    ensures match closed {
        Ok(value) => finish.ensures((evidence, value), facts) && final(errors)@ == old(errors)@,
        Err(error) => opening.ensures((evidence,), facts)
            && exists|row:D| #[trigger] encode.ensures(("E_GIT_FACTS", error), row)
                && final(errors)@ == old(errors)@.push(row),
    },
{
    match closed {
        Ok(value) => finish(evidence, value),
        Err(error) => {
            let row = encode("E_GIT_FACTS", error);
            assert(encode.ensures(("E_GIT_FACTS", error), row));
            errors.push(row);
            opening(evidence)
        },
    }
}

/// Append project messages after the diagnostic session and Git reader in their original order.
pub fn finish_diagnostics<'a, D, F: Fn(&'static str, &'a String) -> D>(
    rows: &mut Vec<CheckResult>, status: &mut Status, mut errors: Vec<D>, projects: &'a [String],
    encode: F,
) -> (reported: Option<Vec<D>>)
    requires forall|i:int| 0 <= i < projects.len() ==>
        #[trigger] encode.requires(("E_PROJECT_TRACE", &projects@[i])),
    ensures
        reported.is_none() == (errors.len() == 0 && projects.len() == 0),
        match reported {
            None => final(rows)@ == old(rows)@ && *final(status) == *old(status),
            Some(all) => {
                &&& all.len() == errors.len() + projects.len()
                &&& all@.take(errors.len() as int) == errors@
                &&& forall|i:int| errors.len() <= i < all.len() ==>
                    encode.ensures(("E_PROJECT_TRACE", &projects@[i - errors.len()]), #[trigger] all@[i])
                &&& *final(status) == Status::Failed
                &&& final(rows).len() == old(rows).len() + 1
                &&& final(rows)@.drop_last() == old(rows)@
                &&& final(rows)@.last().id@ == "ci.execution-diagnostics"@
                &&& final(rows)@.last().status == Status::Failed
            },
        },
{
    let ghost prefix = errors@;
    let mut i = 0;
    while i < projects.len()
        invariant
            i <= projects.len(), errors.len() == prefix.len() + i,
            errors@.take(prefix.len() as int) == prefix,
            forall|j:int| 0 <= j < projects.len() ==>
                #[trigger] encode.requires(("E_PROJECT_TRACE", &projects@[j])),
            forall|j:int| 0 <= j < i ==>
                encode.ensures(("E_PROJECT_TRACE", &projects@[j]), #[trigger] errors@[prefix.len() + j]),
        decreases projects.len() - i,
    {
        let row = encode("E_PROJECT_TRACE", &projects[i]);
        assert(encode.ensures(("E_PROJECT_TRACE", &projects@[i as int]), row));
        errors.push(row);
        assert(errors@.take(prefix.len() as int) =~= prefix);
        i += 1;
    }
    if let Some(failed) = diagnostic_status(rows, errors.len()) {
        assert forall|k:int| prefix.len() <= k < errors.len() implies
            encode.ensures(("E_PROJECT_TRACE", &projects@[k - prefix.len()]), #[trigger] errors@[k]) by {
            let j = k - prefix.len();
            assert(encode.ensures(("E_PROJECT_TRACE", &projects@[j]), errors@[prefix.len() + j]));
        }
        *status = failed;
        Some(errors)
    } else {
        None
    }
}

pub fn diagnostic_status(rows: &mut Vec<CheckResult>, errors: usize) -> (status: Option<Status>)
    ensures if errors == 0 { status.is_none() && final(rows)@ == old(rows)@ }
        else { status == Some(Status::Failed) && final(rows).len() == old(rows).len() + 1 &&
            final(rows)@.drop_last() == old(rows)@ && report_status(final(rows)@) == Status::Failed &&
            final(rows)@.last().id@ == "ci.execution-diagnostics"@ &&
            final(rows)@.last().status == Status::Failed },
{
    if errors == 0 { return None; }
    Some(diagnostic_failure(rows))
}

/// 诊断失败追加原有列表，保全先前顺序、重复及全部字段，并产生失败终态。
pub fn diagnostic_failure(rows: &mut Vec<CheckResult>) -> (status: Status)
    ensures final(rows).len() == old(rows).len() + 1,
        final(rows)@.take(old(rows).len() as int) == old(rows)@,
        final(rows)@.last().id@ == "ci.execution-diagnostics"@,
        final(rows)@.last().status == Status::Failed,
        final(rows)@.last().cause@ == "execution diagnostic publication failed; original errors retained"@,
        final(rows)@.last().exit_code.is_none(),
        status == Status::Failed, status == report_status(final(rows)@),
{
    rows.push(CheckResult {
        id: "ci.execution-diagnostics".to_string(), status: Status::Failed,
        cause: "execution diagnostic publication failed; original errors retained".to_string(),
        exit_code: None,
    });
    assert(report_failure(rows@));
    Status::Failed
}

pub open spec fn matching_result(
    values: Seq<CheckResult>, id: Seq<char>, status: Status, exit_code: Option<i32>,
) -> bool {
    exists|i: int| 0 <= i < values.len() && (#[trigger] values[i]).id@ == id
        && values[i].status == status && values[i].exit_code == exit_code
}

/// 同一条实际结果必须同时满足精确 ID、状态与退出码。
pub fn has_result(
    values: &Vec<CheckResult>, id: &str, status: &Status, exit_code: Option<i32>,
) -> (found: bool)
    ensures found <==> matching_result(values@, id@, *status, exit_code),
{
    let mut i = 0;
    while i < values.len()
        invariant 0 <= i <= values.len(),
            forall|j: int| 0 <= j < i ==> !(
                (#[trigger] values[j]).id@ == id@ && values[j].status == *status
                    && values[j].exit_code == exit_code),
        decreases values.len() - i,
    {
        let value = &values[i];
        if equal_text(value.id.as_str(), id) && value.status as u8 == *status as u8
            && value.exit_code == exit_code {
            return true;
        }
        i += 1;
    }
    false
}

/// Match the process original and the result row to the same planned operation.
pub fn operation_accepted(rows: &Vec<CheckResult>, planned: &str, recorded: Option<&str>,
    exit: i32, failure: bool) -> (accepted: bool)
    ensures accepted == (exit == 0 && !failure && (recorded matches Some(name) && name@ == planned@)
        && matching_result(rows@, planned@, Status::Passed, Some(0i32))),
{
    let Some(name) = recorded else { return false; };
    equal_text(name, planned) && exit == 0 && !failure
        && has_result(rows, planned, &Status::Passed, Some(0))
}

pub fn execution_error(same_names: bool, executed: usize, planned: usize, schema: Option<&str>)
    -> (error: Option<&'static str>)
    ensures error == if !same_names || executed != planned { Some("unit execution coverage missing or extra") }
        else if schema matches Some(v) && v@ == "chrono-ci-executions/v2"@ { None }
        else { Some("unsupported or missing unit execution evidence schema") },
{
    if !same_names || executed != planned { return Some("unit execution coverage missing or extra"); }
    if let Some(value) = schema {
        if equal_text(value,"chrono-ci-executions/v2") { return None; }
    }
    Some("unsupported or missing unit execution evidence schema")
}

pub fn receipt_error(duplicate: bool, encoded: bool) -> (error: Option<&'static str>)
    ensures error == if duplicate { Some("unit execution has duplicate process evidence") }
        else if !encoded { Some("unit execution process encoding required") } else { None },
{
    if duplicate { Some("unit execution has duplicate process evidence") }
    else if encoded { None }
    else { Some("unit execution process encoding required") }
}

pub fn coverage_accepted(rows: &Vec<CheckResult>, operations: &Vec<&str>, unselected: &Vec<&str>)
    -> (accepted: bool)
    ensures accepted == (valid_result_states(rows@, unselected@)
        && report_result_membership(rows@, expected_result_ids(operations@, unselected@))),
{
    matches_result_states(rows, unselected) && matches_report_result_ids(rows, operations, unselected)
}

pub open spec fn valid_result_states(values: Seq<CheckResult>, not_required: Seq<&str>) -> bool {
    matching_result(values, "ci.inventory"@, Status::Passed, None)
        && forall|i: int| 0 <= i < values.len()
            && text_member(not_required, (#[trigger] values[i]).id@)
                ==> values[i].status == Status::NotRequired
}

/// 库存标记要求 Passed/None；未要求结果只约束状态，保留原退出码合同。
pub fn matches_result_states(values: &Vec<CheckResult>, not_required: &Vec<&str>) -> (valid: bool)
    ensures valid <==> valid_result_states(values@, not_required@),
{
    if !has_result(values, "ci.inventory", &Status::Passed, None) { return false; }
    let mut i = 0;
    while i < values.len()
        invariant 0 <= i <= values.len(),
            matching_result(values@, "ci.inventory"@, Status::Passed, None),
            forall|j: int| 0 <= j < i
                && text_member(not_required@, (#[trigger] values[j]).id@)
                    ==> values[j].status == Status::NotRequired,
        decreases values.len() - i,
    {
        let value = &values[i];
        if contains_text(not_required, value.id.as_str())
            && !matches!(value.status, Status::NotRequired) { return false; }
        i += 1;
    }
    true
}

pub open spec fn text_member(values: Seq<&str>, target: Seq<char>) -> bool {
    exists|i: int| 0 <= i < values.len() && (#[trigger] values[i])@ == target
}

pub fn contains_text(values: &Vec<&str>, target: &str) -> (found: bool)
    ensures found <==> text_member(values@, target@),
{
    let mut i = 0;
    while i < values.len()
        invariant
            0 <= i <= values.len(),
            forall|j: int| 0 <= j < i ==> (#[trigger] values[j])@ != target@,
        decreases values.len() - i,
    {
        if equal_text(values[i], target) { return true; }
        i += 1;
    }
    false
}

pub open spec fn same_text_membership(actual: Seq<&str>, expected: Seq<&str>) -> bool {
    (forall|i: int| 0 <= i < actual.len() ==>
        text_member(expected, (#[trigger] actual[i])@))
        && (forall|i: int| 0 <= i < expected.len() ==>
            text_member(actual, (#[trigger] expected[i])@))
}

/// 不依赖顺序。重复 ID 的拒绝归响应协议，不由集合相等推导唯一性。
pub fn matches_text_membership(actual: &Vec<&str>, expected: &Vec<&str>) -> (matches: bool)
    ensures matches <==> same_text_membership(actual@, expected@),
{
    let mut i = 0;
    while i < actual.len()
        invariant 0 <= i <= actual.len(),
            forall|j: int| 0 <= j < i ==>
                text_member(expected@, (#[trigger] actual[j])@),
        decreases actual.len() - i,
    {
        if !contains_text(expected, actual[i]) { return false; }
        i += 1;
    }
    let mut i = 0;
    while i < expected.len()
        invariant 0 <= i <= expected.len(),
            forall|j: int| 0 <= j < actual.len() ==>
                text_member(expected@, (#[trigger] actual[j])@),
            forall|j: int| 0 <= j < i ==>
                text_member(actual@, (#[trigger] expected[j])@),
        decreases expected.len() - i,
    {
        if !contains_text(actual, expected[i]) { return false; }
        i += 1;
    }
    true
}

pub open spec fn text_values(values: Seq<&str>) -> Seq<Seq<char>> {
    values.map(|i: int, text: &str| text@)
}

pub open spec fn character_member(values: Seq<Seq<char>>, target: Seq<char>) -> bool {
    exists|i: int| 0 <= i < values.len() && (#[trigger] values[i]) == target
}

proof fn text_member_representation(values: Seq<&str>, target: Seq<char>)
    ensures text_member(values, target) <==> character_member(text_values(values), target),
{
    if text_member(values, target) {
        let i = choose|i: int| 0 <= i < values.len() && (#[trigger] values[i])@ == target;
        assert(text_values(values)[i] == target);
    }
    if character_member(text_values(values), target) {
        let i = choose|i: int| 0 <= i < text_values(values).len()
            && text_values(values)[i] == target;
        assert(values[i]@ == target);
    }
}

pub open spec fn result_membership(actual: Seq<&str>, expected: Seq<Seq<char>>) -> bool {
    (forall|i: int| 0 <= i < actual.len() ==>
        character_member(expected, (#[trigger] actual[i])@))
        && (forall|i: int| 0 <= i < expected.len() ==>
            text_member(actual, #[trigger] expected[i]))
}

proof fn result_membership_representation(actual: Seq<&str>, expected: Seq<&str>)
    ensures same_text_membership(actual, expected)
        <==> result_membership(actual, text_values(expected)),
{
    if same_text_membership(actual, expected) {
        assert forall|i: int| 0 <= i < actual.len() implies
            character_member(text_values(expected), (#[trigger] actual[i])@) by {
                text_member_representation(expected, actual[i]@);
            }
        assert forall|i: int| 0 <= i < text_values(expected).len() implies
            text_member(actual, #[trigger] text_values(expected)[i]) by {
                assert(text_values(expected)[i] == expected[i]@);
                assert(text_member(actual, expected[i]@));
            }
    }
    if result_membership(actual, text_values(expected)) {
        assert forall|i: int| 0 <= i < actual.len() implies
            text_member(expected, (#[trigger] actual[i])@) by {
                text_member_representation(expected, actual[i]@);
            }
        assert forall|i: int| 0 <= i < expected.len() implies
            text_member(actual, (#[trigger] expected[i])@) by {
                assert(text_values(expected)[i] == expected[i]@);
                assert(text_member(actual, text_values(expected)[i]));
            }
    }
}

pub open spec fn expected_result_ids(
    operations: Seq<&str>, not_required: Seq<&str>,
) -> Seq<Seq<char>> {
    seq!["ci.inventory"@] + text_values(operations) + text_values(not_required)
}

/// 借用登记列表，逐项保留原顺序、重复及完整字符串身份。
pub fn borrow_texts<'a>(values: &'a Vec<String>) -> (texts: Vec<&'a str>)
    ensures texts.len() == values.len(),
        forall|i: int| 0 <= i < values.len() ==> (#[trigger] texts[i])@ == values[i]@,
{
    let mut texts: Vec<&'a str> = Vec::new();
    let mut i = 0;
    while i < values.len()
        invariant 0 <= i <= values.len(), texts.len() == i,
            forall|j: int| 0 <= j < i ==> (#[trigger] texts[j])@ == values[j]@,
        decreases values.len() - i,
    {
        texts.push(values[i].as_str());
        i += 1;
    }
    texts
}

/// 借用真实报告字段，逐项保留原顺序、重复及完整字符串身份。
pub fn result_ids<'a>(values: &'a Vec<CheckResult>) -> (ids: Vec<&'a str>)
    ensures ids.len() == values.len(),
        forall|i: int| 0 <= i < values.len() ==> (#[trigger] ids[i])@ == values[i].id@,
{
    let mut ids: Vec<&'a str> = Vec::new();
    let mut i = 0;
    while i < values.len()
        invariant 0 <= i <= values.len(), ids.len() == i,
            forall|j: int| 0 <= j < i ==> (#[trigger] ids[j])@ == values[j].id@,
        decreases values.len() - i,
    {
        ids.push(values[i].id.as_str());
        i += 1;
    }
    ids
}

pub open spec fn report_id_member(actual: Seq<CheckResult>, id: Seq<char>) -> bool {
    exists|j: int| 0 <= j < actual.len() && (#[trigger] actual[j]).id@ == id
}

pub open spec fn report_result_membership(
    actual: Seq<CheckResult>, expected: Seq<Seq<char>>,
) -> bool {
    (forall|i: int| 0 <= i < actual.len() ==>
        character_member(expected, (#[trigger] actual[i]).id@))
        && (forall|i: int| 0 <= i < expected.len() ==>
            report_id_member(actual, #[trigger] expected[i]))
}

proof fn report_membership_representation(
    actual: Seq<CheckResult>, ids: Seq<&str>, expected: Seq<Seq<char>>,
)
    requires ids.len() == actual.len(),
        forall|i: int| 0 <= i < actual.len() ==> (#[trigger] ids[i])@ == actual[i].id@,
    ensures result_membership(ids, expected) <==> report_result_membership(actual, expected),
{
    if result_membership(ids, expected) {
        assert forall|i: int| 0 <= i < actual.len() implies
            character_member(expected, (#[trigger] actual[i]).id@) by {
                assert(actual[i].id@ == ids[i]@);
            }
        assert forall|i: int| 0 <= i < expected.len() implies
            report_id_member(actual, #[trigger] expected[i]) by {
                let j = choose|j: int| 0 <= j < ids.len()
                    && (#[trigger] ids[j])@ == expected[i];
                assert(actual[j].id@ == expected[i]);
            }
    }
    if report_result_membership(actual, expected) {
        assert forall|i: int| 0 <= i < ids.len() implies
            character_member(expected, (#[trigger] ids[i])@) by {
                assert(ids[i]@ == actual[i].id@);
            }
        assert forall|i: int| 0 <= i < expected.len() implies
            text_member(ids, #[trigger] expected[i]) by {
                let j = choose|j: int| 0 <= j < actual.len()
                    && (#[trigger] actual[j]).id@ == expected[i];
                assert(ids[j]@ == expected[i]);
            }
    }
}

/// 直接从真实报告取得 ID；调用方无需提供未经证明的字段投影。
pub fn matches_report_result_ids(
    actual: &Vec<CheckResult>, operations: &Vec<&str>, not_required: &Vec<&str>,
) -> (matches: bool)
    ensures matches <==> report_result_membership(
        actual@, expected_result_ids(operations@, not_required@)),
{
    let ids = result_ids(actual);
    let matches = matches_result_ids(&ids, operations, not_required);
    proof {
        report_membership_representation(
            actual@, ids@, expected_result_ids(operations@, not_required@));
    }
    matches
}

/// 期望结果恰为库存、登记操作和未要求测试；不从实际结果补期望。
pub fn matches_result_ids(
    actual: &Vec<&str>, operations: &Vec<&str>, not_required: &Vec<&str>,
) -> (matches: bool)
    ensures matches <==> result_membership(
        actual@, expected_result_ids(operations@, not_required@)),
{
    let mut expected = Vec::new();
    expected.push("ci.inventory");
    let mut i = 0;
    while i < operations.len()
        invariant 0 <= i <= operations.len(),
            text_values(expected@) == seq!["ci.inventory"@] + text_values(operations@).take(i as int),
        decreases operations.len() - i,
    {
        let ghost before = text_values(expected@);
        expected.push(operations[i]);
        proof {
            assert(text_values(expected@) =~= before.push(operations@[i as int]@));
            assert(text_values(operations@).take(i + 1)
                =~= text_values(operations@).take(i as int).push(operations@[i as int]@));
        }
        i += 1;
    }
    let mut i = 0;
    while i < not_required.len()
        invariant 0 <= i <= not_required.len(),
            text_values(expected@) == seq!["ci.inventory"@] + text_values(operations@)
                + text_values(not_required@).take(i as int),
        decreases not_required.len() - i,
    {
        let ghost before = text_values(expected@);
        expected.push(not_required[i]);
        proof {
            assert(text_values(expected@) =~= before.push(not_required@[i as int]@));
            assert(text_values(not_required@).take(i + 1)
                =~= text_values(not_required@).take(i as int).push(not_required@[i as int]@));
        }
        i += 1;
    }
    let matches = matches_text_membership(actual, &expected);
    proof {
        assert(text_values(expected@) =~= expected_result_ids(operations@, not_required@));
        result_membership_representation(actual@, expected@);
    }
    matches
}

}
