#[cfg(verus_keep_ghost)]
use super::judge_request::{artifact_declared, artifact_string, id_char, valid_id};
#[cfg(not(verus_keep_ghost))]
use super::*;
#[cfg(not(verus_keep_ghost))]
use crate::runtime_session::Session;
#[cfg(not(verus_keep_ghost))]
use crate::wire::{Scope, Unit};
#[cfg(verus_keep_ghost)]
use vstd::string::StringSliceAdditionalSpecFns;

use vstd::prelude::*;

verus! {
pub fn unit_schema(schema: &str, units: bool, shared: bool, limits: bool, parsed: bool)
    -> (enabled: Result<bool, &'static str>)
    ensures enabled == if schema@ != "chrono-ci-check/v3"@ {
        if units || shared || limits { Err("CI units require chrono-ci-check/v3") } else { Ok(false) }
    } else if limits && !parsed { Err("collection_limits must be an object when supplied") }
    else { Ok(true) },
{
    if schema != "chrono-ci-check/v3" {
        if units || shared || limits { return Err("CI units require chrono-ci-check/v3"); }
        return Ok(false);
    }
    if limits && !parsed { return Err("collection_limits must be an object when supplied"); }
    Ok(true)
}

pub fn valid_limit(value: u64, maximum: u64) -> (ok: bool)
    ensures ok == (0 < value < maximum),
{
    value > 0 && value < maximum
}

pub fn unit_assignment(declared: bool, unique: bool, tests: usize) -> (ok: bool)
    ensures ok == (declared && unique && tests > 0),
{
    declared && unique && tests != 0
}

/// Return the first invalid bound before inspecting the unit declarations.
pub fn checked_units<T>(limits:Option<(u64,u64)>, maximum:u64, units:Option<T>, shared:bool)
    -> (out:Result<T,UnitError>)
    ensures match out {
        Ok(value) => units == Some(value) && shared && (limits matches Some((m,r)) ==>
            0 < m < maximum && 0 < r < maximum),
        Err(UnitError::Manifest(m)) => limits matches Some((n,_)) && m == n && !(0 < m < maximum),
        Err(UnitError::Report(r)) => limits matches Some((m,n)) && 0 < m < maximum
            && r == n && !(0 < r < maximum),
        Err(UnitError::Units) => units is None && (limits matches Some((m,r)) ==>
            0 < m < maximum && 0 < r < maximum),
        Err(UnitError::Shared) => units is Some && !shared && (limits matches Some((m,r)) ==>
            0 < m < maximum && 0 < r < maximum),
    },
{
    if let Some((m,r)) = limits {
        if !valid_limit(m,maximum) { return Err(UnitError::Manifest(m)); }
        if !valid_limit(r,maximum) { return Err(UnitError::Report(r)); }
    }
    let Some(declared) = units else { return Err(UnitError::Units); };
    if !shared { return Err(UnitError::Shared); }
    Ok(declared)
}

pub enum UnitError { Manifest(u64), Report(u64), Units, Shared }

/// Native paths are compared as bytes, with a slash separating ancestors and children.
pub open spec fn descendant(a:Seq<u8>, b:Seq<u8>) -> bool {
    a.len() < b.len() && b[a.len() as int] == 47 && a == b.take(a.len() as int)
}

pub fn nested_report(a:&[u8], b:&[u8]) -> (nested:bool)
    ensures nested == descendant(a@,b@),
{
    if a.len() >= b.len() || b[a.len()] != b'/' { return false; }
    let mut i = 0;
    while i < a.len()
        invariant i <= a.len() < b.len(),
            forall|j:int| 0 <= j < i ==> a@[j] == b@[j],
        decreases a.len() - i,
    {
        if a[i] != b[i] {
            assert(b@.take(a.len() as int)[i as int] == b@[i as int]);
            return false;
        }
        i += 1;
    }
    assert(a@ =~= b@.take(a.len() as int));
    true
}

spec fn disjoint(paths: Seq<Seq<u8>>) -> bool {
    forall|i:int,j:int| 0 <= i < paths.len() && 0 <= j < paths.len()
        ==> !descendant(paths[i],paths[j])
}

pub fn separate_reports(paths:&[&[u8]]) -> (ok:bool)
    ensures ok == (forall|i:int,j:int| 0 <= i < paths.len() && 0 <= j < paths.len()
        ==> !descendant(paths@[i]@,paths@[j]@)),
{
    for i in 0..paths.len()
        invariant forall|x:int,y:int| 0 <= x < i && 0 <= y < paths.len()
            ==> !descendant(paths@[x]@,paths@[y]@),
    {
        for j in 0..paths.len()
            invariant i < paths.len(),
                forall|y:int| 0 <= y < j ==> !descendant(paths@[i as int]@,paths@[y]@),
        {
            if nested_report(paths[i],paths[j]) { return false; }
        }
    }
    true
}

type UnitRow<'a> = (&'a str,&'a str,usize);
enum ReportIssue<'a> { Empty, Id(&'a str), Path(String), Assignment, Overlap }

spec fn used(rows: Seq<UnitRow>, end: int, output: &str, name: Seq<char>) -> bool {
    name == output@ || exists|j:int| 0 <= j < end && rows[j].1@ == name
}

#[verifier::prophetic]
spec fn row_outcome<'a,F:Fn(&'a str)->Result<(),String>>(
    rows: Seq<UnitRow<'a>>, i:int, output:&str, artifacts:Seq<String>, path:&F,
    problem:Option<ReportIssue<'a>>,
) -> bool {
    let (id,name,n) = rows[i];
    let valid = id.spec_bytes().len() > 0 && forall|k:int| 0 <= k < id.spec_bytes().len()
        ==> id_char(#[trigger] id.spec_bytes()[k]);
    let declared = exists|j:int| 0 <= j < artifacts.len() &&
        artifact_string((#[trigger] artifacts[j])@, name, true);
    if !valid { problem == Some(ReportIssue::Id(id)) }
    else { match problem {
        Some(ReportIssue::Path(e)) => path.ensures((name,), Err(e)),
        _ => (exists|v:()| path.ensures((name,),Ok(v))) && problem ==
            if declared && !used(rows,i,output,name@) && n > 0 { None }
            else { Some(ReportIssue::Assignment) },
    } }
}

/// Inspect each declared report in order. An ancestor conflict is considered
/// only after every unit has a valid, distinct path and a nonempty assignment.
fn check_reports<'a,F:Fn(&'a str)->Result<(),String>>(
    rows:&[UnitRow<'a>], output:&'a str, artifacts:&[String], path:F,
) -> (result:Result<(),ReportIssue<'a>>)
    requires vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
        forall|i:int| 0 <= i < rows.len() ==> path.requires((rows@[i].1,)),
    ensures if rows.len() == 0 { result == Err(ReportIssue::Empty) } else {
        let all = seq![output.spec_bytes()] + rows@.map_values(|r:UnitRow| r.1.spec_bytes());
        let separate = disjoint(all);
        match result {
            Ok(()) => separate && forall|i:int| 0 <= i < rows.len()
                ==> row_outcome(rows@,i,output,artifacts@,&path,None),
            Err(ReportIssue::Overlap) => !separate && forall|i:int| 0 <= i < rows.len()
                ==> row_outcome(rows@,i,output,artifacts@,&path,None),
            Err(e) => exists|i:int| 0 <= i < rows.len() &&
                row_outcome(rows@,i,output,artifacts@,&path,Some(e)) &&
                forall|j:int| 0 <= j < i ==> row_outcome(rows@,j,output,artifacts@,&path,None),
        }
    },
{
    if rows.len() == 0 { return Err(ReportIssue::Empty); }
    let mut seen = std::collections::BTreeSet::new();
    seen.insert(output);
    let mut paths = vec![output.as_bytes()];
    for i in 0..rows.len()
        invariant rows.len() > 0,
            vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
            vstd::std_specs::btree::btree_set_inv(&seen),
            forall|k:int| 0 <= k < rows.len() ==> path.requires((rows@[k].1,)),
            forall|name:Seq<char>| seen.deep_view().contains(name) == used(rows@,i as int,output,name),
            paths.len() == i + 1, paths@[0]@ == output.spec_bytes(),
            forall|j:int| 0 <= j < i ==> paths@[j+1]@ == rows@[j].1.spec_bytes(),
            forall|j:int| 0 <= j < i ==> row_outcome(rows@,j,output,artifacts@,&path,None),
    {
        let (key,report,tests) = rows[i];
        if !valid_id(key.as_bytes()) {
            assert(row_outcome(rows@,i as int,output,artifacts@,&path,Some(ReportIssue::Id(key))));
            return Err(ReportIssue::Id(key));
        }
        match path(report) {
            Ok(_value) => { assert(path.ensures((report,),Ok(_value))); },
            Err(e) => {
                assert(row_outcome(rows@,i as int,output,artifacts@,&path,Some(ReportIssue::Path(e))));
                return Err(ReportIssue::Path(e));
            },
        }
        let declared = artifact_declared(artifacts,report,true);
        let unique = seen.insert(report);
        proof {
            broadcast use vstd::laws_cmp::lemma_ref_obeys_cmp_spec;
            reveal(vstd::laws_cmp::obeys_cmp_ord);
            assert(unique == !used(rows@,i as int,output,report@));
        }
        if !unit_assignment(declared,unique,tests) {
            assert(row_outcome(rows@,i as int,output,artifacts@,&path,Some(ReportIssue::Assignment)));
            return Err(ReportIssue::Assignment);
        }
        paths.push(report.as_bytes());
        assert(row_outcome(rows@,i as int,output,artifacts@,&path,None));
        assert forall|name:Seq<char>| seen.deep_view().contains(name) == used(rows@,i+1,output,name) by {
            if report@ == name { assert(rows@[i as int].1@ == name); }
        }
    }
    let ghost all = seq![output.spec_bytes()] + rows@.map_values(|r:UnitRow| r.1.spec_bytes());
    assert forall|i:int| 0 <= i < paths.len() implies paths@[i]@ == all[i] by {
        if i > 0 { assert(paths@[i]@ == rows@[i-1].1.spec_bytes()); }
    }
    let separate = separate_reports(&paths);
    proof {
        assert(all.len() == paths.len());
        if separate {
            assert forall|i:int,j:int| 0 <= i < all.len() && 0 <= j < all.len() implies
                !descendant(all[i],all[j]) by {
                assert(!descendant(paths@[i]@,paths@[j]@));
            }
        } else if disjoint(all) {
            assert forall|i:int,j:int| 0 <= i < paths.len() && 0 <= j < paths.len() implies
                !descendant(paths@[i]@,paths@[j]@) by {
                assert(!descendant(all[i],all[j]));
            }
            assert(false);
        }
    }
    if !separate { return Err(ReportIssue::Overlap); }
    Ok(())
}

pub fn assignment_inputs<T,U>(units:Option<T>, shared:Option<U>)
    -> (out:Result<Option<(T,U)>, &'static str>)
    ensures out == match units {
        None => Ok(None),
        Some(t) => match shared {
            Some(u) => Ok(Some((t,u))), None => Err("missing shared operations"),
        },
    },
{
    let Some(t) = units else { return Ok(None); };
    match shared {
        Some(u) => Ok(Some((t,u))), None => Err("missing shared operations"),
    }
}

pub fn acceptance(unit: bool) -> (label: &'static str)
    ensures label == if unit { "unit-only; global completion requires collection" } else { "global" },
{
    if unit { "unit-only; global completion requires collection" } else { "global" }
}

/// Record the global selection before consulting the service. A refusal
/// yields no scope label or unit list, even when the table was empty.
fn unit_projection<R, U, S:Copy, T, E, P:FnOnce(S), F:FnOnce(R,U,S)->Result<T,E>>(
    root:R, units:Option<U>, global:S, scoped:bool, record:P, lookup:F,
) -> (out:Result<Option<(T,&'static str)>,E>)
    requires units is Some ==> record.requires((global,)),
        units matches Some(u) ==> lookup.requires((root,u,global)),
    ensures match units {
        None => out == Ok(None),
        Some(u) => record.ensures((global,),()) && match out {
            Err(e) => lookup.ensures((root,u,global),Err(e)),
            Ok(Some((ids,label))) => lookup.ensures((root,u,global),Ok(ids))
                && label == if scoped { "unit-only; global completion requires collection" } else { "global" },
            Ok(None) => false,
        },
    },
{
    let Some(table) = units else { return Ok(None); };
    record(global);
    let ids = lookup(root,table,global)?;
    Ok(Some((ids,acceptance(scoped))))
}

pub const SCOPED_PROTOCOL: &'static str = "chrono-ci-judge/v2";

/// Decide whether a plan is affected by changes to its execution unit membership or report.
pub fn assignment_affected(before: bool, after: bool, same_report: bool) -> (affected: bool)
    ensures affected == (before != after || (before && after && !same_report)),
{
    if same_report { before != after } else { before || after }
}

pub fn selected_protocol<'a, T>(scope: &Option<T>, unscoped: &'a str) -> (protocol: &'a str)
    ensures protocol@ == if scope.is_some() { "chrono-ci-judge/v2"@ } else { unscoped@ },
{
    if scope.is_some() { SCOPED_PROTOCOL } else { unscoped }
}
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 9a340e18d4b8418c884171b0525b83783595451449fcfcbd0b5eea34e089f995 Expose selected_protocol to the deserialized request adapter.
pub fn scope_protocol(req: &Request) -> &str {
    selected_protocol(&req.scope, PROTOCOL)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 44e6483d4cf2d9a745c6dff93d257152229ddbd57c5600df5d4f39fcfc2bb178 Report path errors from relative_path and the directory-only artifact_matches check for host state.
pub(super) fn artifact_path(path: &str) -> Result<(), String> {
    relative_path(path)?;
    if !crate::artifact_matches(".chrono-harness/state/".as_bytes(), path.as_bytes(), true) {
        return Err(
            "unit reports and collection manifests must reside in .chrono-harness/state/".into(),
        );
    }
    Ok(())
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary db113d6c1774a319c5e5cd57cdabdede0ddc80348f40c3b246e8736cadd5cb22 Use admitted_plan to query the registered publication mode only when supplied in the policy.
pub(super) fn reference_publication(root: &Path, config: &CheckConfig) -> Result<bool, String> {
    admitted_plan(config.policy.get("report_publication").is_some(), || {
        Session::query(
            root,
            "judge-evidence-v1",
            object!({"operation":"scoped-reference-publication","config":config}),
        )
    })
    .unwrap_or(Ok(false))
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 98651360957b832249a45d5dfebdd538ab743b2454dfc964465fb52072e77b80 Read the scoped artifact path from the registered evidence capability.
pub(super) fn report_path(
    root: &Path,
    config: &CheckConfig,
    scope: &Scope,
) -> Result<String, String> {
    Session::query(
        root,
        "judge-evidence-v1",
        object!({"operation":"scoped-report-path","config":config,"scope":scope}),
    )
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary e930cf9a95d1b27ad50f1cbbdd8474dbac7690215eaefb76a18871f79ce12ca2 Project the ordered unit map, output and artifacts into unit_schema, checked_units and check_reports. Render the first admission or path error.
pub(super) fn validate(config: &CheckConfig, policy: &Policy) -> Result<(), String> {
    if !unit_schema(
        &config.schema,
        config.policy.get("units").is_some(),
        config.policy.get("shared_operations").is_some(),
        config.policy.get("collection_limits").is_some(),
        policy.collection_limits.is_some(),
    )? {
        return Ok(());
    }
    let units = checked_units(
        policy
            .collection_limits
            .as_ref()
            .map(|v| (v.manifest_bytes, v.report_bytes)),
        usize::MAX as u64,
        policy.units.as_ref(),
        policy.shared_operations.is_some(),
    )
    .map_err(|e| match e {
        UnitError::Manifest(n) => format!("invalid collection limit manifest_bytes: {n}"),
        UnitError::Report(n) => format!("invalid collection limit report_bytes: {n}"),
        UnitError::Units => "v3 requires explicit units".to_string(),
        UnitError::Shared => "v3 requires explicit shared_operations".to_string(),
    })?;
    let rows: Vec<_> = units
        .iter()
        .map(|(key, unit)| (key.as_str(), unit.report_path.as_str(), unit.tests.len()))
        .collect();
    check_reports(&rows, &config.report_path, &policy.artifacts, artifact_path).map_err(|e| match e
    {
        ReportIssue::Empty => "CI units must be nonempty".into(),
        ReportIssue::Id(key) => format!("invalid CI unit ID: {key:?}"),
        ReportIssue::Path(error) => error,
        ReportIssue::Assignment => {
            "CI unit report collision, undeclared artifact or empty test assignment".into()
        }
        ReportIssue::Overlap => "CI report paths overlap".into(),
    })
}

/// A report change affects all producers. A membership edit affects the moved tests.
#[cfg(not(verus_keep_ghost))]
// verus-boundary 145e70e436e7812d924ea70f97e45f901a04cd41b4439276d4a59e22ed89f1a5 Project the two native membership sets and report equality for assignment_affected. Deduplicate the selected_keys result.
pub fn changed_assignments<'a>(
    before: Option<&'a Unit>,
    after: Option<&'a Unit>,
) -> BTreeSet<&'a String> {
    let old: BTreeSet<_> = before.into_iter().flat_map(|unit| &unit.tests).collect();
    let new: BTreeSet<_> = after.into_iter().flat_map(|unit| &unit.tests).collect();
    let same_report = before.map(|unit| &unit.report_path) == after.map(|unit| &unit.report_path);
    let before = old
        .iter()
        .map(|&test| {
            (
                test,
                assignment_affected(true, new.contains(test), same_report),
            )
        })
        .collect::<Vec<_>>();
    let after = new
        .iter()
        .map(|&test| {
            (
                test,
                assignment_affected(old.contains(test), true, same_report),
            )
        })
        .collect::<Vec<_>>();
    selected_keys(&before, &after).into_iter().collect()
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 5dbf8a6dd8a78a1d63b4061a6f35c8255c5e390f5164d5b1b3763067d2ab3908 Use assignment_inputs before the registered route lookup and pass the declared plans and shared operations.
pub(super) fn assignments(
    root: &Path,
    query: &Query<'_>,
    candidate_tools: &BTreeMap<String, Value>,
    snapshot: &Snapshot,
) -> Result<(), String> {
    let Some((units, shared)) = assignment_inputs(
        snapshot.policy.units.as_ref(),
        snapshot.policy.shared_operations.as_ref(),
    )?
    else {
        return Ok(());
    };
    let routes = route_query::installed(root, candidate_tools, "chrono-judge-routes")?;
    let program = routes.to_str().ok_or("non-UTF8 routes executable")?;
    query.read(
        program,
        "check-unit-assignments-v1",
        &object!({
            "execution_units":{"units":units,"shared_operations":shared},
            "plans":snapshot.plans,
        }),
    )
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary d9874f0d599e9ac4ca2b61c3d7b8a5d47ed314891a9691ceec3d2a2b09b653fc Read the selected tests of a unit from the registered evidence service.
pub(super) fn selection(
    root: &Path,
    units: &BTreeMap<String, Unit>,
    selected: &BTreeSet<String>,
    unit: &str,
) -> Result<BTreeSet<String>, String> {
    Session::query(
        root,
        "judge-evidence-v1",
        object!({"operation":"unit-tests","units":units,"selected":selected,"unit":unit}),
    )
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 8a87893c4dcdf3530116f651ed0da1c91fb1c801aee4b85e6b344493f961f839 Request the required unit IDs for the actual global selection.
pub(super) fn required(
    root: &Path,
    units: &BTreeMap<String, Unit>,
    selected: &BTreeSet<String>,
) -> Result<Vec<String>, String> {
    Session::query(
        root,
        "judge-evidence-v1",
        object!({"operation":"required-units","units":units,"selected":selected}),
    )
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary fd081253633038a1fb5b9799f1233efe8e7f0a7ebf4ff2186f76945daa814744 Bind the host lookup to unit_projection and encode the returned fields and outside selection as JSON.
pub fn decorate(
    req: &Request,
    units: Option<&BTreeMap<String, Unit>>,
    selected: &BTreeSet<String>,
    evidence: &mut Value,
    lookup: impl FnOnce(
        &Path,
        &BTreeMap<String, Unit>,
        &BTreeSet<String>,
    ) -> Result<Vec<String>, String>,
) -> Result<(), String> {
    let projection = unit_projection(
        req.host_root.as_path(),
        units,
        selected,
        matches!(req.scope, Some(Scope::Unit { .. })),
        |global| evidence["global_selected"] = object!(global),
        lookup,
    )?;
    if let Some((ids, label)) = projection {
        evidence["required_units"] = object!(ids);
        evidence["execution_scope"] = object!(req.scope);
        let own: BTreeSet<String> = serde_json::from_value(evidence["selected"].clone()).unwrap();
        evidence["assigned_elsewhere"] = object!(crate::collect::outside(
            &selected.iter().collect::<Vec<_>>(),
            &own
        ));
        evidence["acceptance"] = object!(label);
    }
    Ok(())
}
