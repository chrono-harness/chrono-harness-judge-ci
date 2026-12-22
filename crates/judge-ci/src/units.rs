#[cfg(not(verus_keep_ghost))]
use super::*;
#[cfg(not(verus_keep_ghost))]
use crate::runtime_session::Session;
#[cfg(not(verus_keep_ghost))]
use crate::wire::{Scope, Unit};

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
// verus-boundary 853a31989f1261a98a4187785e15380b080c2ec303edb694fef84891873e8060 Project native unit declarations into unit_schema, checked_units, unit_assignment and separate_reports.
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
    if units.is_empty() {
        return Err("CI units must be nonempty".into());
    }
    let mut paths = BTreeSet::from([config.report_path.as_bytes()]);
    for (key, unit) in units {
        id(key).map_err(|_| format!("invalid CI unit ID: {key:?}"))?;
        artifact_path(&unit.report_path)?;
        if !unit_assignment(
            policy.in_artifact_directory(&unit.report_path),
            paths.insert(unit.report_path.as_bytes()),
            unit.tests.len(),
        ) {
            return Err(
                "CI unit report collision, undeclared artifact or empty test assignment".into(),
            );
        }
    }
    if !separate_reports(&paths.into_iter().collect::<Vec<_>>()) {
        return Err("CI report paths overlap".into());
    }
    Ok(())
}

/// A report change affects all producers. A membership edit affects the moved tests.
#[cfg(not(verus_keep_ghost))]
// verus-boundary ea6a22c35357c1e091c4672cf9c8d95b8c3d82a5d9a5ed01360633af690b209c Enumerate the union of registered test sets and call assignment_affected on each test.
pub fn changed_assignments<'a>(
    before: Option<&'a Unit>,
    after: Option<&'a Unit>,
) -> BTreeSet<&'a String> {
    let old: BTreeSet<_> = before.into_iter().flat_map(|unit| &unit.tests).collect();
    let new: BTreeSet<_> = after.into_iter().flat_map(|unit| &unit.tests).collect();
    let same_report = before.map(|unit| &unit.report_path) == after.map(|unit| &unit.report_path);
    old.union(&new)
        .copied()
        .filter(|test| assignment_affected(old.contains(test), new.contains(test), same_report))
        .collect()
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
// verus-boundary 7b8f0b1a25151791215cb581a8f82c6baecfed00954ecffbaa74e740050a036b Request required units and serialize the global selection, outside projection and scope acceptance.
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
    if let Some(units) = units {
        evidence["global_selected"] = object!(selected);
        evidence["required_units"] = object!(lookup(&req.host_root, units, selected)?);
        evidence["execution_scope"] = object!(req.scope);
        let own: BTreeSet<String> = serde_json::from_value(evidence["selected"].clone()).unwrap();
        evidence["assigned_elsewhere"] = object!(crate::collect::outside(
            &selected.iter().collect::<Vec<_>>(),
            &own
        ));
        evidence["acceptance"] = object!(acceptance(matches!(req.scope, Some(Scope::Unit { .. }))));
    }
    Ok(())
}
