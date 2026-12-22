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
// verus-boundary ccd7f880e9c24cdcc1f9d0d6f574c7ffa5a292377287c9ca6845ac26f67023b8 Decode unit_schema inputs and enumerate native report paths using valid_limit, unit_assignment and artifact_matches.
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
    if let Some(limits) = &policy.collection_limits {
        for (name, value) in [
            ("manifest_bytes", limits.manifest_bytes),
            ("report_bytes", limits.report_bytes),
        ] {
            if !valid_limit(value, usize::MAX as u64) {
                return Err(format!("invalid collection limit {name}: {value}"));
            }
        }
    }
    let units = policy.units.as_ref().ok_or("v3 requires explicit units")?;
    policy
        .shared_operations
        .as_ref()
        .ok_or("v3 requires explicit shared_operations")?;
    if units.is_empty() {
        return Err("CI units must be nonempty".into());
    }
    let mut paths = BTreeSet::from([config.report_path.clone()]);
    for (key, unit) in units {
        id(key).map_err(|_| format!("invalid CI unit ID: {key:?}"))?;
        artifact_path(&unit.report_path)?;
        if !unit_assignment(
            policy.in_artifact_directory(&unit.report_path),
            paths.insert(unit.report_path.clone()),
            unit.tests.len(),
        ) {
            return Err(
                "CI unit report collision, undeclared artifact or empty test assignment".into(),
            );
        }
    }
    for a in &paths {
        for b in &paths {
            if crate::artifact_matches(format!("{a}/").as_bytes(), b.as_bytes(), true) {
                return Err("CI report paths overlap".into());
            }
        }
    }
    Ok(())
}

/// A report change affects all producers. A membership edit affects the moved tests.
#[cfg(not(verus_keep_ghost))]
// verus-boundary 58db286d77583c2056ed05e1801d2775a7eeacefe634f6f86379384b063a3cf8 Enumerate the union of registered test sets and call assignment_affected on each test.
pub(crate) fn changed_assignments<'a>(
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
// verus-boundary 1c70a8d893a0e0b7182853d56f480b2528f4c8b9b92296498365513374af93ed Send registered plans and shared operations to the route judge's assignment checker.
pub(super) fn assignments(
    root: &Path,
    query: &Query<'_>,
    candidate_tools: &BTreeMap<String, Value>,
    snapshot: &Snapshot,
) -> Result<(), String> {
    let Some(units) = &snapshot.policy.units else {
        return Ok(());
    };
    let shared = snapshot
        .policy
        .shared_operations
        .as_ref()
        .ok_or("missing shared operations")?;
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
