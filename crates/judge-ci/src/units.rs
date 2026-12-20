#[cfg(not(verus_keep_ghost))]
use super::*;
#[cfg(not(verus_keep_ghost))]
use crate::runtime_session::Session;
#[cfg(not(verus_keep_ghost))]
use crate::wire::{Scope, Unit};

use vstd::prelude::*;

verus! {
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
// verus-boundary 54b6784c39af77d15ad40db8d5d256a84fc0a8a8545f5afb247164b5f31b4a1d Expose selected_protocol to the deserialized request adapter.
pub(super) fn scope_protocol(req: &Request) -> &str {
    selected_protocol(&req.scope, PROTOCOL)
}

#[cfg(not(verus_keep_ghost))]
pub(super) fn artifact_path(path: &str) -> Result<(), String> {
    relative_path(path)?;
    if !path.starts_with(".chrono-harness/state/") {
        return Err(
            "unit reports and collection manifests must reside in .chrono-harness/state/".into(),
        );
    }
    Ok(())
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 681371f6e9c5e5913a161b781261b767b502f4a8bbc32d8d9eede1cffeadeec8 Query the runner for the registered publication mode when a policy is present.
pub(super) fn reference_publication(root: &Path, config: &CheckConfig) -> Result<bool, String> {
    if config.policy.get("report_publication").is_none() {
        return Ok(false);
    }
    Session::query(
        root,
        "judge-evidence-v1",
        object!({"operation":"scoped-reference-publication","config":config}),
    )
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
pub(super) fn validate(config: &CheckConfig, policy: &Policy) -> Result<(), String> {
    if config.schema != "chrono-ci-check/v3" {
        if config.policy.get("units").is_some()
            || config.policy.get("shared_operations").is_some()
            || config.policy.get("collection_limits").is_some()
        {
            return Err("CI units require chrono-ci-check/v3".into());
        }
        return Ok(());
    }
    if config.policy.get("collection_limits").is_some() && policy.collection_limits.is_none() {
        return Err("collection_limits must be an object when supplied".into());
    }
    if let Some(limits) = &policy.collection_limits {
        for (name, value) in [
            ("manifest_bytes", limits.manifest_bytes),
            ("report_bytes", limits.report_bytes),
        ] {
            if value == 0 || value >= usize::MAX as u64 {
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
        if !policy.in_artifact_directory(&unit.report_path)
            || !paths.insert(unit.report_path.clone())
            || unit.tests.is_empty()
        {
            return Err(
                "CI unit report collision, undeclared artifact or empty test assignment".into(),
            );
        }
    }
    for a in &paths {
        for b in &paths {
            if a != b && b.starts_with(&format!("{a}/")) {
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
pub(super) fn decorate(
    req: &Request,
    snapshot: &Snapshot,
    selected: &BTreeSet<String>,
    evidence: &mut Value,
) -> Result<(), String> {
    if let Some(units) = &snapshot.policy.units {
        evidence["global_selected"] = object!(selected);
        evidence["required_units"] = object!(required(&req.host_root, units, selected)?);
        evidence["execution_scope"] = object!(req.scope);
        let own: BTreeSet<String> = serde_json::from_value(evidence["selected"].clone()).unwrap();
        evidence["assigned_elsewhere"] = object!(selected.difference(&own).collect::<Vec<_>>());
        evidence["acceptance"] = object!(if matches!(req.scope, Some(Scope::Unit { .. })) {
            "unit-only; global completion requires collection"
        } else {
            "global"
        });
    }
    Ok(())
}
