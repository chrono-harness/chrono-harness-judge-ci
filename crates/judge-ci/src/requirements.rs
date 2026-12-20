//! JSON interface used by native CI providers in the checked host.
#[cfg(not(verus_keep_ghost))]
use super::*;
#[cfg(not(verus_keep_ghost))]
use crate::{
    originals::{
        ArtifactTransport, FullManifest, FullReportInput, Original, original_path, read_bounded,
    },
    wire::{Scope, Unit},
};

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "kebab-case", deny_unknown_fields)]
enum Query {
    Schedule {
        profile: String,
        base: Option<String>,
        candidate: String,
        initial: bool,
    },
    FullSchedule {
        profile: String,
        base: String,
        candidate: String,
    },
    Collect {
        profile: String,
        manifest: String,
        base: Option<String>,
        candidate: String,
        initial: bool,
    },
    FullCollect {
        profile: String,
        context: String,
        scope: Option<Scope>,
        base: String,
        candidate: String,
    },
    UnitOriginals {
        profile: String,
        profile_sha256: String,
        unit: String,
        report: Original,
        transport: ArtifactTransport,
    },
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 2760d2bd09c42ced336c77b0b0795ed0f9b322cbfb2c694d493e729a087d29d5 Decode the requirements wire variant, invoke the registered provider, read_reports in provider order and bind profile, report path and admitted_report bytes before restoration.
pub fn query(root: &Path, input: &[u8]) -> Result<Value, String> {
    match decode::<Query>(input)? {
        Query::Schedule {
            profile,
            base,
            candidate,
            initial,
        } => {
            crate::files::no_symlink_parents(root, &profile)?;
            scheduling_requirements(root, &profile, base, candidate, initial)
        }
        Query::FullSchedule {
            profile,
            base,
            candidate,
        } => {
            crate::files::no_symlink_parents(root, &profile)?;
            full_scheduling_requirements(root, &profile, &base, &candidate)
        }
        Query::Collect {
            profile,
            manifest,
            base,
            candidate,
            initial,
        } => {
            crate::files::no_symlink_parents(root, &profile)?;
            units::artifact_path(&manifest)?;
            collection_requirements(root, &profile, &manifest, base, candidate, initial)
        }
        Query::FullCollect {
            profile,
            context,
            scope,
            base,
            candidate,
        } => {
            crate::files::no_symlink_parents(root, &profile)?;
            crate::files::no_symlink_parents(root, &context)?;
            let config = crate::runtime_session::Session::selected_config(root, &profile)?;
            let block: Option<Value> = crate::runtime_session::Session::query(
                root,
                "judge-evidence-v1",
                object!({"operation":"full-execution-units","profile":config}),
            )?;
            let block = block.ok_or("full provider requires registered full units")?;
            let registered: BTreeMap<String, Unit> =
                serde_json::from_value(block["units"].clone()).map_err(|e| e.to_string())?;
            let limit = block["collection_limits"]["report_bytes"]
                .as_u64()
                .ok_or("full report bound")?;
            full_collection_at(
                root,
                &profile,
                &base,
                &candidate,
                Path::new(&context),
                scope,
                &|units| {
                    let reports = read_reports(units, |unit| -> Result<_, String> {
                        let input = registered
                            .get(unit)
                            .ok_or("migration unit missing provider registration")?;
                        let raw = read_bounded(root, &input.report_path, limit)?;
                        Ok(FullReportInput {
                            unit: unit.clone(),
                            path: input.report_path.clone(),
                            sha256: sha256(&raw),
                            runner_sha256: None,
                            judge_sha256: None,
                            artifacts: None,
                        })
                    })?;
                    Ok(FullManifest {
                        schema: "chrono-full-collection/v1".into(),
                        reports,
                    })
                },
            )
        }
        Query::UnitOriginals {
            profile,
            profile_sha256,
            unit,
            report,
            transport,
        } => {
            let raw = fs::read(crate::files::no_symlink_parents(root, &profile)?)
                .map_err(|e| e.to_string())?;
            if !profile_matches(&sha256(&raw), &profile_sha256) {
                return Err("collection check profile changed".into());
            }
            let config: CheckConfig = decode(&raw)?;
            let registered: BTreeMap<String, Unit> =
                serde_json::from_value(config.policy["units"].clone())
                    .map_err(|e| e.to_string())?;
            if !report_path_matches(
                registered.get(&unit).map(|u| u.report_path.as_str()),
                &report.path,
            ) {
                return Err("unit report differs from profile registration".into());
            }
            let limit: CollectionLimits = config
                .policy
                .get("collection_limits")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or_default();
            let mapped = |original: &Original, limit| {
                read_bounded(
                    root,
                    &original_path(root, original, Some(&transport))?,
                    limit,
                )
            };
            let bytes = mapped(&report, limit.report_bytes)?;
            let accepted = admitted_report(&bytes, &sha256(&bytes), &report.sha256)
                .ok_or_else(|| format!("unit {unit} report digest mismatch"))?;
            unit_originals(root, &config, &unit, accepted, Some(&transport), mapped)?;
            Ok(object!({"unit":unit,"report_sha256":report.sha256}))
        }
    }
}

#[cfg(verus_keep_ghost)]
use super::verified_text::equal_text;
#[cfg(not(verus_keep_ghost))]
use crate::verified_collection::verified_text::equal_text;
use vstd::prelude::*;

verus! {
#[verifier::prophetic]
pub open spec fn read_succeeded<'a,T,R,E,F: Fn(&'a T) -> Result<R,E>>(read: &F, unit: &'a T) -> bool {
    exists|row:R| (*read).ensures((unit,), Ok(row))
}

/// The first unreadable report prevents publication of the entire migration manifest.
pub fn read_reports<'a,T,R,E,F: Fn(&'a T) -> Result<R,E>>(units: &'a [T], read: F)
    -> (result: Result<Vec<R>, E>)
    requires forall|i:int| 0 <= i < units.len() ==> read.requires((&units@[i],)),
    ensures match result {
        Ok(reports) => reports.len() == units.len() &&
            forall|i:int| 0 <= i < units.len() ==> read.ensures((&units@[i],), Ok(reports@[i])),
        Err(error) => exists|i:int| 0 <= i < units.len() && read.ensures((&units@[i],), Err(error)) &&
            forall|j:int| 0 <= j < i ==> read_succeeded(&read, &units@[j]),
    },
{
    let (reports, failure) = read_prefix(units, read);
    match failure {
        None => Ok(reports),
        Some(error) => {
            assert forall|j:int| 0 <= j < reports.len() implies read_succeeded(&read, &units@[j]) by {
                assert(read.ensures((&units@[j],), Ok(reports@[j])));
            }
            Err(error)
        }
    }
}

/// Both migration and collection stop at the first error. Collection also
/// retains the verified prefix and uses its length to locate the rejected row.
pub fn read_prefix<'a,T,R,E,F: Fn(&'a T) -> Result<R,E>>(units: &'a [T], read: F)
    -> (out: (Vec<R>, Option<E>))
    requires forall|i:int| 0 <= i < units.len() ==> read.requires((&units@[i],)),
    ensures out.0.len() <= units.len(),
        forall|i:int| 0 <= i < out.0.len() ==> read.ensures((&units@[i],), Ok(out.0@[i])),
        match out.1 {
            None => out.0.len() == units.len(),
            Some(error) => out.0.len() < units.len() && read.ensures((&units@[out.0.len() as int],), Err(error)),
        },
{
    let mut reports = Vec::new();
    while reports.len() < units.len()
        invariant reports.len() <= units.len(),
            forall|i:int| 0 <= i < units.len() ==> read.requires((&units@[i],)),
            forall|i:int| 0 <= i < reports.len() ==> read.ensures((&units@[i],), Ok(reports@[i])),
        decreases units.len() - reports.len(),
    {
        let index = reports.len();
        match read(&units[index]) {
            Ok(row) => reports.push(row),
            Err(error) => return (reports, Some(error)),
        }
    }
    (reports, None)
}

/// Identifies the exact profile before its bytes can be decoded.
pub fn profile_matches(observed: &str, declared: &str) -> (ok: bool)
    ensures ok == (observed@ == declared@),
{
    equal_text(observed, declared)
}

/// The report must name the path registered for this exact unit.
pub fn report_path_matches(registered: Option<&str>, declared: &str) -> (ok: bool)
    ensures ok == match registered { Some(path) => path@ == declared@, None => false },
{
    match registered {
        Some(path) => equal_text(path, declared),
        None => false,
    }
}

/// Only deliver bytes to the collector after their observed identity matches.
pub fn admitted_report<'a>(bytes: &'a [u8], observed: &str, declared: &str)
    -> (out: Option<&'a [u8]>)
    ensures match out {
        Some(data) => observed@ == declared@ && data == bytes,
        None => observed@ != declared@,
    },
{
    if equal_text(observed, declared) { Some(bytes) } else { None }
}

}
