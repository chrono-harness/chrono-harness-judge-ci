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

#[cfg(verus_keep_ghost)]
use super::{original_sizes::ArtifactTransport, request_wire::Scope};

verus! {
#[cfg_attr(not(verus_keep_ghost), derive(serde::Deserialize))]
#[cfg_attr(not(verus_keep_ghost), serde(tag = "operation", rename_all = "kebab-case", deny_unknown_fields))]
pub(crate) enum Query<R> {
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
        report: R,
        transport: ArtifactTransport,
    },
}

#[verifier::prophetic]
pub(crate) open spec fn path_valid<P,F: Fn(&String)->Result<P,String>>(f:F, s:&String) -> bool {
    exists|p:P| #[trigger] f.ensures((s,),Ok(p))
}

#[verifier::prophetic]
pub(crate) open spec fn path_failed<P,T,F: Fn(&String)->Result<P,String>>(
    f:F, s:&String, out:Result<T,String>,
) -> bool {
    out matches Err(e) && f.ensures((s,),Err(e))
}

/// Preserve the provider coordinates. Reject the profile before any manifest or context.
pub(crate) fn dispatch<R, P, T, PathCheck, Manifest, S, F, C, G, O>(
    request: Query<R>, path: PathCheck, artifact: Manifest,
    schedule: S, full_schedule: F, collect: C, full_collect: G, originals: O,
) -> (out: Result<T,String>)
    where
        PathCheck: Fn(&String) -> Result<P,String>,
        Manifest: FnOnce(&String) -> Result<(),String>,
        S: FnOnce(String,Option<String>,String,bool) -> Result<T,String>,
        F: FnOnce(String,String,String) -> Result<T,String>,
        C: FnOnce(String,String,Option<String>,String,bool) -> Result<T,String>,
        G: FnOnce(String,String,Option<Scope>,String,String) -> Result<T,String>,
        O: FnOnce(P,String,String,R,ArtifactTransport) -> Result<T,String>,
    requires
        forall|s:&String| path.requires((s,)),
        match request {
            Query::Schedule { profile,base,candidate,initial } =>
                schedule.requires((profile,base,candidate,initial)),
            Query::FullSchedule { profile,base,candidate } =>
                full_schedule.requires((profile,base,candidate)),
            Query::Collect { profile,manifest,base,candidate,initial } =>
                artifact.requires((&manifest,)) &&
                collect.requires((profile,manifest,base,candidate,initial)),
            Query::FullCollect { profile,context,scope,base,candidate } =>
                full_collect.requires((profile,context,scope,base,candidate)),
            Query::UnitOriginals { profile,profile_sha256,unit,report,transport } =>
                forall|p:P| path.ensures((&profile,),Ok(p)) ==>
                    originals.requires((p,profile_sha256,unit,report,transport)),
        },
    ensures match request {
        Query::Schedule { profile,base,candidate,initial } =>
            path_failed(path,&profile,out) || path_valid(path,&profile)
                && schedule.ensures((profile,base,candidate,initial),out),
        Query::FullSchedule { profile,base,candidate } =>
            path_failed(path,&profile,out) || path_valid(path,&profile)
                && full_schedule.ensures((profile,base,candidate),out),
        Query::Collect { profile,manifest,base,candidate,initial } =>
            path_failed(path,&profile,out) || path_valid(path,&profile) && (
                (out matches Err(e) && artifact.ensures((&manifest,),Err(e)))
                || artifact.ensures((&manifest,),Ok(()))
                    && collect.ensures((profile,manifest,base,candidate,initial),out)),
        Query::FullCollect { profile,context,scope,base,candidate } =>
            path_failed(path,&profile,out) || path_valid(path,&profile) && (
                path_failed(path,&context,out) || path_valid(path,&context)
                    && full_collect.ensures((profile,context,scope,base,candidate),out)),
        Query::UnitOriginals { profile,profile_sha256,unit,report,transport } =>
            path_failed(path,&profile,out) ||
                exists|p:P| #[trigger] path.ensures((&profile,),Ok(p))
                    && originals.ensures((p,profile_sha256,unit,report,transport),out),
    },
{
    match request {
        Query::Schedule { profile,base,candidate,initial } => {
            path(&profile)?;
            schedule(profile,base,candidate,initial)
        },
        Query::FullSchedule { profile,base,candidate } => {
            path(&profile)?;
            full_schedule(profile,base,candidate)
        },
        Query::Collect { profile,manifest,base,candidate,initial } => {
            path(&profile)?;
            artifact(&manifest)?;
            collect(profile,manifest,base,candidate,initial)
        },
        Query::FullCollect { profile,context,scope,base,candidate } => {
            path(&profile)?;
            path(&context)?;
            full_collect(profile,context,scope,base,candidate)
        },
        Query::UnitOriginals { profile,profile_sha256,unit,report,transport } => {
            let checked = path(&profile)?;
            originals(checked,profile_sha256,unit,report,transport)
        },
    }
}

/// The same registration supplies the unit table and the per-report byte limit.
pub(crate) fn provider<B,U,D,L>(block: Option<B>, decode: D, limit: L)
    -> (out: Result<(U,u64),String>)
    where D: FnOnce(&B)->Result<U,String>, L: FnOnce(&B)->Option<u64>,
    requires match block {
        None => true,
        Some(b) => decode.requires((&b,)) && limit.requires((&b,)),
    },
    ensures match block {
        None => out matches Err(e) && e@ == "full provider requires registered full units"@,
        Some(b) => match out {
            Ok((units,n)) => decode.ensures((&b,),Ok(units)) && limit.ensures((&b,),Some(n)),
            Err(e) => decode.ensures((&b,),Err(e)) ||
                ((exists|units:U| #[trigger] decode.ensures((&b,),Ok(units))) &&
                    limit.ensures((&b,),None) && e@ == "full report bound"@),
        },
    },
{
    let Some(block) = block else {
        return Err("full provider requires registered full units".to_string());
    };
    let units = decode(&block)?;
    assert(decode.ensures((&block,),Ok(units)));
    match limit(&block) {
        None => Err("full report bound".to_string()),
        Some(n) => Ok((units,n)),
    }
}

pub(crate) fn migration_report<'a,T,F: FnOnce(&'a String,u64)->Result<T,String>>(
    path: Option<&'a String>, limit: u64, read: F,
) -> (out: Result<T,String>)
    requires path is Some ==> read.requires((path.unwrap(),limit)),
    ensures match path {
        None => out matches Err(e) && e@ == "migration unit missing provider registration"@,
        Some(name) => read.ensures((name,limit),out),
    },
{
    match path {
        None => Err("migration unit missing provider registration".to_string()),
        Some(name) => read(name,limit),
    }
}
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 2cdda1650b38854c85386ee9ab21fa3a3bdc11c192d042885a98c93c199b79da Decode the wire request for dispatch, project provider data and migration_report into the manifest, and pass registered unit originals to the native reader.
pub fn query(root: &Path, input: &[u8]) -> Result<Value, String> {
    dispatch(
        decode::<Query<Original>>(input)?,
        |path| crate::files::no_symlink_parents(root, path),
        |manifest| units::artifact_path(manifest),
        |profile, base, candidate, initial| {
            scheduling_requirements(root, &profile, base, candidate, initial)
        },
        |profile, base, candidate| full_scheduling_requirements(root, &profile, &base, &candidate),
        |profile, manifest, base, candidate, initial| {
            collection_requirements(root, &profile, &manifest, base, candidate, initial)
        },
        |profile, context, scope, base, candidate| {
            let config = crate::runtime_session::Session::selected_config(root, &profile)?;
            let block: Option<Value> = crate::runtime_session::Session::query(
                root,
                "judge-evidence-v1",
                object!({"operation":"full-execution-units","profile":config}),
            )?;
            let (registered, limit) = provider(
                block,
                |block| {
                    serde_json::from_value::<BTreeMap<String, Unit>>(block["units"].clone())
                        .map_err(|e| e.to_string())
                },
                |block| block["collection_limits"]["report_bytes"].as_u64(),
            )?;
            full_collection_at(
                root,
                &profile,
                &base,
                &candidate,
                Path::new(&context),
                scope,
                &|units| {
                    let reports = read_reports(units, |unit| {
                        migration_report(
                            registered.get(unit).map(|input| &input.report_path),
                            limit,
                            |path, bound| {
                                let raw = read_bounded(root, path, bound)?;
                                Ok(FullReportInput {
                                    unit: unit.clone(),
                                    path: path.clone(),
                                    sha256: sha256(&raw),
                                    runner_sha256: None,
                                    judge_sha256: None,
                                    artifacts: None,
                                })
                            },
                        )
                    })?;
                    Ok(FullManifest {
                        schema: "chrono-full-collection/v1".into(),
                        reports,
                    })
                },
            )
        },
        |path, profile_sha256, unit, report, transport| {
            let raw = fs::read(path).map_err(|e| e.to_string())?;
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
        },
    )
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
