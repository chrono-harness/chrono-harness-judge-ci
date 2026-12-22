//! Published references and bounded original data used by CI collection.
#[cfg(not(verus_keep_ghost))]
use crate::{runtime_session::Session, storage::Storage, wire::Scope};
#[cfg(not(verus_keep_ghost))]
use serde::{Deserialize, Serialize, de::DeserializeOwned};
#[cfg(not(verus_keep_ghost))]
use serde_json::{Value, json};
#[cfg(not(verus_keep_ghost))]
use std::{fs, io::Read, path::Path};

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Original {
    pub path: String,
    pub sha256: String,
}

/// Negotiate addressed evidence only with the short runner that owns the report.
#[cfg(not(verus_keep_ghost))]
// verus-boundary feac88585802a1f8e9bc8261db1fdb7edbe564ee7c44365f9a3e7172db6071a3 Project the prepared request into preparation_root and compare its directory against the declared artifact path.
fn git_facts_directory(observations: &Value) -> Result<&str, String> {
    let directory = observations["git_facts_directory"]
        .as_str()
        .ok_or("missing retained Git facts directory")?;
    let request = observations["preparation"]["request"]
        .as_object()
        .ok_or("retained Git facts require a prepared request")?;
    let native = request.get("native_artifacts").filter(|v| !v.is_null());
    let root = preparation_root(native.map(|v| v["directory"].as_str()))?;
    let expected = format!("{root}preparation/");
    crate::units::artifact_path(directory)?;
    if !same_path(directory, &expected) {
        return Err("Git facts directory differs from preparation".into());
    }
    Ok(directory)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary d52975096a8e9a379cb63d81517bb05107cf181dbd172d55549ed3bf1a56a146 Format the storage protocol's digest-addressed Git filename.
fn git_facts_path(directory: &str, digest: &str) -> String {
    format!("{directory}git-facts-{digest}.json")
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 13e11150907b771f17c779bb20ef8941bc0fbf1f4b91da4c5cff0e000dccbad1 Publish the original text through the storage session and join its close via finish_reply.
pub fn retain_git_facts(root: &Path, directory: &str, text: String) -> Result<Original, String> {
    let storage = Storage::open(root)?;
    let saved = storage.call(json!({"operation":"retain-original-text",
        "directory":directory, "prefix":"git-facts", "text":text}));
    crate::runtime_session::finish_reply(saved, storage.close())
}

/// Encode only ancillary evidence. Keep native CI decisions directly comparable.
#[cfg(not(verus_keep_ghost))]
// verus-boundary f02686b0515adecf1b805e955ca705168ec5b82b2b1728fa18c727d539e58bae Encode JSON using zstd and base64 for the sizes admitted by compact_candidate.
fn compact_field(evidence: &mut Value, key: &str) -> Result<(), String> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let Some(value) = evidence.get_mut(key) else {
        return Ok(());
    };
    let raw = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    if !compact_candidate(raw.len(), None) {
        return Ok(());
    }
    let compressed = zstd::bulk::compress(&raw, 9).map_err(|e| e.to_string())?;
    let encoded = json!({
        "schema": "chrono-ci-evidence-zstd/v1",
        "bytes": raw.len(),
        "sha256": crate::files::sha256(&raw),
        "base64": STANDARD.encode(compressed)
    });
    if compact_candidate(raw.len(), Some(encoded.to_string().len())) {
        *value = encoded;
    }
    Ok(())
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 8b2c2e83b132ed029dd78151c977668ae0f1daf21e5d6a3ee7d77cecf62185b3 Measure the serialized response and replace its named ancillary JSON fields with digests on needs_original overflow.
pub fn compact_requirements(reply: &mut Value) -> Result<(), String> {
    let size = serde_json::to_vec(reply).map_err(|e| e.to_string())?.len();
    if needs_original(size as u64, 8 * 1024 * 1024) {
        for key in ["selection_explanation", "git_facts", "filemap_git_facts"] {
            if let Some(value) = reply.as_object_mut().and_then(|fields| fields.remove(key)) {
                let raw = serde_json::to_vec(&value).map_err(|e| e.to_string())?;
                reply["evidence_digests"][key] = json!({
                    "bytes": raw.len(),
                    "sha256": crate::files::sha256(&raw)
                });
            }
        }
    }
    Ok(())
}

/// Retain the exact Git observation only when the complete inline response would exceed stdout.
#[cfg(not(verus_keep_ghost))]
// verus-boundary 44f9cd17a1e14f8b0fc0efae9f0dc9dfceaf2a23645d9e13e94fef6bc8a8361e Measure JSON and supply the retained text writer and saved_identity to retain_checked before considering compression.
pub fn encode_response(
    req: &crate::wire::Request,
    mut response: crate::Response,
    retain: impl FnOnce(&Path, &str, String) -> Result<Original, String>,
) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec(&response).map_err(|e| e.to_string())?;
    if let Some(limit) = req.observations.get("git_facts_output_limit_bytes") {
        let limit = limit.as_u64().ok_or("invalid judge stdout limit")?;
        if retain_observation(
            bytes.len() as u64,
            limit,
            response.evidence.get("git_facts").is_some(),
        ) {
            let directory = git_facts_directory(&req.observations)?;
            drop(bytes);
            let facts = response
                .evidence
                .as_object_mut()
                .unwrap()
                .remove("git_facts")
                .unwrap();
            let text = serde_json::to_string(&facts).map_err(|e| e.to_string())?;
            let digest = crate::files::sha256(text.as_bytes());
            let saved = retain_checked(
                text.len() as u64,
                || retain(&req.host_root, directory, text),
                |saved| {
                    saved_identity(
                        &saved.sha256,
                        &digest,
                        &saved.path,
                        &git_facts_path(directory, &digest),
                    )
                },
            )?;
            response.evidence["git_facts_original"] = json!(saved);
            bytes = serde_json::to_vec(&response).map_err(|e| e.to_string())?;
        }
        if needs_original(bytes.len() as u64, limit) {
            compact_field(&mut response.evidence, "selection_explanation")?;
            bytes = serde_json::to_vec(&response).map_err(|e| e.to_string())?;
        }
    }
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary ef800f5447e1135f0326ced549d4940ba7f67d83a823cda86f9ea7e39fd8ffd4 Decode the original and pass the inline flag, digest shape and expected preparation path to check_reference.
pub fn git_facts_reference(
    observations: &Value,
    evidence: &Value,
) -> Result<Option<Original>, String> {
    let Some(value) = evidence.get("git_facts_original") else {
        return Ok(None);
    };
    let original: Original = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
    check_reference(
        evidence.get("git_facts").is_some(),
        crate::collect::digest(&original.sha256),
        &original.path,
        || {
            Ok(git_facts_path(
                git_facts_directory(observations)?,
                &original.sha256,
            ))
        },
    )?;
    Ok(Some(original))
}

verus! {
#[cfg_attr(not(verus_keep_ghost), derive(Clone, Debug, Serialize, Deserialize), serde(deny_unknown_fields))]
pub struct ArtifactTransport {
    pub source_directory: String,
    pub directory: String,
}
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportReference {
    pub schema: String,
    pub original: Original,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: String,
    pub reports: Vec<ReportInput>,
}

verus! {
#[cfg_attr(not(verus_keep_ghost), derive(Deserialize), serde(deny_unknown_fields))]
pub struct ReportInput {
    pub unit: String,
    pub path: String,
    pub sha256: String,
    pub runner_sha256: String,
    pub judge_sha256: String,
    pub artifacts: Option<ArtifactTransport>,
}
}

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullManifest {
    pub schema: String,
    pub reports: Vec<FullReportInput>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullReportInput {
    pub unit: String,
    pub path: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<ArtifactTransport>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedCheck {
    pub schema: String,
    pub request_sha256: String,
    pub source: String,
    pub profile: String,
    pub base: Option<String>,
    pub candidate: String,
    pub initial: bool,
    pub context: Option<Context>,
    pub scope: Option<Scope>,
    pub evidence: Value,
    pub originals: Vec<Original>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub path: String,
    pub raw: Vec<u8>,
    pub sha256: String,
    pub semantic_digest: String,
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary ea6e5aef5cf83624768f773b0c73c847ad04cca71379ff7f10cac4b07258c281 Ask the storage service to resolve a transported artifact.
pub(super) fn original_path(
    root: &Path,
    original: &Original,
    transport: Option<&ArtifactTransport>,
) -> Result<String, String> {
    Storage::open(root)?
        .call(json!({"operation":"resolve-original","original":original,"transport":transport}))
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 8f04e2395d315df7f59a8c34702bb0f1381a41d10eaa4a42a437a38ae3965b4e Resolve the retained path, pass filesystem metadata to file_read_cap and actual bytes to bounded_original.
pub(super) fn read_bounded(root: &Path, path: &str, limit: u64) -> Result<Vec<u8>, String> {
    crate::units::artifact_path(path)?;
    let storage = Storage::open(root)?;
    storage.call::<()>(json!({"operation":"retain-read","path":path}))?;
    let full: std::path::PathBuf = storage.call(json!({"operation":"checked-path","path":path}))?;
    let meta = fs::symlink_metadata(&full).map_err(|e| e.to_string())?;
    let cap = crate::collect::file_read_cap(meta.is_file(), meta.len(), limit)
        .map_err(|_| format!("bounded collection input rejected: {path}"))?;
    let mut bytes = Vec::new();
    fs::File::open(full)
        .map_err(|e| e.to_string())?
        .take(cap)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    bounded_original(bytes, limit)
        .map_err(|_| format!("bounded collection input exceeds limit: {path}"))
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 92849b742f308475a9ff01f9abd6efd605514caa289d8753b57986f459f9ea3f Open and close the runner artifact session around the supplied native reader.
pub(super) fn with_originals<T: DeserializeOwned>(
    root: &Path,
    operation: Value,
    mut read: impl FnMut(&Original) -> Result<Vec<u8>, String>,
) -> Result<T, String> {
    let runner = crate::observed::installed(root)?;
    let mut session = Session::open(root, &runner, "retained-artifacts-v1")?;
    let result = session.originals(&operation, &mut read);
    crate::runtime_session::finish_reply(result, session.close())
}

use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::string::StringSliceAdditionalSpecFns;

verus! {
pub fn preparation_root(native:Option<Option<&str>>) -> (out:Result<&str,&'static str>)
    ensures match native {
        None => out == Ok(".chrono-harness/state/"),
        Some(None) => out == Err("invalid native artifact directory"),
        Some(Some(root)) => out == if root.spec_bytes().len() > 0 && root.spec_bytes().last() == 47 {
            Ok(root)
        } else { Err("invalid native artifact directory") },
    },
{
    match native {
        None => Ok(".chrono-harness/state/"),
        Some(Some(root)) if directory_suffix(root.as_bytes()) => Ok(root),
        _ => Err("invalid native artifact directory"),
    }
}

/// The persisted reference is usable only for the original input and reader bound.
pub fn retain_checked<T,W:FnOnce()->Result<T,String>,C:FnOnce(&T)->bool>(
    length:u64, write:W, identity:C,
) -> (out:Result<T,String>)
    requires length <= 67108864 ==> write.requires(()),
        forall|r:&T| length <= 67108864 && write.ensures((),Ok(*r)) ==> identity.requires((r,)),
    ensures if length > 67108864 {
        out matches Err(e) && e@ == "Git facts exceed the retained original reader's 64 MiB bound"@
    } else { match out {
        Ok(r) => write.ensures((),Ok(r)) && identity.ensures((&r,),true),
        Err(e) => write.ensures((),Err(e)) || (e@ == "retained Git facts identity mismatch"@
            && exists|r:&T| write.ensures((),Ok(*r)) && identity.ensures((r,),false)),
    } },
{
    if !original_size_allowed(length, 64 * 1024 * 1024) {
        return Err("Git facts exceed the retained original reader's 64 MiB bound".to_string());
    }
    let saved = write()?;
    if !identity(&saved) { return Err("retained Git facts identity mismatch".to_string()); }
    Ok(saved)
}

pub fn check_reference<F:FnOnce()->Result<String,String>>(
    inline:bool, valid_digest:bool, path:&str, expected:F,
) -> (out:Result<(),String>)
    requires !inline && valid_digest ==> expected.requires(()),
    ensures if inline || !valid_digest {
        out matches Err(e) && e@ == "conflicting or invalid retained Git facts"@
    } else {
        (out matches Err(e) && expected.ensures((),Err(e))) ||
        (exists|name:String| expected.ensures((),Ok(name)) &&
            if name@ == path@ { out == Ok(()) }
            else { out matches Err(e) && e@ == "conflicting or invalid retained Git facts"@ })
    },
{
    if !reference_allowed(inline,valid_digest) || !same_path(path,&expected()?) {
        return Err("conflicting or invalid retained Git facts".to_string());
    }
    Ok(())
}

pub fn same_path(actual: &str, expected: &str) -> (ok: bool)
    ensures ok == (actual@ == expected@),
{
    actual == expected
}

pub fn directory_suffix(bytes: &[u8]) -> (ok: bool)
    ensures ok == (bytes.len() > 0 && bytes@.last() == 47),
{
    bytes.len() > 0 && bytes[bytes.len()-1] == b'/'
}

pub fn compact_candidate(raw: usize, encoded: Option<usize>) -> (ok: bool)
    ensures ok == (raw >= 1024 && match encoded { Some(n) => n < raw, None => true }),
{
    raw >= 1024 && match encoded { Some(n) => n < raw, None => true }
}

pub fn retain_observation(bytes: u64, limit: u64, present: bool) -> (retain: bool)
    ensures retain == (present && bytes >= limit),
{
    present && needs_original(bytes, limit)
}

pub fn saved_identity(observed: &str, digest: &str, path: &str, expected: &str) -> (ok: bool)
    ensures ok == (observed@ == digest@ && path@ == expected@),
{
    observed == digest && same_path(path, expected)
}

pub fn reference_allowed(inline: bool, valid_digest: bool) -> (ok: bool)
    ensures ok == (!inline && valid_digest),
{
    !inline && valid_digest
}

/// JSON is followed by one newline on the judge's stdout.
pub fn needs_original(json_bytes: u64, limit: u64) -> (needed: bool)
    ensures needed == (json_bytes as int + 1 > limit as int),
{ json_bytes >= limit }

/// Read one extra byte to detect growth after metadata observation.
pub fn original_read_cap(limit: u64) -> (cap: u64)
    ensures cap == if limit < u64::MAX { (limit + 1) as u64 } else { u64::MAX },
{
    if limit == u64::MAX { limit } else { limit + 1 }
}

pub fn original_size_allowed(length: u64, limit: u64) -> (allowed: bool)
    ensures allowed == (length <= limit),
{ length <= limit }

/// Return the unchanged bytes, or the length actually read when the input exceeded the limit.
pub fn bounded_original(bytes: Vec<u8>, limit: u64) -> (result: Result<Vec<u8>, usize>)
    ensures match result {
        Ok(data) => bytes@.len() <= limit && data@ == bytes@,
        Err(size) => bytes@.len() > limit && size == bytes@.len(),
    },
{
    let size = bytes.len();
    if (size as u64) <= limit { Ok(bytes) } else { Err(size) }
}

}
