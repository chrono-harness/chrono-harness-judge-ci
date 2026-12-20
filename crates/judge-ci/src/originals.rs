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
fn git_facts_directory(observations: &Value) -> Result<&str, String> {
    let directory = observations["git_facts_directory"]
        .as_str()
        .ok_or("missing retained Git facts directory")?;
    let request = observations["preparation"]["request"]
        .as_object()
        .ok_or("retained Git facts require a prepared request")?;
    let expected = match request.get("native_artifacts") {
        None | Some(Value::Null) => ".chrono-harness/state/preparation/".to_owned(),
        Some(native) => {
            let root = native["directory"]
                .as_str()
                .ok_or("invalid native artifact directory")?;
            if !root.ends_with('/') {
                return Err("invalid native artifact directory".into());
            }
            format!("{root}preparation/")
        }
    };
    crate::units::artifact_path(directory)?;
    if directory != expected {
        return Err("Git facts directory differs from preparation".into());
    }
    Ok(directory)
}

#[cfg(not(verus_keep_ghost))]
fn git_facts_path(directory: &str, digest: &str) -> String {
    format!("{directory}git-facts-{digest}.json")
}

#[cfg(not(verus_keep_ghost))]
pub fn retain_git_facts(root: &Path, directory: &str, text: String) -> Result<Original, String> {
    let storage = Storage::open(root)?;
    let saved = storage.call(json!({"operation":"retain-original-text",
        "directory":directory, "prefix":"git-facts", "text":text}));
    crate::runtime_session::finish_reply(saved, storage.close())
}

/// Encode only ancillary evidence. Keep native CI decisions directly comparable.
#[cfg(not(verus_keep_ghost))]
fn compact_field(evidence: &mut Value, key: &str) -> Result<(), String> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let Some(value) = evidence.get_mut(key) else {
        return Ok(());
    };
    let raw = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    if raw.len() < 1024 {
        return Ok(());
    }
    let compressed = zstd::bulk::compress(&raw, 9).map_err(|e| e.to_string())?;
    let encoded = json!({
        "schema": "chrono-ci-evidence-zstd/v1",
        "bytes": raw.len(),
        "sha256": crate::files::sha256(&raw),
        "base64": STANDARD.encode(compressed)
    });
    if encoded.to_string().len() < raw.len() {
        *value = encoded;
    }
    Ok(())
}

#[cfg(not(verus_keep_ghost))]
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
pub fn encode_response(
    req: &crate::wire::Request,
    mut response: crate::Response,
    retain: impl FnOnce(&Path, &str, String) -> Result<Original, String>,
) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec(&response).map_err(|e| e.to_string())?;
    if let Some(limit) = req.observations.get("git_facts_output_limit_bytes") {
        let limit = limit.as_u64().ok_or("invalid judge stdout limit")?;
        if needs_original(bytes.len() as u64, limit) && response.evidence.get("git_facts").is_some()
        {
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
            if text.len() > 64 * 1024 * 1024 {
                return Err("Git facts exceed the retained original reader's 64 MiB bound".into());
            }
            let saved = retain(&req.host_root, directory, text)?;
            if saved.sha256 != digest || saved.path != git_facts_path(directory, &digest) {
                return Err("retained Git facts identity mismatch".into());
            }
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
pub(super) fn git_facts_reference(
    observations: &Value,
    evidence: &Value,
) -> Result<Option<Original>, String> {
    let Some(value) = evidence.get("git_facts_original") else {
        return Ok(None);
    };
    let original: Original = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
    if evidence.get("git_facts").is_some()
        || !crate::collect::digest(&original.sha256)
        || original.path != git_facts_path(git_facts_directory(observations)?, &original.sha256)
    {
        return Err("conflicting or invalid retained Git facts".into());
    }
    Ok(Some(original))
}

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactTransport {
    pub source_directory: String,
    pub directory: String,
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

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportInput {
    pub unit: String,
    pub path: String,
    pub sha256: String,
    pub runner_sha256: String,
    pub judge_sha256: String,
    pub artifacts: Option<ArtifactTransport>,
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
pub(super) fn original_path(
    root: &Path,
    original: &Original,
    transport: Option<&ArtifactTransport>,
) -> Result<String, String> {
    Storage::open(root)?
        .call(json!({"operation":"resolve-original","original":original,"transport":transport}))
}

#[cfg(not(verus_keep_ghost))]
pub(super) fn read_bounded(root: &Path, path: &str, limit: u64) -> Result<Vec<u8>, String> {
    crate::units::artifact_path(path)?;
    let storage = Storage::open(root)?;
    storage.call::<()>(json!({"operation":"retain-read","path":path}))?;
    let full: std::path::PathBuf = storage.call(json!({"operation":"checked-path","path":path}))?;
    let meta = fs::symlink_metadata(&full).map_err(|e| e.to_string())?;
    if !meta.is_file() || !original_size_allowed(meta.len(), limit) {
        return Err(format!("bounded collection input rejected: {path}"));
    }
    let mut bytes = Vec::new();
    fs::File::open(full)
        .map_err(|e| e.to_string())?
        .take(original_read_cap(limit))
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    bounded_original(bytes, limit)
        .map_err(|_| format!("bounded collection input exceeds limit: {path}"))
}

#[cfg(not(verus_keep_ghost))]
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

verus! {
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
