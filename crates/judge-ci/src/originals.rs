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
// verus-boundary e08c15b39fa8813b83c439c3b29be14da35d016df77bc641a418e5cde83f489c Publish the original text through the storage session and join its close via finish_reply.
pub fn retain_git_facts(root: &Path, directory: &str, text: String) -> Result<Original, String> {
    retain_text(root, directory, "git-facts", text)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 328fc36ab34990daa17cc2fb71ce55485b790dbc6f0a5ddcae47f976e353f554 Send the UTF-8 original and filename prefix to the registered storage session and join its close.
fn retain_text(
    root: &Path,
    directory: &str,
    prefix: &str,
    text: String,
) -> Result<Original, String> {
    let storage = Storage::open(root)?;
    let saved = storage.call(json!({"operation":"retain-original-text",
        "directory":directory, "prefix":prefix, "text":text}));
    crate::runtime_session::finish_reply(saved, storage.close())
}

/// Encode only ancillary evidence. Keep native CI decisions directly comparable.
#[cfg(not(verus_keep_ghost))]
// verus-boundary b0186f7ca55b46354749cf10293e1d79657c6f573928bce898dec8ac7630681a Supply JSON bytes, the zstd/base64 envelope and its measured size to smaller_evidence.
fn compact_field(response: crate::Response, key: &'static str) -> Result<crate::Response, String> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let raw = response
        .evidence
        .get(key)
        .map(serde_json::to_vec)
        .transpose()
        .map_err(|e| e.to_string())?;
    smaller_evidence(
        response,
        raw,
        |raw| {
            let compressed = zstd::bulk::compress(&raw, 9).map_err(|e| e.to_string())?;
            let encoded = json!({
                "schema": "chrono-ci-evidence-zstd/v1",
                "bytes": raw.len(),
                "sha256": crate::files::sha256(&raw),
                "base64": STANDARD.encode(compressed)
            });
            Ok((encoded.to_string().len(), encoded))
        },
        |mut response, encoded| {
            response.evidence[key] = encoded;
            response
        },
    )
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 3f2d0d6d94ca6c3c47217d1cb38ae641a823e8b199a89716638bd58fe246974b Measure JSON and supply field removal, serialization and digest insertion to digest_requirements.
pub fn compact_requirements(reply: &mut Value) -> Result<(), String> {
    let size = serde_json::to_vec(reply).map_err(|e| e.to_string())?.len();
    let (updated, result) = digest_requirements(
        size,
        reply.take(),
        |mut doc, key| {
            let field = doc.as_object_mut().and_then(|fields| fields.remove(key));
            (doc, field)
        },
        |value| serde_json::to_vec(&value).map_err(|e| e.to_string()),
        |mut doc, group, key, raw| {
            doc[group][key] = json!({
                "bytes": raw.len(),
                "sha256": crate::files::sha256(&raw)
            });
            doc
        },
    );
    *reply = updated;
    result
}

/// Retain the exact Git observation only when the complete inline response would exceed stdout.
#[cfg(not(verus_keep_ghost))]
// verus-boundary 8a905d5d63e94c0b4e2148f5d8dfd1b21985a6a924a2922a44f1f2ebac9cc5b3 Project the JSON limit and presence into response_bytes and bind store_git to storage and saved_identity.
pub fn encode_response(
    req: &crate::wire::Request,
    response: crate::Response,
    retain: impl FnOnce(&Path, &str, String) -> Result<Original, String>,
) -> Result<Vec<u8>, String> {
    let limit = req
        .observations
        .get("git_facts_output_limit_bytes")
        .map(Value::as_u64);
    let present = response.evidence.get("git_facts").is_some();
    let status = response.status;
    let line = response_bytes(
        response,
        limit,
        present,
        |value| serde_json::to_vec(value).map_err(|e| e.to_string()),
        |response| {
            store_git(
                response,
                || git_facts_directory(&req.observations),
                |mut response, key| {
                    let facts = response
                        .evidence
                        .as_object_mut()
                        .unwrap()
                        .remove(key)
                        .unwrap();
                    let text = serde_json::to_string(&facts).map_err(|e| e.to_string())?;
                    let digest = crate::files::sha256(text.as_bytes());
                    Ok((response, text, digest))
                },
                |directory, text| retain(&req.host_root, directory, text),
                |saved, directory, digest| {
                    saved_identity(
                        &saved.sha256,
                        digest,
                        &saved.path,
                        &git_facts_path(directory, digest),
                    )
                },
                |mut response, key, saved| {
                    response.evidence[key] = json!(saved);
                    response
                },
            )
        },
        compact_field,
    )?;
    publish_response(
        req.observations["ci_response_original"].as_str(),
        limit.flatten(),
        line,
        |bytes| {
            let directory = git_facts_directory(&req.observations)?;
            let length = bytes.len() as u64;
            let digest = crate::files::sha256(&bytes);
            let text = String::from_utf8(bytes).map_err(|e| e.to_string())?;
            let saved = retain_text(&req.host_root, directory, "ci-response", text)?;
            let receipt = verdict_receipt(req, status, &saved, length);
            let mut wire = serde_json::to_vec(&receipt).map_err(|e| e.to_string())?;
            wire.push(b'\n');
            Ok((
                saved_identity(
                    &saved.sha256,
                    &digest,
                    &saved.path,
                    &verdict_path(directory, &digest),
                ),
                wire,
            ))
        },
    )
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 00fe918b245b1545cdb2de6d6b7fef5d54eed14fa4c3b06a57964bde8279afc1 Format the storage protocol's digest-addressed response filename.
fn verdict_path(directory: &str, digest: &str) -> String {
    format!("{directory}ci-response-{digest}.json")
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 2b82f3295d0b4dff99b4c93fbf22934235ad1bd56a2979b5f98deb0c711b83c7 Project the request identity, result status and stored identity into the single canonical wire receipt.
fn verdict_receipt(
    req: &crate::wire::Request,
    status: crate::Status,
    saved: &Original,
    length: u64,
) -> Value {
    json!({"protocol":req.protocol,"request_id":req.request_id,"status":status,
        "results":[{"id":"ci.response-original","status":status,"cause":"See evidence.response_original.","exit_code":null}],
        "evidence":{"response_original":{"path":saved.path,"sha256":saved.sha256,"length":length}}})
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 5c5bdcf4ea482145847362e5ddc1e50d31b4d12812c4477b3d79df9ad2e73354 Observe the reserved result id and evidence member in a decoded JSON document.
pub fn verdict_marker(value: &Value) -> bool {
    value["evidence"].get("response_original").is_some()
        || value["results"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|r| r["id"] == "ci.response-original"))
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 8b825a5698634cc62274f304cf6ab547c622bbb6ce1861d85ca4a0ec67af19db Bind native JSON and SHA-256 observations to response_file, receipt_admitted, body_admitted and unit_response.
pub fn restore_response(
    req: &crate::wire::Request,
    decoded: &Value,
    matches_report: bool,
    exit: i32,
    read: impl FnOnce(&Original, u64) -> Result<Vec<u8>, String>,
) -> Result<Option<(Original, crate::Response)>, String> {
    if !verdict_marker(decoded) {
        return Ok(None);
    }
    let receipt = crate::collect::unit_response(decoded, &req.request_id, exit)?;
    let field = &decoded["evidence"]["response_original"];
    let length = field["length"]
        .as_u64()
        .ok_or("missing CI response original length")?;
    let reference = Original {
        path: field["path"]
            .as_str()
            .ok_or("missing CI response original path")?
            .into(),
        sha256: field["sha256"]
            .as_str()
            .ok_or("missing CI response original digest")?
            .into(),
    };
    let limit = req.observations["git_facts_output_limit_bytes"].as_u64();
    receipt_admitted(
        response_file(
            req.observations["ci_response_original"].as_str(),
            limit,
            length,
        )?,
        matches_report,
        *decoded == verdict_receipt(req, receipt.status, &reference, length),
        crate::collect::digest(&reference.sha256),
        same_path(
            &reference.path,
            &verdict_path(git_facts_directory(&req.observations)?, &reference.sha256),
        ),
    )?;
    let raw = read(&reference, length)?;
    body_admitted(
        length,
        raw.len() as u64,
        crate::codec::complete_line(&raw),
        same_path(&reference.sha256, &crate::files::sha256(&raw)),
    )?;
    let value = crate::codec::json(&raw)?;
    let full = crate::collect::unit_response(&value, &req.request_id, exit)?;
    header_admitted(verdict_marker(&value), full.status == receipt.status)?;
    Ok(Some((reference, full)))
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
// verus-boundary 0880237ecf6ea14c48e0004365379e0983cb36b7ba60fb7e16a42bb4544f6a29 Resolve the transported artifact within Storage::with so a failed final close rejects the path.
pub(super) fn original_path(
    root: &Path,
    original: &Original,
    transport: Option<&ArtifactTransport>,
) -> Result<String, String> {
    Storage::with(root, |storage| {
        storage
            .call(json!({"operation":"resolve-original","original":original,"transport":transport}))
    })
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 643555e51c9ffe25277d10f825f7b24b6665915868791d9160af4157ad81590f Resolve the retained path, pass filesystem metadata to file_read_cap and actual bytes to bounded_original.
pub(super) fn read_bounded(root: &Path, path: &str, limit: u64) -> Result<Vec<u8>, String> {
    crate::units::artifact_path(path)?;
    Storage::with(root, |storage| {
        storage.call::<()>(json!({"operation":"retain-read","path":path}))?;
        let full: std::path::PathBuf =
            storage.call(json!({"operation":"checked-path","path":path}))?;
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
    })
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
/// Only a negotiated final JSON + LF may use an original. The reader bound is
/// independent of the producer pipe budget.
pub fn response_file(offer: Option<&str>, limit: Option<u64>, length: u64)
    -> (out:Result<bool,String>)
    ensures match offer {
        Some(s) if s@ == "chrono-ci-response/v1"@ => match limit {
            None => out matches Err(e) && e@ == "missing CI response output limit"@,
            Some(n) => if n == 0 || n > 67108864 {
                out matches Err(e) && e@ == "invalid CI response output limit"@
            } else if length > 67108864 {
                out matches Err(e) && e@ == "CI response exceeds the 64 MiB retained original limit"@
            } else { out == Ok(length > n || length == 67108864) },
        },
        _ => out == Ok(false),
    },
{
    let Some(s) = offer else { return Ok(false); };
    if !same_path(s, "chrono-ci-response/v1") { return Ok(false); }
    let Some(n) = limit else { return Err("missing CI response output limit".to_string()); };
    if n == 0 || n > 67108864 { return Err("invalid CI response output limit".to_string()); }
    if length > 67108864 {
        return Err("CI response exceeds the 64 MiB retained original limit".to_string());
    }
    Ok(length > n || length == 67108864)
}

/// Preserve the producer's bytes until a single addressed write succeeds.
fn publish_response<W:FnOnce(Vec<u8>)->Result<(bool,Vec<u8>),String>>(
    offer:Option<&str>, limit:Option<u64>, line:Vec<u8>, write:W,
) -> (out:Result<Vec<u8>,String>)
    requires write.requires((line,)),
    ensures match offer {
        Some(s) if s@ == "chrono-ci-response/v1"@ => match limit {
            None => out matches Err(e) && e@ == "missing CI response output limit"@,
            Some(n) => if n == 0 || n > 67108864 {
                out matches Err(e) && e@ == "invalid CI response output limit"@
            } else if line.len() > 67108864 {
                out matches Err(e) && e@ == "CI response exceeds the 64 MiB retained original limit"@
            } else if line.len() > n || line.len() == 67108864 {
                (out matches Err(e) && write.ensures((line,),Err(e))) ||
                exists|ok:bool,wire:Vec<u8>| #[trigger] write.ensures((line,),Ok((ok,wire))) &&
                    if !ok { out matches Err(e) && e@ == "CI response original identity mismatch"@ }
                    else if wire.len() > n { out matches Err(e) && e@ == "CI response receipt exceeds stdout limit"@ }
                    else { out == Ok(wire) }
            } else { out == Ok(line) },
        },
        _ => out == Ok(line),
    },
{
    if !response_file(offer,limit,line.len() as u64)? { return Ok(line); }
    let (ok,wire) = write(line)?;
    if !ok { return Err("CI response original identity mismatch".to_string()); }
    if wire.len() as u64 > limit.unwrap() {
        return Err("CI response receipt exceeds stdout limit".to_string());
    }
    Ok(wire)
}

fn receipt_admitted(negotiated:bool, matching:bool, canonical:bool, digest:bool, path:bool)
    -> (out:Result<(),String>)
    ensures out == Ok(()) <==> negotiated && matching && canonical && digest && path,
{
    if negotiated && matching && canonical && digest && path { Ok(()) }
    else { Err("invalid CI response original receipt".to_string()) }
}

fn body_admitted(length:u64, observed:u64, newline:bool, digest:bool)
    -> (out:Result<(),String>)
    ensures out == Ok(()) <==> length == observed && newline && digest,
{
    if length == observed && newline && digest { Ok(()) }
    else { Err("CI response original length, terminator or digest mismatch".to_string()) }
}

fn header_admitted(recursive:bool, same_status:bool) -> (out:Result<(),String>)
    ensures out == Ok(()) <==> !recursive && same_status,
{
    if !recursive && same_status { Ok(()) }
    else { Err("nested or mismatched CI response original".to_string()) }
}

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

/// Resolve the destination before extracting any data, and publish only a
/// checked write of that exact serialized field under its reference key.
fn store_git<'a,T,O,D:FnOnce()->Result<&'a str,String>,
    A:FnOnce(T,&'static str)->Result<(T,String,String),String>,
    W:FnOnce(&'a str,String)->Result<O,String>, I:FnOnce(&O,&'a str,&String)->bool,
    P:FnOnce(T,&'static str,O)->T>(
    response:T,directory:D,take:A,write:W,identity:I,put:P,
) -> (out:Result<T,String>)
    requires directory.requires(()),take.requires((response,"git_facts")),
        forall|dir:&'a str,text:String| write.requires((dir,text)),
        forall|v:&O,dir:&'a str,digest:&String| identity.requires((v,dir,digest)),
        forall|r:T,o:O| put.requires((r,"git_facts_original",o)),
    ensures (out matches Err(e) && directory.ensures((),Err(e))) ||
        exists|dir:&'a str| #[trigger] directory.ensures((),Ok(dir)) && (
            (out matches Err(e) && take.ensures((response,"git_facts"),Err(e))) ||
            exists|r:T,text:String,digest:String| #[trigger] take.ensures((response,"git_facts"),Ok((r,text,digest))) &&
                exists|raw:&str| #[trigger] raw@ == text@ &&
                if raw.spec_bytes().len() > 67108864 {
                    out matches Err(e) && e@ == "Git facts exceed the retained original reader's 64 MiB bound"@
                } else {
                    (out matches Err(e) && write.ensures((dir,text),Err(e))) ||
                    exists|saved:O| #[trigger] write.ensures((dir,text),Ok(saved)) &&
                        match out {
                            Err(e) => identity.ensures((&saved,dir,&digest),false)
                                && e@ == "retained Git facts identity mismatch"@,
                            Ok(next) => identity.ensures((&saved,dir,&digest),true)
                                && put.ensures((r,"git_facts_original",saved),next),
                        }
                }
        ),
{
    let dir = directory()?;
    let (r,text,digest) = take(response,"git_facts")?;
    let raw = text.as_str();
    let saved = retain_checked(raw.as_bytes().len() as u64,
        || -> (result:Result<O,String>) ensures write.ensures((dir,text),result),
            { write(dir,text) },
        |v:&O| -> (valid:bool) ensures identity.ensures((v,dir,&digest),valid),
            { identity(v,dir,&digest) })?;
    Ok(put(r,"git_facts_original",saved))
}

/// Replace only a present field whose complete transport envelope is smaller.
fn smaller_evidence<R,V,C:FnOnce(Vec<u8>)->Result<(usize,V),String>,P:FnOnce(R,V)->R>(
    response:R, raw:Option<Vec<u8>>, compress:C, put:P,
) -> (out:Result<R,String>)
    requires forall|bytes:Vec<u8>| raw == Some(bytes) && bytes.len() >= 1024
            ==> compress.requires((bytes,)),
        forall|bytes:Vec<u8>,n:usize,v:V| raw == Some(bytes) && bytes.len() >= 1024
            && n < bytes.len() && compress.ensures((bytes,),Ok((n,v))) ==> put.requires((response,v)),
    ensures match raw {
        None => out == Ok(response),
        Some(bytes) => if bytes.len() < 1024 { out == Ok(response) }
            else { (out matches Err(e) && compress.ensures((bytes,),Err(e))) ||
                exists|n:usize,v:V| compress.ensures((bytes,),Ok((n,v))) &&
                    if n < bytes.len() { out matches Ok(r) && put.ensures((response,v),r) }
                    else { out == Ok(response) } },
    },
{
    let Some(bytes) = raw else { return Ok(response); };
    let size = bytes.len();
    if !compact_candidate(size,None) { return Ok(response); }
    let (n,encoded) = compress(bytes)?;
    if compact_candidate(size,Some(n)) { Ok(put(response,encoded)) }
    else { Ok(response) }
}

type DigestResult<T> = (T, Result<(),String>);

/// A missing field changes nothing. A serialization error stops at the removed
/// field and preserves earlier digests, just as the in-place JSON operation did.
#[verifier::prophetic]
spec fn digest_step<T,V,A:Fn(T,&'static str)->(T,Option<V>),S:Fn(V)->Result<Vec<u8>,String>,
    P:Fn(T,&'static str,&'static str,Vec<u8>)->T>(
    before:DigestResult<T>, key:&'static str, after:DigestResult<T>, take:A, serialize:S, put:P,
) -> bool {
    if before.1.is_err() { after == before } else {
        exists|doc:T,field:Option<V>| take.ensures((before.0,key),(doc,field)) &&
            match field {
                None => after == (doc,Ok(())),
                Some(value) => match after.1 {
                    Err(e) => after.0 == doc && serialize.ensures((value,),Err(e)),
                    Ok(()) => exists|raw:Vec<u8>| serialize.ensures((value,),Ok(raw))
                        && put.ensures((doc,"evidence_digests",key,raw),after.0),
                }
            }
    }
}

fn digest_one<T,V,A:Fn(T,&'static str)->(T,Option<V>),S:Fn(V)->Result<Vec<u8>,String>,
    P:Fn(T,&'static str,&'static str,Vec<u8>)->T>(
    before:DigestResult<T>,key:&'static str,take:&A,serialize:&S,put:&P,
) -> (out:DigestResult<T>)
    requires take.requires((before.0,key)),
        forall|value:V| serialize.requires((value,)),
        forall|doc:T,raw:Vec<u8>| put.requires((doc,"evidence_digests",key,raw)),
    ensures digest_step(before,key,out,*take,*serialize,*put),
{
    if before.1.is_err() { return before; }
    let (doc,field) = take(before.0,key);
    let Some(value) = field else { return (doc,Ok(())); };
    match serialize(value) {
        Err(e) => (doc,Err(e)),
        Ok(raw) => (put(doc,"evidence_digests",key,raw),Ok(())),
    }
}

/// Only these three ancillary fields may leave a requirements reply. The
/// original size includes the newline when compared against the wire limit.
fn digest_requirements<T,V,A:Fn(T,&'static str)->(T,Option<V>),S:Fn(V)->Result<Vec<u8>,String>,
    P:Fn(T,&'static str,&'static str,Vec<u8>)->T>(
    size:usize, reply:T, take:A, serialize:S, put:P,
) -> (out:DigestResult<T>)
    requires forall|doc:T,k:&'static str| take.requires((doc,k)),
        forall|value:V| serialize.requires((value,)),
        forall|doc:T,k:&'static str,raw:Vec<u8>| put.requires((doc,"evidence_digests",k,raw)),
    ensures if size as int + 1 <= 8388608 { out == (reply,Ok(())) }
        else { exists|first:DigestResult<T>, second:DigestResult<T>|
            digest_step((reply,Ok(())),"selection_explanation",first,take,serialize,put)
            && digest_step(first,"git_facts",second,take,serialize,put)
            && digest_step(second,"filemap_git_facts",out,take,serialize,put) },
{
    let initial = (reply,Ok(()));
    if !needs_original(size as u64,8*1024*1024) { return initial; }
    let first = digest_one(initial,"selection_explanation",&take,&serialize,&put);
    let second = digest_one(first,"git_facts",&take,&serialize,&put);
    digest_one(second,"filemap_git_facts",&take,&serialize,&put)
}

/// All successful responses include exactly the encoded body followed by LF.
#[verifier::prophetic]
spec fn wire_result<T,S:Fn(&T)->Result<Vec<u8>,String>>(
    response:T, serialize:S, out:Result<Vec<u8>,String>,
) -> bool {
    match out {
        Err(e) => serialize.ensures((&response,),Err(e)),
        Ok(line) => exists|body:Vec<u8>| #[trigger] serialize.ensures((&response,),Ok(body))
            && line@ == body@.push(10u8),
    }
}

#[verifier::prophetic]
spec fn final_encoding<T,S:Fn(&T)->Result<Vec<u8>,String>,
    C:FnOnce(T,&'static str)->Result<T,String>>(
    response:T,bytes:Vec<u8>,limit:u64,serialize:S,compact:C,out:Result<Vec<u8>,String>,
) -> bool {
    if bytes.len() as int + 1 <= limit {
        out matches Ok(line) && line@ == bytes@.push(10u8)
    } else {
        (out matches Err(e) && compact.ensures((response,"selection_explanation"),Err(e))) ||
        exists|small:T| #[trigger] compact.ensures((response,"selection_explanation"),Ok(small))
            && wire_result(small,serialize,out)
    }
}

/// Recheck the complete response after replacing Git facts with a reference.
/// The bytes of the original inline response never decide the second step.
fn response_bytes<T,S:Fn(&T)->Result<Vec<u8>,String>,
    W:FnOnce(T)->Result<T,String>,
    C:FnOnce(T,&'static str)->Result<T,String>>(
    response:T,limit:Option<Option<u64>>,present:bool,serialize:S,retain:W,compact:C,
) -> (out:Result<Vec<u8>,String>)
    requires forall|r:&T| serialize.requires((r,)),
        forall|n:u64,b:Vec<u8>| limit == Some(Some(n)) && present && b.len() >= n
            && serialize.ensures((&response,),Ok(b)) ==>
                retain.requires((response,)),
        forall|r:T| compact.requires((r,"selection_explanation")),
    ensures (out matches Err(e) && serialize.ensures((&response,),Err(e))) ||
        exists|initial:Vec<u8>| serialize.ensures((&response,),Ok(initial)) &&
            match limit {
                None => out matches Ok(line) && line@ == initial@.push(10u8),
                Some(None) => out matches Err(e) && e@ == "invalid judge stdout limit"@,
                Some(Some(n)) => if present && initial.len() as int + 1 > n {
                    (out matches Err(e) && retain.ensures((response,),Err(e))) ||
                    exists|saved:T| #[trigger] retain.ensures((response,),Ok(saved)) &&
                        ((out matches Err(e) && serialize.ensures((&saved,),Err(e))) ||
                        exists|next:Vec<u8>| #[trigger] serialize.ensures((&saved,),Ok(next))
                            && final_encoding(saved,next,n,serialize,compact,out))
                } else { final_encoding(response,initial,n,serialize,compact,out) },
            },
{
    let mut body = serialize(&response)?;
    if let Some(declared) = limit {
        let Some(n) = declared else { return Err("invalid judge stdout limit".to_string()); };
        let current = if retain_observation(body.len() as u64,n,present) {
            let _ = (body,); // Release the previous serialized buffer before transforming.
            let saved = retain(response)?;
            body = serialize(&saved)?;
            saved
        } else { response };
        if needs_original(body.len() as u64,n) {
            let _ = (body,); // Release the previous serialized buffer before transforming.
            let small = compact(current,"selection_explanation")?;
            body = serialize(&small)?;
        }
    }
    body.push(b'\n');
    Ok(body)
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
