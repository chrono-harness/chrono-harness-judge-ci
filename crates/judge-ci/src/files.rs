//! File and executable identities used to bind the CI judge inputs.
#[cfg(not(verus_keep_ghost))]
use sha2::{Digest, Sha256};
#[cfg(not(verus_keep_ghost))]
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use vstd::prelude::*;

verus! {
pub open spec fn invalid_path_byte(path: Seq<u8>, i: int) -> bool {
    path[i] == 0 || path[i] == 10 || path[i] == 13 || path[i] == 92
        || ((i == 0 || path[i-1] == 47) && path[i] == 46
            && i+1 < path.len() && path[i+1] == 46
            && (i+2 == path.len() || path[i+2] == 47))
}

pub fn relative_bytes(path: &[u8]) -> (ok: bool)
    ensures ok == (path.len() > 0 && path@[0] != 47 && !(path@[0] == 46 && (path.len() == 1 || path@[1] == 47))
        && forall|i:int| 0 <= i < path.len() ==> !invalid_path_byte(path@,i)),
{
    if path.len() == 0 || path[0] == b'/' || (path[0] == b'.' && (path.len() == 1 || path[1] == b'/')) {
        return false;
    }
    let mut i = 0usize;
    while i < path.len()
        invariant i <= path.len(), forall|j:int| 0 <= j < i ==> !invalid_path_byte(path@,j),
        decreases path.len() - i,
    {
        let c = path[i];
        if c == 0 || c == 10 || c == 13 || c == 92 ||
            (c == b'.' && (i == 0 || path[i-1] == b'/') && i+1 < path.len()
                && path[i+1] == b'.' && (i+2 == path.len() || path[i+2] == b'/')) {
            assert(invalid_path_byte(path@, i as int));
            return false;
        }
        i += 1;
    }
    true
}

/// Both the original path and the opened descriptor must be regular.
/// Hash the same descriptor whose metadata was accepted.
pub fn regular_input<T,U,E,O,M,H,N>(path:Result<bool,E>, open:O, metadata:M, hash:H, invalid:N)
    -> (out:Result<U,E>)
    where O:FnOnce()->Result<T,E>, M:FnOnce(&T)->Result<bool,E>,
          H:FnOnce(T)->Result<U,E>, N:FnOnce()->E,
    requires open.requires(()), invalid.requires(()),
        forall|t:&T| metadata.requires((t,)), forall|t:T| hash.requires((t,)),
    ensures match path {
        Err(e) => out == Err(e),
        Ok(false) => out matches Err(e) && invalid.ensures((),e),
        Ok(true) => (out matches Err(e) && open.ensures((),Err(e))) ||
            (exists|t:T| #[trigger] open.ensures((),Ok(t)) && (
                (out matches Err(e) && metadata.ensures((&t,),Err(e)))
                || (out matches Err(e) && metadata.ensures((&t,),Ok(false)) && invalid.ensures((),e))
                || (metadata.ensures((&t,),Ok(true)) && hash.ensures((t,),out)))),
    },
{
    if !path? { return Err(invalid()); }
    let input=open()?;
    assert(open.ensures((),Ok(input)));
    if !metadata(&input)? { return Err(invalid()); }
    hash(input)
}

/// Count the bytes accepted by the sink before publishing a file identity.
pub fn stream_byte_count(previous: u64, written: u64) -> (next: Option<u64>)
    ensures
        previous as int + written as int <= u64::MAX ==> next == Some((previous + written) as u64),
        previous as int + written as int > u64::MAX ==> next.is_none(),
{
    previous.checked_add(written)
}

/// Preserve the search order and stop observing paths at the first hit.
pub fn first_file<F:Fn(usize)->bool>(count:usize, regular:F) -> (found:Option<usize>)
    requires forall|i:usize| i < count ==> regular.requires((i,)),
    ensures match found {
        Some(i) => i < count && regular.ensures((i,),true)
            && forall|j:usize| j < i ==> regular.ensures((j,),false),
        None => forall|j:usize| j < count ==> regular.ensures((j,),false),
    },
{
    for i in 0..count
        invariant forall|j:usize| j < count ==> regular.requires((j,)),
            forall|j:usize| j < i ==> regular.ensures((j,),false),
    {
        if regular(i) { return Some(i); }
    }
    None
}

/// An explicit path never needs PATH. A supplied search list wins over the host.
pub fn program_search<T,F:FnOnce()->Option<T>>(explicit:bool, supplied:Option<T>, host:F)
    -> (out:Result<Option<T>, &'static str>)
    requires !explicit && supplied is None ==> host.requires(()),
    ensures if explicit { out == Ok(None) }
        else if supplied is Some { out == Ok(supplied) }
        else { match out {
            Ok(s) => s is Some && host.ensures((),s),
            Err(e) => e == "PATH is missing" && host.ensures((),None),
        } },
{
    if explicit { return Ok(None); }
    if supplied.is_some() { return Ok(supplied); }
    match host() {
        Some(value) => Ok(Some(value)),
        None => Err("PATH is missing"),
    }
}

pub fn component_allowed<E>(observed: Result<bool,E>, missing:bool)
    -> (out:Result<bool,E>)
    ensures out == match observed {
        Ok(link) => Ok(!link),
        Err(e) => if missing { Ok(true) } else { Err(e) },
    },
{
    match observed {
        Ok(link) => Ok(!link),
        Err(e) => if missing { Ok(true) } else { Err(e) },
    }
}
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary d5c656ee53e3fd1ab4310ddafe873409eea8610cbeca4707be43367a98af3c8a Compute the hex identity with the native sha2 and hex libraries.
pub fn sha256(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary 951f7cde94173a2344386d78c14b4aa11a3365a2b9f8623caf8b4ce41f0e470d Feed bytes read from the native stream to the writer and digest with stream_byte_count.
fn copy_hashed(mut input: impl Read, mut output: impl Write) -> Result<(String, u64), String> {
    let mut buffer = [0; 65536];
    let mut hash = Sha256::new();
    let mut total = 0u64;
    loop {
        let n = input.read(&mut buffer).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        output.write_all(&buffer[..n]).map_err(|e| e.to_string())?;
        hash.update(&buffer[..n]);
        total = stream_byte_count(total, n as u64).ok_or("stream size overflow")?;
    }
    Ok((hex::encode(hash.finalize()), total))
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary 2eb12bc38d6d5bd4cae0243e4c29435eb6658ff7472897296c9c9e704e6be54f Supply the path and file metadata, OS open and hash operations to regular_input.
pub fn file_identity(path: &Path) -> Result<(String, u64), String> {
    let path_error = |e: std::io::Error| format!("{}: {e}", path.display());
    regular_input(
        fs::metadata(path).map(|m| m.is_file()).map_err(path_error),
        || fs::File::open(path).map_err(path_error),
        |input| {
            input
                .metadata()
                .map(|m| m.is_file())
                .map_err(|e| e.to_string())
        },
        |input| copy_hashed(input, std::io::sink()),
        || format!("not a regular input file: {}", path.display()),
    )
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary b585b5fb00db02aee939e11880372210be46b09f589e40efafe5937f4321eccd Observe native candidate metadata in first_file order and return the selected path.
pub fn resolve_program(
    root: &Path,
    program: &str,
    search: Option<&str>,
) -> Result<PathBuf, String> {
    let mut candidates = program_candidates(root, program, search)?;
    let index = first_file(candidates.len(), |i| candidates[i].is_file())
        .ok_or_else(|| format!("executable not found: {program}"))?;
    Ok(candidates.swap_remove(index))
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 1487db8e62e4b8e13d96fa2d5cfe8ec6fa3056a37ca24acd35fb08054048925f Join native paths and supply PATH to program_search only on demand.
pub(crate) fn program_candidates(
    root: &Path,
    program: &str,
    search: Option<&str>,
) -> Result<Vec<PathBuf>, String> {
    let root = std::path::absolute(root).map_err(|e| e.to_string())?;
    let Some(path) = program_search(
        program.contains('/'),
        search.map(std::ffi::OsString::from),
        || std::env::var_os("PATH"),
    )?
    else {
        return Ok(vec![root.join(program)]);
    };
    Ok(std::env::split_paths(&path)
        .map(|dir| root.join(dir).join(program))
        .collect())
}

/// Check the runner wire's lexical relative path before using native host filesystem APIs.
#[cfg(not(verus_keep_ghost))]
// verus-boundary e64a50915104d478cd827fab40b5d36c959ada0e5c270631efc10a81f39339bf Render the host diagnostic for the relative_bytes lexical verdict.
pub fn relative_path(relative: &str) -> Result<(), String> {
    if !relative_bytes(relative.as_bytes()) {
        return Err(format!("invalid relative path: {relative:?}"));
    }
    Ok(())
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary 5351f8b38eac465891691840ea831860f27d271f7dc2cd9758dce850a6b9ece3 Inspect each native component with symlink_metadata and apply component_allowed after relative_path succeeds.
pub fn no_symlink_parents(root: &Path, relative: &str) -> Result<PathBuf, String> {
    relative_path(relative)?;
    let mut path = root.to_owned();
    for part in Path::new(relative).components() {
        path.push(part);
        let observed = fs::symlink_metadata(&path).map(|m| m.file_type().is_symlink());
        let missing = observed
            .as_ref()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
        if !component_allowed(observed, missing).map_err(|e| e.to_string())? {
            return Err(format!("symlink path is not allowed: {}", path.display()));
        }
    }
    Ok(path)
}
