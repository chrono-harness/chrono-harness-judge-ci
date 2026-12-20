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

/// Count the bytes accepted by the sink before publishing a file identity.
pub fn stream_byte_count(previous: u64, written: u64) -> (next: Option<u64>)
    ensures
        previous as int + written as int <= u64::MAX ==> next == Some((previous + written) as u64),
        previous as int + written as int > u64::MAX ==> next.is_none(),
{
    previous.checked_add(written)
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
// verus-boundary babe85cc544a9f07fb580225c9354914ca3d0ee172d104c0d2c368c8f412cb1e Observe regular file metadata on the path and descriptor before hashing its bytes.
pub fn file_identity(path: &Path) -> Result<(String, u64), String> {
    if !fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .is_file()
    {
        return Err(format!("not a regular input file: {}", path.display()));
    }
    let input = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !input.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err(format!("not a regular input file: {}", path.display()));
    }
    copy_hashed(input, std::io::sink())
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary 6468062e28330efceb47df17e109f30cabfc29f4a764f7bbdb7ba20a4177808e Select the first file reported by the operating system in candidate order.
pub fn resolve_program(
    root: &Path,
    program: &str,
    search: Option<&str>,
) -> Result<PathBuf, String> {
    program_candidates(root, program, search)?
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| format!("executable not found: {program}"))
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary d5030cdf8ca87f69518588d2b3e93ac92ea3afce9d93e2de51600ffa79d79ccd Resolve absolute or PATH-relative native executable paths from the host environment.
pub(crate) fn program_candidates(
    root: &Path,
    program: &str,
    search: Option<&str>,
) -> Result<Vec<PathBuf>, String> {
    let root = std::path::absolute(root).map_err(|e| e.to_string())?;
    if program.contains('/') {
        return Ok(vec![root.join(program)]);
    }
    let path = search
        .map(std::ffi::OsString::from)
        .or_else(|| std::env::var_os("PATH"))
        .ok_or("PATH is missing")?;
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
// verus-boundary ae7b851d676bfd68b0bc79ffc9c4e7d66e7ce8d98348e42b7cc371d2240d7526 Inspect each native component with symlink_metadata after relative_path succeeds.
pub fn no_symlink_parents(root: &Path, relative: &str) -> Result<PathBuf, String> {
    relative_path(relative)?;
    let mut path = root.to_owned();
    for part in Path::new(relative).components() {
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(format!("symlink path is not allowed: {}", path.display()));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(path)
}
