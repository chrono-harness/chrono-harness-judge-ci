//! Live capability for the CI acquisition or inventory. Commands inherit the exact retained descriptors.
#[cfg(not(verus_keep_ghost))]
use crate::runtime_session::Session;
#[cfg(not(verus_keep_ghost))]
use serde::de::DeserializeOwned;
#[cfg(not(verus_keep_ghost))]
use serde_json::{Value, json};
#[cfg(not(verus_keep_ghost))]
use std::{
    cell::RefCell,
    collections::BTreeMap,
    os::fd::{AsFd, AsRawFd, OwnedFd},
    path::{Path, PathBuf},
    process::Command,
    rc::{Rc, Weak},
};
#[cfg(not(verus_keep_ghost))]
::std::thread_local! { static ACTIVE:RefCell<BTreeMap<(PathBuf, PathBuf),Weak<RefCell<Session>>>> = RefCell::new(BTreeMap::new()); }
#[cfg(not(verus_keep_ghost))]
#[derive(Clone)]
pub(crate) struct Storage(Rc<RefCell<Session>>);
#[cfg(not(verus_keep_ghost))]
impl Storage {
    // verus-boundary 84e42108a9e2a3f63f3b46010231252f960fbe088d5229742b2f517ae82e1956 Maintain the per-thread native process handle cache keyed by host root and runner.
    pub fn open(root: &Path) -> Result<Self, String> {
        let program = crate::observed::installed(root)?;
        let key = (root.to_owned(), program.to_owned());
        if let Some(session) = ACTIVE.with(|all| all.borrow().get(&key).and_then(Weak::upgrade)) {
            return Ok(Self(session));
        }
        let session = Rc::new(RefCell::new(Session::open(
            root,
            &program,
            "retained-artifacts-v1",
        )?));
        ACTIVE.with(|all| {
            let mut all = all.borrow_mut();
            all.retain(|_, weak| weak.strong_count() > 0);
            all.insert(key, Rc::downgrade(&session));
        });
        Ok(Self(session))
    }
    // verus-boundary e8ba8111fe3c989df717c399d41a7d012b9c84c3a2ef5561571b0bab86e48ae6 Acquire a retained session and apply close_result to callback and process close results.
    pub fn with<T>(
        root: &Path,
        use_storage: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let storage = Self::open(root)?;
        let result = use_storage();
        close_result(result, storage.close()).map_err(|failure| match failure {
            CloseFailure::Both(error, close) => {
                format!("{error}; closing retained originals: {close}")
            }
            CloseFailure::Single(error) => error,
        })
    }
    // verus-boundary ac1c99a59393ab66401168b5c446412eefadb9b954ae0d34e100bc979c770757 Close the native process only when this Rc holds the last reference.
    pub fn close(self) -> Result<(), String> {
        match Rc::try_unwrap(self.0) {
            Ok(session) => session.into_inner().close(),
            Err(_) => Ok(()),
        }
    }
    // verus-boundary a2e3f8b6728983c8a8c54195589509af5bd021c920aca805009285531587c649 Borrow the local session and transfer the JSON request over its socket.
    pub fn call<T: DeserializeOwned>(&self, op: Value) -> Result<T, String> {
        self.0.borrow_mut().call(op)
    }
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary 8806e9eb63d624b31ae582a4db4861436afad3430f6215d90b351f1e86b246e4 Build the native child descriptor carrier and configure its close-on-exec behavior.
pub(crate) fn command(runner: &Path, program: &Path) -> Result<Command, String> {
    let mut descriptors = Vec::new();
    ACTIVE.with(|all| -> Result<(), String> {
        for session in all.borrow().values().filter_map(Weak::upgrade) {
            session.borrow_mut().append_descriptors(&mut descriptors)?;
        }
        Ok(())
    })?;
    let mut command = Command::new(runner);
    command.arg("exec-with-descriptors-v1").arg(program);
    if !descriptors.is_empty() {
        use std::os::unix::process::CommandExt;
        let mut carrier = Vec::new();
        if let Some(inherited) = std::env::var_os("CHRONO_PROCESS_FDS") {
            carrier.push(
                inherited
                    .into_string()
                    .map_err(|_| "non-UTF8 ownership descriptors")?,
            );
        }
        carrier.extend(descriptors.iter().map(|fd| fd.as_raw_fd().to_string()));
        command.env("CHRONO_PROCESS_FDS", carrier.join(","));
        // The child duplicates the descriptors in its own exec wrapper. The parent keeps close-on-exec set.
        unsafe {
            command.pre_exec(move || {
                for fd in &descriptors {
                    rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::empty())
                        .map_err(std::io::Error::from)?;
                }
                Ok(())
            });
        }
    }
    Ok(command)
}

#[cfg(not(verus_keep_ghost))]
impl Session {
    // verus-boundary be72335db13c76d9843c65896dfd6f40b3b8ed4f4ce5b419df6887e7e01ba734 Receive Unix SCM_RIGHTS messages using descriptor_batch, descriptor_header and descriptor_offset.
    fn append_descriptors(&mut self, result: &mut Vec<OwnedFd>) -> Result<(), String> {
        use rustix::net::{
            RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, recvmsg,
        };
        use std::{io::IoSliceMut, mem::MaybeUninit};
        const BATCH: usize = 32;
        let mut offset = 0;
        loop {
            let n: usize = self.call(json!({"operation":"scoped-descriptors","offset":offset}))?;
            let Some(full) = descriptor_batch(n, BATCH)? else {
                return Ok(());
            };
            let mut marker = [0u8];
            let mut buffer = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(BATCH))];
            let mut controls = RecvAncillaryBuffer::new(&mut buffer);
            #[cfg(target_os = "linux")]
            let flags = RecvFlags::CMSG_CLOEXEC;
            #[cfg(not(target_os = "linux"))]
            let flags = RecvFlags::empty();
            let msg = recvmsg(
                self.socket.as_ref().ok_or("closed retained session")?,
                &mut [IoSliceMut::new(&mut marker)],
                &mut controls,
                flags,
            )
            .map_err(|e| e.to_string())?;
            if !descriptor_header(
                msg.bytes,
                marker[0],
                msg.flags.contains(ReturnFlags::CTRUNC),
            ) {
                return Err("invalid retained descriptor transfer".into());
            }
            let before = result.len();
            for control in controls.drain() {
                if let RecvAncillaryMessage::ScmRights(fds) = control {
                    for fd in fds {
                        rustix::io::fcntl_setfd(fd.as_fd(), rustix::io::FdFlags::CLOEXEC)
                            .map_err(|e| e.to_string())?;
                        result.push(fd);
                    }
                }
            }
            let Some(next) = descriptor_offset(before, result.len(), n, full, offset)? else {
                return Ok(());
            };
            offset = next;
        }
    }
}

use vstd::prelude::*;
verus! {
pub fn descriptor_batch(count: usize, limit: usize) -> (batch: Result<Option<bool>, &'static str>)
    ensures batch == if count == 0 { Ok(None) }
        else if count > limit { Err("invalid retained descriptor count") }
        else { Ok(Some(count == limit)) },
{
    if count == 0 { Ok(None) }
    else if count > limit { Err("invalid retained descriptor count") }
    else { Ok(Some(count == limit)) }
}

pub fn descriptor_header(bytes: usize, marker: u8, truncated: bool) -> (ok: bool)
    ensures ok == (bytes == 1 && marker == 1 && !truncated),
{
    bytes == 1 && marker == 1 && !truncated
}

pub fn descriptor_offset(before: usize, after: usize, n: usize, full: bool, offset: usize)
    -> (next: Result<Option<usize>, &'static str>)
    ensures next == if after as int != before + n { Err("incomplete retained descriptor transfer") }
        else if !full { Ok(None) }
        else if offset + n > usize::MAX { Err("retained descriptor offset overflow") }
        else { Ok(Some((offset + n) as usize)) },
{
    if after < before || after - before != n { return Err("incomplete retained descriptor transfer"); }
    if !full { return Ok(None); }
    if offset > usize::MAX - n { return Err("retained descriptor offset overflow"); }
    Ok(Some(offset + n))
}

pub enum CloseFailure<E> { Single(E), Both(E,E) }

pub fn close_result<T,E>(work: Result<T,E>, close: Result<(),E>) -> (result: Result<T,CloseFailure<E>>)
    ensures result == match (work,close) {
        (Err(first),Err(last)) => Err(CloseFailure::Both(first,last)),
        (Err(error),_) | (_,Err(error)) => Err(CloseFailure::Single(error)),
        (Ok(value),Ok(())) => Ok(value),
    },
{
    match (work,close) {
        (Err(first),Err(last)) => Err(CloseFailure::Both(first,last)),
        (Err(error),_) | (_,Err(error)) => Err(CloseFailure::Single(error)),
        (Ok(value),Ok(())) => Ok(value),
    }
}
}
