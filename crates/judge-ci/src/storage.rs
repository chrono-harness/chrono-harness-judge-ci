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
    // verus-boundary 964f05fc497c2823a93311b6e8427236c16d3720256db6b04043dce40a2e3ab7 Obtain the native weak handle by root and runner. reuse_or_open requests a new process only on a miss.
    pub fn open(root: &Path) -> Result<Self, String> {
        let program = crate::observed::installed(root)?;
        let key = (root.to_owned(), program.to_owned());
        let cached = ACTIVE.with(|all| all.borrow().get(&key).and_then(Weak::upgrade));
        reuse_or_open(cached, || {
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
            Ok(session)
        })
        .map(Self)
    }
    // verus-boundary c909e4e87c0c89f47c2b7f07e98e8e7eafeea65b91ecd33ddfdd6fb086a298b8 Supply the live handle and native close to use_and_close, then format any ordered errors.
    pub fn with<T>(
        root: &Path,
        use_storage: impl FnOnce(&Self) -> Result<T, String>,
    ) -> Result<T, String> {
        use_and_close(Self::open(root)?, use_storage, Self::close).map_err(
            |failure| match failure {
                CloseFailure::Both(error, close) => {
                    format!("{error}; closing retained originals: {close}")
                }
                CloseFailure::Single(error) => error,
            },
        )
    }
    // verus-boundary 749f1e0fcd21979d9c5688c4076a2d7bca86b80c76bb9b12154606b0b5e3499c Pass Rc ownership to close_last and close the Unix session on the exclusive handle.
    pub fn close(self) -> Result<(), String> {
        close_last(Rc::try_unwrap(self.0), |session| {
            session.into_inner().close()
        })
    }
    // verus-boundary a2e3f8b6728983c8a8c54195589509af5bd021c920aca805009285531587c649 Borrow the local session and transfer the JSON request over its socket.
    pub fn call<T: DeserializeOwned>(&self, op: Value) -> Result<T, String> {
        self.0.borrow_mut().call(op)
    }
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary b713f52cd573b07e597af170e86f57c8ab03fed3cf724acf930e2b10a6a9fe37 Apply descriptor_carrier to the live descriptor names and inherited input before native exec setup.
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
    let carrier = descriptor_carrier(
        descriptors
            .iter()
            .map(|fd| fd.as_raw_fd().to_string())
            .collect(),
        || {
            std::env::var_os("CHRONO_PROCESS_FDS")
                .map(|v| {
                    v.into_string()
                        .map_err(|_| "non-UTF8 ownership descriptors")
                })
                .transpose()
        },
    )?;
    if let Some(carrier) = carrier {
        use std::os::unix::process::CommandExt;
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
/// Preserve the inherited prefix and the session's descriptor order.
pub fn descriptor_carrier<T,E,F:FnOnce()->Result<Option<T>,E>>(mut names:Vec<T>, inherited:F)
    -> (out:Result<Option<Vec<T>>,E>)
    requires names.len() > 0 ==> inherited.requires(()),
    ensures match out {
        Ok(None) => names@.len() == 0,
        Ok(Some(rows)) => names@.len() > 0 &&
            ((inherited.ensures((),Ok(None)) && rows@ == names@) ||
             (exists|prefix:T| inherited.ensures((),Ok(Some(prefix))) && rows@ == seq![prefix] + names@)),
        Err(e) => names@.len() > 0 && inherited.ensures((),Err(e)),
    },
{
    if names.is_empty() { return Ok(None); }
    if let Some(prefix) = inherited()? {
        let ghost original = names@;
        names.insert(0,prefix);
        assert(names@ =~= seq![prefix] + original);
    }
    Ok(Some(names))
}

pub fn reuse_or_open<T,E,F: FnOnce() -> Result<T,E>>(cached: Option<T>, open: F)
    -> (out: Result<T,E>)
    requires cached.is_none() ==> open.requires(()),
    ensures match cached { Some(session) => out == Ok(session), None => open.ensures((), out) },
{
    match cached { Some(session) => Ok(session), None => open() }
}

pub fn close_last<T,S,E,F: FnOnce(T) -> Result<(),E>>(owned: Result<T,S>, close: F)
    -> (out: Result<(),E>)
    requires forall|session:T| owned == Ok(session) ==> close.requires((session,)),
    ensures match owned { Ok(session) => close.ensures((session,), out), Err(_) => out == Ok(()) },
{
    match owned { Ok(session) => close(session), Err(_) => Ok(()) }
}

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

/// Borrow this handle for the work and consume it on either outcome.
pub fn use_and_close<S,T,E,W:FnOnce(&S)->Result<T,E>,C:FnOnce(S)->Result<(),E>>(
    session:S, work:W, close:C,
) -> (out:Result<T,CloseFailure<E>>)
    requires work.requires((&session,)), close.requires((session,)),
    ensures exists|r:Result<T,E>, c:Result<(),E>|
        #[trigger] work.ensures((&session,),r) && #[trigger] close.ensures((session,),c)
        && out == closed_result(r,c),
{
    let result = work(&session);
    close_result(result, close(session))
}

pub open spec fn closed_result<T,E>(work:Result<T,E>, close:Result<(),E>) -> Result<T,CloseFailure<E>> {
    match (work,close) {
        (Err(first),Err(last)) => Err(CloseFailure::Both(first,last)),
        (Err(error),_) | (_,Err(error)) => Err(CloseFailure::Single(error)),
        (Ok(value),Ok(())) => Ok(value),
    }
}

pub fn close_result<T,E>(work: Result<T,E>, close: Result<(),E>) -> (result: Result<T,CloseFailure<E>>)
    ensures result == closed_result(work,close),
{
    match (work,close) {
        (Err(first),Err(last)) => Err(CloseFailure::Both(first,last)),
        (Err(error),_) | (_,Err(error)) => Err(CloseFailure::Single(error)),
        (Ok(value),Ok(())) => Ok(value),
    }
}
}
