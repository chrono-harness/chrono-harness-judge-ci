//! Blocking JSON lines connection to a single native runner capability.
#[cfg(not(verus_keep_ghost))]
pub(crate) mod originals;
#[cfg(not(verus_keep_ghost))]
use serde::de::DeserializeOwned;
#[cfg(not(verus_keep_ghost))]
use serde_json::Value;
#[cfg(not(verus_keep_ghost))]
use std::{
    io::{BufReader, Write},
    os::{fd::OwnedFd, unix::net::UnixStream},
    path::Path,
    process::{Child, ChildStdout, Stdio},
};

#[cfg(not(verus_keep_ghost))]
pub(crate) struct Session {
    child: Child,
    pub(crate) socket: Option<UnixStream>,
    output: BufReader<ChildStdout>,
    name: &'static str,
}
#[cfg(not(verus_keep_ghost))]
impl Session {
    // verus-boundary 9140e079184b148246d05e390ff09e68b60e44aadb3efe0c763eb7a5851734e7 Allocate a Unix socket pair and spawn the registered runner with owned descriptors.
    pub fn open(root: &Path, program: &Path, name: &'static str) -> Result<Self, String> {
        let (socket, input) = UnixStream::pair().map_err(|e| e.to_string())?;
        let mut command = crate::storage::command(program, program)?;
        command
            .arg(name)
            .current_dir(root)
            .stdin(Stdio::from(OwnedFd::from(input)))
            .stdout(Stdio::piped());
        let mut child = command
            .spawn()
            .map_err(|e| format!("{} {name}: {e}", program.display()))?;
        let output = BufReader::new(child.stdout.take().expect("piped stdout"));
        Ok(Self {
            child,
            socket: Some(socket),
            output,
            name,
        })
    }
    // verus-boundary 6d6adeb2fbcfc6305444330b16a7614a28c45a0610ccef6aa1e6503303bc778b Send the capability request and feed both its reply and native close result to finish_reply.
    pub(crate) fn query<T: DeserializeOwned>(
        root: &Path,
        capability: &'static str,
        input: Value,
    ) -> Result<T, String> {
        let runner = crate::observed::installed(root)?;
        let mut session = Self::open(root, &runner, capability)?;
        let response = session.call(input);
        finish_reply(response, session.close())
    }

    // verus-boundary fee6673bc11f2f2be324b23e77955c43c8f18515cada136574db9ac80fb9a99b Read the selected host configuration from the runner's selected-host-config-v1 interface.
    pub(crate) fn selected_config(root: &Path, path: &str) -> Result<Value, String> {
        Self::one(root, "selected-host-config-v1", &path)
    }
    // verus-boundary 8d9222b8b1bac2f20a69e91eccf708bb07c0f21c27620e83aef3d1cf4277af3b Wait for the runner and join its input writer before applying one_reply to native stderr and strict stdout decoding.
    pub fn one<T: DeserializeOwned>(
        root: &Path,
        operation: &str,
        input: &impl serde::Serialize,
    ) -> Result<T, String> {
        let encoded = serde_json::to_vec(input).map_err(|e| e.to_string())?;
        let program = crate::observed::installed(root)?;
        let mut child = crate::storage::command(&program, &program)?
            .arg(operation)
            .current_dir(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        let stdin = child.stdin.take().unwrap();
        // Drain output while sending large requests even when the peer exits early.
        let (sent, output) = std::thread::scope(|scope| {
            let writer = scope.spawn(move || {
                let mut stdin = stdin;
                stdin.write_all(&encoded)
            });
            let output = child.wait_with_output().map_err(|e| e.to_string());
            let sent = writer
                .join()
                .map_err(|_| "runner input writer panicked".to_string())
                .map(|result| result.map_err(|e| e.to_string()));
            (sent, output.map(|value| (value.status.success(), value)))
        });
        one_reply(
            sent,
            output,
            |out| String::from_utf8_lossy(&out.stderr).trim_end().into(),
            |out| crate::codec::decode(&out.stdout),
        )
    }

    // verus-boundary a31dbbc992354068d63d842d1c708006f8babee4b61fa6abc3982047b0aec91a Supply native session frame writes and response reads to after_success.
    pub fn call<T: DeserializeOwned>(&mut self, command: Value) -> Result<T, String> {
        let input = self.socket.as_mut().ok_or("closed runner session")?;
        crate::collect::after_success(originals::write_frame(input, &command), || {
            originals::response::<Result<T, String>>(&mut self.output)?
        })
    }

    // verus-boundary 14386feca1705a18c532ef18e9a13d6636875742ca2aa7573f20e44cd41c3eec Use the live session socket to serve original-byte requests through transfer.
    pub(crate) fn originals<T: DeserializeOwned>(
        &mut self,
        operation: &Value,
        read: &mut impl FnMut(&crate::originals::Original) -> Result<Vec<u8>, String>,
    ) -> Result<T, String> {
        let input = self.socket.as_mut().ok_or("closed runner session")?;
        originals::transfer(&mut self.output, input, operation, read)
    }
    // verus-boundary 68aa14e941d0346dcf09f8ba1342a9845695b6c8aea36fb7a72b57d4e3b932aa Shut down the socket, drain stdout and pass the native wait result and status formatter to session_exit.
    pub fn close(mut self) -> Result<(), String> {
        if let Some(socket) = self.socket.take() {
            let _ = socket.shutdown(std::net::Shutdown::Write);
        }
        std::io::copy(&mut self.output, &mut std::io::sink()).map_err(|e| e.to_string())?;
        let waited = self.child.wait().map_err(|e| e.to_string());
        session_exit(waited.map(|status| (status.success(), status)), |status| {
            format!("{} exited {status}", self.name)
        })
    }
}
#[cfg(not(verus_keep_ghost))]
impl Drop for Session {
    // verus-boundary c8a72852806d955788288ae8cb36eab792836445b5981b5530ce71e0be6a7193 Best-effort native shutdown and child join when an error interrupts the session.
    fn drop(&mut self) {
        if let Some(socket) = self.socket.take() {
            let _ = socket.shutdown(std::net::Shutdown::Write);
        }
        let _ = std::io::copy(&mut self.output, &mut std::io::sink());
        let _ = self.child.wait();
    }
}

use vstd::prelude::*;
verus! {
/// A well-formed last response cannot substitute for a successful child exit.
pub fn session_exit<S,E,F:FnOnce(S)->E>(waited:Result<(bool,S),E>, failure:F)
    -> (out:Result<(),E>)
    requires forall|s:S| waited == Ok((false,s)) ==> failure.requires((s,)),
    ensures match waited {
        Err(e) => out == Err(e),
        Ok((true,_)) => out == Ok(()),
        Ok((false,s)) => out matches Err(e) && failure.ensures((s,),e),
    },
{
    let (success,status) = waited?;
    if success { Ok(()) } else { Err(failure(status)) }
}

/// Joining the writer and waiting for the process precede any interpretation of its reply.
pub fn one_reply<O,T,F:FnOnce(&O)->String,D:FnOnce(&O)->Result<T,String>>(
    writer:Result<Result<(),String>,String>, process:Result<(bool,O),String>,
    failure:F, decode:D,
) -> (out:Result<T,String>)
    requires forall|o:&O| writer is Ok && process == Ok((false,*o)) ==> failure.requires((o,)),
        forall|o:&O| writer == Ok(Ok(())) && process == Ok((true,*o)) ==> decode.requires((o,)),
    ensures match writer {
        Err(e) => out == Err(e),
        Ok(sent) => match process {
            Err(e) => out == Err(e),
            Ok((false,o)) => out matches Err(e) && failure.ensures((&o,),e),
            Ok((true,o)) => match sent {
                Err(e) => out == Err(e),
                Ok(()) => decode.ensures((&o,),out),
            },
        },
    },
{
    let sent = writer?;
    let (success,output) = process?;
    if !success { return Err(failure(&output)); }
    sent?;
    decode(&output)
}

pub fn finish_reply<T, E>(reply: Result<T,E>, closed: Result<(),E>) -> (result: Result<T,E>)
    ensures result == match reply { Err(error) => Err(error),
        Ok(value) => match closed { Err(error) => Err(error), Ok(()) => Ok(value) } },
{
    match reply { Err(error) => Err(error), Ok(value) => match closed { Err(error) => Err(error), Ok(()) => Ok(value) } }
}
}
