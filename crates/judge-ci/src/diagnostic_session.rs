//! Stream events to the installed diagnostics command while the check owns its output sink.
#[cfg(not(verus_keep_ghost))]
use crate::trace_source::Source;
#[cfg(not(verus_keep_ghost))]
use serde::{Deserialize, Serialize};
#[cfg(not(verus_keep_ghost))]
use serde_json::{Value, json};
#[cfg(not(verus_keep_ghost))]
use std::{
    io::{self, BufRead, BufReader, BufWriter, Write},
    path::Path,
    process::Stdio,
    sync::{Arc, Mutex},
};

verus! {
#[cfg_attr(not(verus_keep_ghost), derive(Deserialize))]
#[cfg_attr(not(verus_keep_ghost), serde(rename_all = "snake_case"))]
pub enum Reply<T> {
    Ready,
    Accepted,
    Write(String),
    Flush,
    Finished(Vec<T>),
}

pub enum Setup<T, E> { Ready, Failed(Vec<T>), Protocol(Option<E>) }

pub fn setup<T,E>(reply: Result<Reply<T>,E>) -> (state: Setup<T,E>)
    ensures state == match reply {
        Ok(Reply::Ready) => Setup::Ready,
        Ok(Reply::Finished(rows)) if rows.len() > 0 => Setup::Failed(rows),
        Err(error) => Setup::Protocol(Some(error)),
        _ => Setup::Protocol(None),
    },
{
    match reply {
        Ok(Reply::Ready) => Setup::Ready,
        Ok(Reply::Finished(rows)) if diagnostic_exit(rows.len()) != 0 => Setup::Failed(rows),
        Err(error) => Setup::Protocol(Some(error)),
        _ => Setup::Protocol(None),
    }
}
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 4b05c7548952a0bcc0d3f879217ae0a5697710fcb00bfbbb8827f6b24ee84981 Encode the error code and native diagnostic message as JSON.
pub(super) fn failure(code: &str, message: impl Into<String>) -> Value {
    json!({"schema":"chrono-error/v1", "error":{
        "type":"chrono_judge_ci::diagnostic_session", "code":code,
        "message":message.into(), "context":{}, "source":null
    }})
}

#[cfg(not(verus_keep_ghost))]
struct Channel<I, O, W> {
    input: I,
    output: O,
    sink: W,
}

#[cfg(not(verus_keep_ghost))]
impl<I: Write, O: BufRead, W: Write> Channel<I, O, W> {
    // verus-boundary ebd9a70f3fe9ceddbe5d9ed1ff49f424ba42318e21a51e533e06127a6d1ae963 Write and flush a serialized line on the diagnostics pipe.
    fn send(&mut self, value: impl Serialize) -> io::Result<()> {
        serde_json::to_writer(&mut self.input, &value)?;
        self.input.write_all(b"\n")?;
        self.input.flush()
    }

    // verus-boundary eeb4f943964f35f12a391aa98f80da0be64514492a42357bf6cd75a4703449dd Decode complete_line frames on the child pipe and acknowledge the native sink's writes and flushes.
    fn reply(&mut self) -> io::Result<Reply<Value>> {
        let mut line = String::new();
        loop {
            line.clear();
            self.output.read_line(&mut line)?;
            if !crate::codec::complete_line(line.as_bytes()) {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "diagnostics closed stdout before its reply",
                ));
            }
            let result = match serde_json::from_str(&line)? {
                Reply::Write(record) => self.sink.write_all(record.as_bytes()),
                Reply::Flush => self.sink.flush(),
                reply => return Ok(reply),
            };
            let ack = match result {
                Ok(()) => json!("ok"),
                Err(e) => {
                    json!({"error":{"native_code":e.raw_os_error(), "kind":format!("{:?}", e.kind()), "custom_source":e.get_ref().is_some(), "message":e.to_string()}})
                }
            };
            self.send(ack)?;
        }
    }
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 9931307cbd90e66b97e9f56cc93d20b8ec2b1eff941b303e873e796e9d638af7 Spawn and reap the trace process, join its stderr reader, and report terminal_matches mismatches.
pub(super) fn run<T>(
    root: &Path,
    program: &str,
    sink: impl Write + Send + 'static,
    errors: &mut Vec<Value>,
    work: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let start = || -> Result<_, String> {
        let path = crate::files::resolve_program(root, program, None)?;
        let mut command = crate::storage::command(&crate::observed::installed(root)?, &path)?;
        command
            .current_dir(root)
            .arg("trace-events-v1")
            .arg(root)
            .arg("chrono-judge-ci")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
            .spawn()
            .map_err(|e| format!("start {}: {e}", path.display()))
    };
    let mut child =
        start().inspect_err(|message| errors.push(failure("E_LOG_PROTOCOL", message)))?;
    let channel = Channel {
        input: BufWriter::new(child.stdin.take().unwrap()),
        output: BufReader::new(child.stdout.take().unwrap()),
        sink,
    };
    let stderr = child.stderr.take().unwrap();
    std::thread::scope(|scope| {
        let diagnostic = scope.spawn(|| io::read_to_string(stderr));
        let evaluation = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            session(channel, errors, work)
        }));
        let status = child.wait();
        let diagnostic = diagnostic.join().expect("diagnostics stderr reader");
        let (result, expected_status) =
            evaluation.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        match (status, diagnostic) {
            (Ok(status), Ok(text))
                if terminal_matches(expected_status, status.code(), text.len()) =>
            {
                ()
            }
            (status, diagnostic) => errors.push(failure(
                "E_LOG_PROTOCOL",
                format!("diagnostics process {status:?}, stderr {diagnostic:?}"),
            )),
        }
        result
    })
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary edc4dbe057d2e49f37e2fe4001a6d27e2964b78084827cdf03b4c163239a12f3 Drive the tracing subscriber and pipe acknowledgments using setup for the handshake and diagnostic_exit for terminal records.
fn session<I, O, W, T>(
    mut channel: Channel<I, O, W>,
    errors: &mut Vec<Value>,
    work: impl FnOnce() -> Result<T, String>,
) -> (Result<T, String>, Option<i32>)
where
    I: Write + Send + 'static,
    O: BufRead + Send + 'static,
    W: Write + Send + 'static,
{
    match setup(channel.reply()) {
        Setup::Ready => (),
        Setup::Failed(records) => {
            let message = records[0]["error"]["message"]
                .as_str()
                .unwrap_or("diagnostics setup failed")
                .to_owned();
            errors.extend(records);
            return (Err(message), Some(2));
        }
        Setup::Protocol(error) => {
            let message = error
                .map(|e| e.to_string())
                .unwrap_or_else(|| "missing diagnostics ready reply".into());
            errors.push(failure("E_LOG_PROTOCOL", &message));
            return (Err(message), None);
        }
    }

    let state = Arc::new(Mutex::new((channel, Ok(None))));
    let writer = state.clone();
    let subscriber = Source::new(move |event| {
        let mut state = writer.lock().unwrap();
        let (channel, sent) = &mut *state;
        if matches!(sent, Ok(None)) {
            *sent = channel
                .send(json!({"event":event}))
                .and_then(|()| match channel.reply()? {
                    Reply::Accepted => Ok(None),
                    Reply::Finished(records) if diagnostic_exit(records.len()) != 0 => {
                        Ok(Some(records))
                    }
                    _ => Err(io::Error::other("missing tracing event acknowledgment")),
                });
        }
    });
    let result = tracing::subscriber::with_default(subscriber, work);
    let mut state = state.lock().unwrap();
    let (channel, sent) = &mut *state;
    let finished = std::mem::replace(sent, Ok(None)).and_then(|terminal| {
        if let Some(records) = terminal {
            return Ok(records);
        }
        channel.send("finish")?;
        match channel.reply()? {
            Reply::Finished(records) => Ok(records),
            _ => Err(io::Error::other("missing diagnostics terminal reply")),
        }
    });
    let status = match finished {
        Ok(records) => {
            let status = diagnostic_exit(records.len());
            errors.extend(records);
            Some(status)
        }
        Err(e) => {
            errors.push(failure("E_LOG_PROTOCOL", e.to_string()));
            None
        }
    };
    (result, status)
}

/// Forward lifecycle and trace events to the diagnostics executable selected by the host.
#[cfg(not(verus_keep_ghost))]
// verus-boundary 8e7f5c18aaa8046d9b385bf4df6505b8f1188ba7220245fd3e9550ce5b2448d7 Resolve the working directory, run the native CLI logger and print its transport error.
pub fn cli(run: impl FnOnce() -> u8) -> u8 {
    // verus-boundary deea217481b7ddaab83fe53276eb3a9ba1e639cb6b9591b3f8cbd0aef01fb5d6 Resolve optional host logging, forward trace events and panic state through the child and compare terminal_matches.
    fn logged(root: &Path, run: impl FnOnce() -> u8) -> Result<u8, String> {
        match std::fs::symlink_metadata(root.join(".chrono-harness/logging.json")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(run()),
            Err(e) => return Err(e.to_string()),
            Ok(_) => {}
        }
        let local = root.join(".chrono-harness/bin/chrono-diagnostics");
        let program = if local.is_file() {
            local
        } else {
            crate::files::resolve_program(root, "chrono-diagnostics", None)?
        };
        let operation = std::env::args_os().nth(1).unwrap_or_default();
        let mut command = if std::env::var_os("CHRONO_PROCESS_FDS").is_some() {
            crate::storage::command(&crate::observed::installed(root)?, &program)?
        } else {
            std::process::Command::new(program)
        };
        let mut child = command
            .arg("cli-events-v1")
            .arg(root)
            .arg("chrono-judge-ci")
            .arg(operation.to_str().unwrap_or(""))
            .arg(std::process::id().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        let mut response = BufReader::new(child.stdout.take().unwrap());
        let stream = BufWriter::new(child.stdin.take().unwrap());
        // verus-boundary f2389b4d16e7444c1261abfb55389af7f73295354416210d142dc411586c7901 Serialize one CLI lifecycle event and flush the child pipe.
        fn send(stream: &mut impl Write, value: &Value) -> io::Result<()> {
            serde_json::to_writer(&mut *stream, value)?;
            stream.write_all(b"\n")?;
            stream.flush()
        }
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> io::Result<u8> {
                let mut ready = String::new();
                response.read_line(&mut ready)?;
                if !crate::codec::complete_line(ready.as_bytes()) {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "incomplete diagnostics ready reply",
                    ));
                }
                if serde_json::from_str::<Value>(&ready)? != json!({"ready":true}) {
                    return Err(io::Error::other("invalid diagnostics ready reply"));
                }
                let shared = Arc::new(Mutex::new((stream, Ok(()))));
                let events = shared.clone();
                let subscriber = Source::new(move |event| {
                    let mut state = events.lock().unwrap();
                    if state.1.is_ok() {
                        state.1 = send(&mut state.0, &json!({"event":event}));
                    }
                });
                let code = tracing::subscriber::with_default(subscriber, run);
                let mut state = shared.lock().unwrap();
                std::mem::replace(&mut state.1, Ok(()))?;
                send(&mut state.0, &json!({"exit_code":code}))?;
                Ok(code)
            }));
        let status = child.wait().map_err(|e| e.to_string())?;
        let code = result
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            .map_err(|e| e.to_string())?;
        if !terminal_matches(Some(i32::from(code)), status.code(), 0) {
            return Err(format!(
                "diagnostics returned {status} for judge exit {code}"
            ));
        }
        Ok(code)
    }
    std::env::current_dir()
        .map_err(|e| e.to_string())
        .and_then(|root| logged(&root, run))
        .unwrap_or_else(|e| {
            eprintln!("chrono-diagnostics: {e}");
            2
        })
}

/// Preserve native stderr write errors from the configured diagnostic sink.
#[cfg(not(verus_keep_ghost))]
#[cfg(unix)]
pub(super) struct Stderr;
#[cfg(not(verus_keep_ghost))]
#[cfg(unix)]
impl Write for Stderr {
    // verus-boundary ca05c9defb0b13b33739fb93f27891ce0f8761d606f907baee27c082dee3bf46 Propagate the native stderr write count or OS error.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        rustix::io::write(std::io::stderr(), bytes).map_err(Into::into)
    }
    // verus-boundary 6001e7c4eb8693b533a294fb07255e0aed50ec18be27ecac63d16cfe866aae4f Expose the unbuffered stderr descriptor through std::io::Write.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

use vstd::prelude::*;
verus! {
pub fn diagnostic_exit(records: usize) -> (code: i32)
    ensures code == if records == 0 { 0i32 } else { 2i32 },
{
    if records == 0 { 0 } else { 2 }
}

pub fn terminal_matches(expected: Option<i32>, actual: Option<i32>, stderr_len: usize) -> (valid: bool)
    ensures valid == (expected.is_some() && actual == expected && stderr_len == 0),
{
    expected.is_some() && actual == expected && stderr_len == 0
}
}
