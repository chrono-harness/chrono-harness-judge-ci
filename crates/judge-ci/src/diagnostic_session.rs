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

pub enum Step<T> { Write(String), Flush, Return(Reply<T>) }

pub fn reply_step<T>(frame:Reply<T>) -> (step:Step<T>)
    ensures step == match frame {
        Reply::Write(text) => Step::Write(text),
        Reply::Flush => Step::Flush,
        other => Step::Return(other),
    },
{
    match frame {
        Reply::Write(text) => Step::Write(text),
        Reply::Flush => Step::Flush,
        other => Step::Return(other),
    }
}

/// Only a nonempty error report can terminate an event before the finish request.
pub fn event_reply<T>(reply:Reply<T>) -> (out:Result<Option<Vec<T>>,&'static str>)
    ensures out == match reply {
        Reply::Accepted => Ok(None),
        Reply::Finished(rows) if rows.len() > 0 => Ok(Some(rows)),
        _ => Err("missing tracing event acknowledgment"),
    },
{
    match reply {
        Reply::Accepted => Ok(None),
        Reply::Finished(rows) if diagnostic_exit(rows.len()) != 0 => Ok(Some(rows)),
        _ => Err("missing tracing event acknowledgment"),
    }
}

pub fn terminal_reply<T>(reply:Reply<T>) -> (out:Result<Vec<T>,&'static str>)
    ensures out == match reply {
        Reply::Finished(rows) => Ok(rows),
        _ => Err("missing diagnostics terminal reply"),
    },
{
    match reply {
        Reply::Finished(rows) => Ok(rows),
        _ => Err("missing diagnostics terminal reply"),
    }
}

/// Once a terminal record or a transport error arrives no further frames are due.
pub fn advance<T,E,F:FnOnce()->Result<Option<T>,E>>(
    prior:Result<Option<T>,E>, send:F,
) -> (out:Result<Option<T>,E>)
    requires prior == Ok(None) ==> send.requires(()),
    ensures if prior == Ok(None) { send.ensures((),out) } else { out == prior },
{
    match prior { Ok(None) => send(), stopped => stopped }
}

pub fn finish_session<T,E,F:FnOnce()->Result<T,E>>(
    prior:Result<Option<T>,E>, finish:F,
) -> (out:Result<T,E>)
    requires prior == Ok(None) ==> finish.requires(()),
    ensures match prior {
        Err(e) => out == Err(e),
        Ok(Some(records)) => out == Ok(records),
        Ok(None) => finish.ensures((),out),
    },
{
    match prior { Err(e) => Err(e), Ok(Some(records)) => Ok(records), Ok(None) => finish() }
}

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

    // verus-boundary c0f1c53af9f88ca7a0ab246ac81bf44e4d56fd24426767b35d09ecea81350a8c Decode complete lines, apply reply_step and acknowledge the sink's write or flush with its native error.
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
            let result = match reply_step(serde_json::from_str(&line)?) {
                Step::Write(record) => self.sink.write_all(record.as_bytes()),
                Step::Flush => self.sink.flush(),
                Step::Return(reply) => return Ok(reply),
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
// verus-boundary 8f3ccb4cdf48818580d37504575f2a8854a8d396ad27a80d44ab83051e2d49f2 Spawn and reap the trace process, join its stderr reader, and report terminal_matches mismatches.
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
    let input = BufWriter::new(child.stdin.take().unwrap());
    let output = BufReader::new(child.stdout.take().unwrap());
    let stderr = child.stderr.take().unwrap();
    std::thread::scope(|scope| {
        let diagnostic = scope.spawn(|| io::read_to_string(stderr));
        let evaluation = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            session(input, output, sink, errors, work)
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
// verus-boundary 0bf18125a9fef543339394e0e6fc1daf4e806e518f06b1dcbd767cc0b7be8b10 Connect native tracing and pipe IO to setup, advance, event_reply and finish_session while keeping the original work result.
pub fn session<I, O, W, T>(
    input: I,
    output: O,
    sink: W,
    errors: &mut Vec<Value>,
    work: impl FnOnce() -> Result<T, String>,
) -> (Result<T, String>, Option<i32>)
where
    I: Write + Send + 'static,
    O: BufRead + Send + 'static,
    W: Write + Send + 'static,
{
    let mut channel = Channel {
        input,
        output,
        sink,
    };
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
        *sent = advance(std::mem::replace(sent, Ok(None)), || {
            channel.send(json!({"event":event}))?;
            event_reply(channel.reply()?).map_err(io::Error::other)
        });
    });
    let result = tracing::subscriber::with_default(subscriber, work);
    let mut state = state.lock().unwrap();
    let (channel, sent) = &mut *state;
    let finished = finish_session(std::mem::replace(sent, Ok(None)), || {
        channel.send("finish")?;
        terminal_reply(channel.reply()?).map_err(io::Error::other)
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
// verus-boundary d54b88a40fdff7c383e3bf4c22ba22d03b96c067db9b765bcb0be58536b24d24 Resolve the working directory, run the native CLI logger and print its transport error.
pub fn cli(run: impl FnOnce() -> u8) -> u8 {
    // verus-boundary 55957e36f0a9d65e70e56351d59ad1e7c5856854fab5d887e2fec4c69199aa79 Apply logging_enabled and local_program to the observed host, forward lifecycle frames through after_success and check terminal_matches.
    fn logged(root: &Path, run: impl FnOnce() -> u8) -> Result<u8, String> {
        let config = std::fs::symlink_metadata(root.join(".chrono-harness/logging.json"))
            .map(|_| ())
            .map_err(|e| (e.kind() == io::ErrorKind::NotFound, e));
        if !logging_enabled(config).map_err(|e| e.to_string())? {
            return Ok(run());
        }
        let local = root.join(".chrono-harness/bin/chrono-diagnostics");
        let program = crate::observed::local_program(local.is_file(), local, || {
            crate::files::resolve_program(root, "chrono-diagnostics", None)
        })?;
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
                    let prior = std::mem::replace(&mut state.1, Ok(()));
                    state.1 = crate::collect::after_success(prior, || {
                        send(&mut state.0, &json!({"event":event}))
                    });
                });
                let code = tracing::subscriber::with_default(subscriber, run);
                let mut state = shared.lock().unwrap();
                let prior = std::mem::replace(&mut state.1, Ok(()));
                crate::collect::after_success(prior, || {
                    send(&mut state.0, &json!({"exit_code":code}))
                })?;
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
/// Only NotFound permits an unlogged run. Other lookup errors remain fatal.
pub fn logging_enabled<E>(config:Result<(),(bool,E)>) -> (out:Result<bool,E>)
    ensures out == match config {
        Ok(()) => Ok(true), Err((true,_)) => Ok(false), Err((false,e)) => Err(e),
    },
{
    match config {
        Ok(()) => Ok(true),
        Err((missing,e)) => if missing { Ok(false) } else { Err(e) },
    }
}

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
