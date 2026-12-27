use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
pub use super::diagnostic_status::finish;
#[cfg(not(verus_keep_ghost))]
pub use chrono_judge_ci::verified_collection::diagnostic_status::finish;

#[cfg(verus_keep_ghost)]
use super::result_types::Status;
#[cfg(not(verus_keep_ghost))]
use chrono_judge_ci::verified_collection::result_types::Status;

verus! {
pub enum Command { English, Chinese, Version, Requirements(bool), Judge }

pub fn command(argc: usize, first: &str, second: &str) -> (choice: Command)
    ensures choice == if first@ == "--help"@ && (argc == 1 || (argc == 2 && second@ == "en"@)) { Command::English }
        else if first@ == "--help"@ && argc == 2 && second@ == "zh-CN"@ { Command::Chinese }
        else if first@ == "--version"@ && argc == 1 { Command::Version }
        else if first@ == "requirements-v1"@ && argc == 1 { Command::Requirements(false) }
        else if first@ == "requirements-v1"@ && argc == 2 && second@ == "--full-evidence"@ { Command::Requirements(true) }
        else { Command::Judge },
{
    if first == "--help" {
        if argc == 1 || (argc == 2 && second == "en") { return Command::English; }
        if argc == 2 && second == "zh-CN" { return Command::Chinese; }
    }
    if argc == 1 && first == "--version" { return Command::Version; }
    if first == "requirements-v1" {
        if argc == 1 { return Command::Requirements(false); }
        if argc == 2 && second == "--full-evidence" { return Command::Requirements(true); }
    }
    Command::Judge
}

pub fn response_exit(status: Status) -> (exit: u8)
    ensures exit == if status == Status::Failed || status == Status::Blocked { 1u8 } else { 0u8 },
{
    match status { Status::Failed | Status::Blocked => 1, Status::Passed | Status::NotRequired => 0 }
}

pub fn request_bytes(bytes: Vec<u8>) -> (accepted: Result<Vec<u8>, &'static str>)
    ensures accepted == if bytes.len() > 1048576 { Err("request too large") } else { Ok(bytes) },
{
    if bytes.len() > 1024 * 1024 { Err("request too large") } else { Ok(bytes) }
}

/// A detailed query keeps the original response. Only the default mode may compact it.
pub fn query_payload<T,E,F:FnOnce(T)->Result<T,E>>(detailed:bool, response:T, compact:F)
    -> (out:Result<T,E>)
    requires !detailed ==> compact.requires((response,)),
    ensures if detailed { out == Ok(response) } else { compact.ensures((response,),out) },
{
    if detailed { Ok(response) } else { compact(response) }
}

/// Dispatch only admitted input. Even a failed read keeps the selected diagnostic code.
pub fn dispatch<W,Q:FnOnce(W,Vec<u8>,bool)->Result<(),String>,
    J:FnOnce(W,Vec<u8>)->Result<u8,String>>(
    mode:Command, input:Result<Vec<u8>,String>, output:W, query:Q, judge:J,
) -> (out:(&'static str,Result<u8,String>))
    requires forall|bytes:Vec<u8>,d:bool| input == Ok(bytes) && mode == Command::Requirements(d)
        ==> query.requires((output,bytes,d)),
        forall|bytes:Vec<u8>| input == Ok(bytes) && !(mode is Requirements)
        ==> judge.requires((output,bytes)),
    ensures out.0 == if mode is Requirements { "E_REQUIREMENTS" } else { "E_REQUEST" },
        match input {
            Err(e) => out.1 == Err(e),
            Ok(bytes) => match mode {
                Command::Requirements(d) => exists|reply:Result<(),String>|
                    #[trigger] query.ensures((output,bytes,d),reply) &&
                    out.1 == match reply { Ok(()) => Ok(0u8), Err(e) => Err(e) },
                _ => judge.ensures((output,bytes),out.1),
            },
        },
{
    match mode {
        Command::Requirements(d) => ("E_REQUIREMENTS",match input {
            Err(e) => Err(e),
            Ok(bytes) => match query(output,bytes,d) { Ok(()) => Ok(0), Err(e) => Err(e) },
        }),
        _ => ("E_REQUEST",match input { Err(e) => Err(e), Ok(bytes) => judge(output,bytes) }),
    }
}

/// Only judgment and query commands read stdin, with a sentinel byte to detect excess input.
pub fn run_command<W,D:FnOnce(W,Command)->Result<(),String>,
    R:FnOnce(W,Command,u64)->(&'static str,Result<u8,String>)>(
    mode:Command, output:W, display:D, request:R,
) -> (out:(&'static str,Result<u8,String>))
    requires
        (mode is Judge || mode is Requirements) ==> request.requires((output,mode,1048577u64)),
        !(mode is Judge || mode is Requirements) ==> display.requires((output,mode)),
    ensures if mode is Judge || mode is Requirements {
        request.ensures((output,mode,1048577u64),out)
    } else {
        out.0 == "E_OUTPUT" && exists|reply:Result<(),String>|
            #[trigger] display.ensures((output,mode),reply) &&
            out.1 == match reply { Ok(()) => Ok(0u8), Err(e) => Err(e) }
    },
{
    match mode {
        Command::Requirements(_) | Command::Judge => request(output,mode,1024 * 1024 + 1),
        _ => ("E_OUTPUT",match display(output,mode) { Ok(()) => Ok(0), Err(e) => Err(e) }),
    }
}
}

#[cfg(not(verus_keep_ghost))]
use std::io::{Read, Write};

#[cfg(not(verus_keep_ghost))]
// verus-boundary cda6fe9dce4b281d949083bd8b0bf8cfb45775d84ed9228be98b147c97d21068 Format the process diagnostic on a fallible native writer.
pub fn write_diagnostic(output: &mut impl Write, code: &str, message: &str) -> bool {
    writeln!(output, "{code}: {message}").is_ok()
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary a4c32ede97270e526a523a9ef94fde7c07e12118f738126808adfc9b021fe02b Decode platform argv for the verified command classifier, retaining the original arity.
pub fn invocation(args: &[std::ffi::OsString]) -> Command {
    command(
        args.len(),
        args.first().and_then(|a| a.to_str()).unwrap_or(""),
        args.get(1).and_then(|a| a.to_str()).unwrap_or(""),
    )
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 980e37213d7a4c22de4e08bdae89c7abfbe1e6263456685ecd2af28380fdbb64 Return the embedded language catalog selected by command.
pub fn help_text(mode: &Command) -> Option<&'static str> {
    match mode {
        Command::English => Some(include_str!("help.txt")),
        Command::Chinese => Some(include_str!("help.zh-CN.txt")),
        _ => None,
    }
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 31035dcc2be9cb9e5e54324430b9df634544fd11326141f72731f7c729690d7b Bind run_command to standard streams and the optional requirements exchange. Apply request_bytes before dispatch and encode the same reply with write_response.
pub(crate) fn run<W: Write, E: Write>(
    args: &[std::ffi::OsString],
    input: impl Read,
    output: impl FnOnce() -> W,
    errors: impl FnOnce() -> E,
) -> u8 {
    let (code, result) = run_command(
        invocation(args),
        output,
        |output, mode| {
            match help_text(&mode) {
                Some(text) => output().write_all(text.as_bytes()),
                None => writeln!(output(), "chrono-judge-ci {}", env!("CARGO_PKG_VERSION")),
            }
            .map_err(|e| e.to_string())
        },
        |output, mode, limit| {
            let exchange = match mode {
                Command::Requirements(_) => {
                    chrono_bulk::Receiver::from_env("requirements-v1", limit - 1, 256 * 1024 * 1024)
                }
                _ => Ok(None),
            };
            let input = match &exchange {
                Err(error) => Err(error.clone()),
                Ok(Some(receiver)) => receiver.read(input),
                Ok(None) => {
                    let mut bytes = Vec::new();
                    input
                        .take(limit)
                        .read_to_end(&mut bytes)
                        .map(|_| bytes)
                        .map_err(|e| e.to_string())
                }
            }
            .and_then(|bytes| request_bytes(bytes).map_err(str::to_owned));
            let mut output = std::io::BufWriter::new(output());
            let (code, result) = dispatch(
                mode,
                input,
                &mut output,
                |output, bytes, detailed| {
                    let root = std::env::current_dir().map_err(|e| e.to_string())?;
                    let response = chrono_judge_ci::requirements::query(&root, &bytes)?;
                    let response = query_payload(detailed, response, |mut response| {
                        chrono_judge_ci::originals::compact_requirements(&mut response)?;
                        Ok::<_, String>(response)
                    })?;
                    if let Some(receiver) = exchange? {
                        let mut bytes = Vec::new();
                        write_response(&mut bytes, &response)?;
                        receiver.write(output, &bytes)
                    } else {
                        write_response(output, &response)
                    }
                },
                |output, bytes| {
                    let request =
                        chrono_judge_ci::codec::decode::<chrono_judge_ci::wire::Request>(&bytes)?;
                    let response = chrono_judge_ci::judge(&request);
                    let exit = response_exit(response.status);
                    let bytes = chrono_judge_ci::originals::encode_response(
                        &request,
                        response,
                        chrono_judge_ci::originals::retain_git_facts,
                    )?;
                    output
                        .write_all(&bytes)
                        .and_then(|()| output.flush())
                        .map_err(|e| e.to_string())?;
                    Ok(exit)
                },
            );
            (
                code,
                result.inspect_err(|e| {
                    tracing::error!(event_id="cli.diagnostic", message=%format!("{code}: {e}"));
                }),
            )
        },
    );
    finish(result, |e| write_diagnostic(&mut errors(), code, &e))
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 739ff60b4cd0cd93c8bb0d51085e8a370902591a2ae60817afa0ca91ecf92e48 Serialize the reply through Serde and flush the provided output stream.
pub(crate) fn write_response(
    output: &mut impl Write,
    response: &impl serde::Serialize,
) -> Result<(), String> {
    serde_json::to_writer(&mut *output, response).map_err(|e| e.to_string())?;
    output
        .write_all(b"\n")
        .and_then(|_| output.flush())
        .map_err(|e| e.to_string())
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 7e1a5a745ef83a6aa869e083f65d33bce765501f056412c9cf922b360336883d Return the native exit code from the tracing-enabled CLI launcher.
pub(crate) fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(chrono_judge_ci::cli(|| {
        run(
            &std::env::args_os().skip(1).collect::<Vec<_>>(),
            std::io::stdin(),
            || std::io::stdout().lock(),
            || std::io::stderr().lock(),
        )
    }))
}
