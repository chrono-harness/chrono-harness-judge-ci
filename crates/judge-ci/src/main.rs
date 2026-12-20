use vstd::prelude::*;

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


pub fn finish<E, F>(result: Result<u8, E>, diagnostic: F) -> (exit: u8)
    where F: FnOnce(E) -> bool,
    requires result is Err ==> diagnostic.requires((result.unwrap_err(),)),
    ensures
        exit == match result { Ok(status) => status, Err(_) => 2u8 },
        result is Err ==> exists|written: bool|
            #[trigger] diagnostic.ensures((result.unwrap_err(),), written),
{
    match result {
        Ok(status) => status,
        Err(error) => {
            let _ = diagnostic(error);
            2
        }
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
// verus-boundary 9f4a7e4ad296184e8579bd67aeb1f7f899be2fcaaf2e492acbb650b569cdfc6a Read stdin, invoke the classified request, and flush stdout before finish returns the response_exit code.
fn run() -> u8 {
    let mode = invocation(&std::env::args_os().skip(1).collect::<Vec<_>>());
    if let Some(text) = help_text(&mode) {
        return finish(
            std::io::stdout()
                .lock()
                .write_all(text.as_bytes())
                .map(|_| 0),
            |error| {
                write_diagnostic(
                    &mut std::io::stderr().lock(),
                    "E_OUTPUT",
                    &error.to_string(),
                )
            },
        );
    }
    if matches!(mode, Command::Version) {
        return finish(
            writeln!(
                std::io::stdout().lock(),
                "chrono-judge-ci {}",
                env!("CARGO_PKG_VERSION")
            )
            .map(|_| 0),
            |error| {
                write_diagnostic(
                    &mut std::io::stderr().lock(),
                    "E_OUTPUT",
                    &error.to_string(),
                )
            },
        );
    }
    let mut bytes = Vec::new();
    let input = std::io::stdin()
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())
        .and_then(|_| request_bytes(bytes).map_err(str::to_owned));
    let query = matches!(mode, Command::Requirements(_));
    let stdout = std::io::stdout();
    let mut output = std::io::BufWriter::new(stdout.lock());
    let result = input.and_then(|bytes| {
        if let Command::Requirements(detailed) = mode {
            let root = std::env::current_dir().map_err(|e| e.to_string())?;
            let mut response = chrono_judge_ci::requirements::query(&root, &bytes)?;
            if !detailed {
                chrono_judge_ci::originals::compact_requirements(&mut response)?;
            }
            write_response(&mut output, &response)?;
            Ok(0)
        } else {
            let request = chrono_judge_ci::codec::decode::<chrono_judge_ci::wire::Request>(&bytes)?;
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
        }
    });
    finish(result, |e| {
        let code = if query { "E_REQUIREMENTS" } else { "E_REQUEST" };
        tracing::error!(event_id="cli.diagnostic", message=%format!("{code}: {e}"));
        write_diagnostic(&mut std::io::stderr().lock(), code, &e)
    })
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 2f4251454238adf2b14bfcfa8a150e3d72550eecd36852c08d9746ed4e8f0fa1 Serialize the reply through Serde and flush the provided output stream.
fn write_response(output: &mut impl Write, response: &impl serde::Serialize) -> Result<(), String> {
    serde_json::to_writer(&mut *output, response).map_err(|e| e.to_string())?;
    output
        .write_all(b"\n")
        .and_then(|_| output.flush())
        .map_err(|e| e.to_string())
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary d552b0393522347c951716e2ed2a728d7e5f17778741c7f2970b537d40583a3c Return the native exit code from the tracing-enabled CLI launcher.
fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(chrono_judge_ci::cli(run))
}
