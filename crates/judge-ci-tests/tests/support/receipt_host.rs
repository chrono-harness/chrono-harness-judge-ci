//! Rust command double for the CI judge's registered process interfaces.
//! The driver gets a private PATH. Only the test double runs as an external command.
#![allow(unexpected_cfgs)]
use vstd::prelude::*;

verus! {
/// The second diagnostic must not obscure a failure of the first receipt.
fn route_error(first:bool, expansion:bool, index:usize) -> (cause:Option<&'static str>)
    ensures cause == if index == 0 && first { Some("original rejected") }
        else if index == 1 && (first || expansion) { Some("later error") } else { None },
{
    if index == 0 && first { Some("original rejected") }
    else if index == 1 && (first || expansion) { Some("later error") } else { None }
}

#[cfg(verus_keep_ghost)]
pub fn first_receipt_error_wins() {
    let check = |i: usize| -> (out: Option<&'static str>)
        ensures out == if i == 0 { Some("original rejected") }
            else if i == 1 { Some("later error") } else { None },
    { route_error(true, false, i) };
    let result = super::policy::unit_admission::verify_in_order(2, check);
    assert(!check.ensures((0usize,), None));
    match result {
        Ok(()) => { assert(check.ensures((0usize,), None)); },
        Err((i, e)) => {
            if i > 0 { assert(check.ensures((0usize,), None)); }
            assert(i == 0 && e == "original rejected");
        },
    }
    assert(result == Err((0usize,"original rejected")));
}
}

#[cfg(not(verus_keep_ghost))]
use chrono_judge_ci::{codec, originals::FullManifest, wire::Request};
#[cfg(not(verus_keep_ghost))]
use serde_json::{Value, json};
#[cfg(not(verus_keep_ghost))]
use sha2::{Digest, Sha256};
#[cfg(not(verus_keep_ghost))]
use std::{
    env, fs,
    io::{self, BufRead, Read, Write},
    path::Path,
};

#[cfg(not(verus_keep_ghost))]
fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(not(verus_keep_ghost))]
fn read(path: &str) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[cfg(not(verus_keep_ghost))]
fn log(name: &str) {
    let mut out = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("calls")
        .unwrap();
    out.write_all(format!("{name}\n").as_bytes()).unwrap();
}

#[cfg(not(verus_keep_ghost))]
fn drive(root: &Path, input: Value) -> Result<Value, String> {
    match input["entry"].as_str().unwrap() {
        "query" => chrono_judge_ci::requirements::query(
            root,
            &serde_json::to_vec(&input["request"]).unwrap(),
        ),
        "judge" => {
            let request: Request = serde_json::from_value(input["request"].clone()).unwrap();
            assert_eq!(request.host_root, root);
            let response = chrono_judge_ci::judge(&request);
            if matches!(
                read("fixture")["fault"].as_str(),
                Some("compact" | "reply-late-fault")
            ) {
                check_compact_child();
            }
            Ok(json!(response))
        }
        "prepared" => {
            let prepared = serde_json::from_value(input["request"].clone()).unwrap();
            chrono_judge_ci::full_collection_requirements_with_inputs(
                root,
                "profile",
                &prepared,
                &|units| {
                    assert_eq!(units, ["ci"]);
                    log("provide-originals");
                    Ok(serde_json::from_value::<FullManifest>(input["migration"].clone()).unwrap())
                },
            )
        }
        _ => panic!("unknown test entry"),
    }
}

// Only this driver owns the compact child. Check before replying, while an
// unreaped child is still observable even if it has closed every descriptor.
#[cfg(not(verus_keep_ghost))]
fn check_compact_child() {
    use rustix::process::{Pid, WaitOptions, waitpid};
    let (parent, child): (u32, i32) =
        serde_json::from_slice(&fs::read("compact.pid").unwrap()).unwrap();
    assert_eq!(parent, std::process::id());
    let pid = Pid::from_raw(child).unwrap();
    match waitpid(Some(pid), WaitOptions::NOHANG) {
        Err(rustix::io::Errno::CHILD) => log("compact-reaped"),
        Ok(None) => {
            let status = waitpid(Some(pid), WaitOptions::empty());
            panic!("compact child still running at return: {status:?}");
        }
        other => panic!("compact child not reaped at return: {other:?}"),
    }
}

// A missing shutdown or drain must fail the fixture instead of hanging the
// parent's wait. Only emit the tail after EOF, outside the JSON reply buffer.
#[cfg(not(verus_keep_ghost))]
fn finish_failed_compact(input: &mut impl Read) -> ! {
    use std::{os::fd::AsFd, sync::mpsc, thread, time::Duration};
    thread::scope(|scope| {
        let (done, completion) = mpsc::channel();
        scope.spawn(move || {
            if let Err(mpsc::RecvTimeoutError::Timeout) =
                completion.recv_timeout(Duration::from_secs(7))
            {
                log("compact-timeout");
                std::process::exit(8);
            }
        });
        assert_eq!(input.read(&mut [0]).unwrap(), 0);
        log("compact-eof");
        // Keep the stdout lock free even when the pipe is full at timeout.
        let mut output = fs::File::from(io::stdout().as_fd().try_clone_to_owned().unwrap());
        let tail = 2 * 1024 * 1024;
        assert_eq!(
            io::copy(&mut io::repeat(b'x').take(tail), &mut output).unwrap(),
            tail
        );
        log("compact-tail-written");
        done.send(()).unwrap();
    });
    std::process::exit(9);
}

#[cfg(not(verus_keep_ghost))]
#[path = "../../../judge-ci/src/main.rs"]
mod product_cli;

#[cfg(not(verus_keep_ghost))]
fn main() -> std::process::ExitCode {
    if env::args_os().len() == 1
        || env::args_os().nth(1).as_deref() == Some("requirements-v1".as_ref())
    {
        return product_cli::main();
    }
    mock();
    std::process::ExitCode::SUCCESS
}

#[cfg(not(verus_keep_ghost))]
fn send_lease(marker: u8) {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
    use std::{io::IoSlice, mem::MaybeUninit, os::fd::AsFd};
    let file = fs::File::open(".chrono-harness/state/manifest").unwrap();
    let fds = [file.as_fd()];
    let mut bytes = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut controls = SendAncillaryBuffer::new(&mut bytes);
    assert!(controls.push(SendAncillaryMessage::ScmRights(&fds)));
    assert_eq!(
        sendmsg(
            io::stdin(),
            &[IoSlice::new(&[marker])],
            &mut controls,
            SendFlags::empty()
        )
        .unwrap(),
        1
    );
    log("lease-sent");
}

#[cfg(not(verus_keep_ghost))]
fn observe_lease(op: &str, expected: &[&str]) {
    use std::os::unix::fs::MetadataExt;
    let Some(name) = env::var_os("CHRONO_PROCESS_FDS") else {
        log(&format!("missing-lease:{op}"));
        return;
    };
    let mut numbers = name.to_str().unwrap().split(',');
    for path in expected {
        let number: u32 = numbers.next().unwrap().parse().unwrap();
        assert!(number >= 3);
        let passed = fs::File::open(format!("/dev/fd/{number}"))
            .unwrap()
            .metadata()
            .unwrap();
        let wanted = fs::metadata(path).unwrap();
        assert_eq!((passed.dev(), passed.ino()), (wanted.dev(), wanted.ino()));
    }
    assert!(numbers.next().is_none());
    log(&format!("lease:{op}"));
}

#[cfg(not(verus_keep_ghost))]
fn mock() {
    let args: Vec<_> = env::args().skip(1).collect();
    let root = env::current_dir().unwrap();
    if args == ["drive"] {
        assert_eq!(
            env::var_os("PATH").unwrap(),
            root.join(".chrono-harness/bin")
        );
        println!(
            "{}",
            json!(drive(&root, serde_json::from_reader(io::stdin()).unwrap()))
        );
        return;
    }
    let fixture = read("fixture");
    let fault = fixture["fault"].as_str().unwrap();
    let plan_exchange = matches!(
        args.get(2).map(String::as_str),
        Some(
            "scoped-operations-v1"
                | "prepare-scoped-plan-v1"
                | "check-scoped-plan-v1"
                | "retained-tool-v1"
                | "check-plan-receipts-v1"
                | "execute-plan-v1"
        )
    );
    if !plan_exchange {
        assert!(env::var_os(chrono_bulk::ENV).is_none(), "{args:?}");
    }
    let operation = match args.as_slice() {
        [carrier, program, op, dir, id, subcommand, pid]
            if carrier == "exec-with-descriptors-v1" && op == "cli-events-v1" =>
        {
            assert_eq!(fault, "cli-carrier");
            assert_eq!(env::var("CHRONO_PROCESS_FDS").unwrap(), "7,11");
            assert_eq!(
                Path::new(program),
                root.join(".chrono-harness/bin/chrono-diagnostics")
            );
            assert_eq!(Path::new(dir), root);
            assert_eq!(id, "chrono-judge-ci");
            assert!(subcommand.is_empty() && pid.parse::<u32>().unwrap() > 0);
            log("cli-carrier");
            return cli_events(fault);
        }
        [op, dir, id, subcommand, pid] if op == "cli-events-v1" => {
            assert_ne!(fault, "cli-carrier");
            assert_eq!(Path::new(dir), root);
            assert_eq!(id, "chrono-judge-ci");
            assert!(subcommand.is_empty() && pid.parse::<u32>().unwrap() > 0);
            return cli_events(fault);
        }
        [carrier, program, op, dir, id]
            if carrier == "exec-with-descriptors-v1" && op == "trace-events-v1" =>
        {
            assert_eq!(
                Path::new(program),
                root.join(".chrono-harness/bin/chrono-diagnostics")
            );
            assert_eq!(Path::new(dir), root);
            assert_eq!(id, "chrono-judge-ci");
            return trace_events(fault);
        }
        [op] if op == "git-facts-v1" => op,
        [carrier, program, op] if carrier == "exec-with-descriptors-v1" => {
            let bound = match op.as_str() {
                "execute-plan-v1" => root.join(".chrono-harness/bin/chrono-judge-projects"),
                "scoped-operations-v1"
                | "prepare-scoped-plan-v1"
                | "check-scoped-plan-v1"
                | "retained-tool-v1"
                | "check-plan-receipts-v1" => root.join(".chrono-harness/bin/chrono-judge-routes"),
                _ => root.join(".chrono-harness/bin/chrono-harness"),
            };
            assert_eq!(
                Path::new(program).canonicalize().unwrap(),
                bound.canonicalize().unwrap()
            );
            op
        }
        _ => panic!("unexpected arguments {args:?}"),
    };
    let mut input = io::stdin().lock();
    match operation.as_str() {
        "git-facts-v1" | "judge-evidence-v1" | "retained-artifacts-v1" => {
            log(operation);
            let mut checkouts = 0;
            let mut late_exit = false;
            let mut held = false;
            let mut seen = std::collections::BTreeSet::new();
            while let Some(line) = input.by_ref().lines().next() {
                let frame: Value = serde_json::from_str(&line.unwrap()).unwrap();
                let op = ["op", "operation", "mode"]
                    .iter()
                    .find_map(|key| frame[*key].as_str())
                    .unwrap();
                log(op);
                if op == "restore-scoped-process" && fixture["streams"] == true {
                    assert_eq!(operation, "retained-artifacts-v1");
                    let mut process = frame["process"].clone();
                    let mut left = frame["limit"].as_u64().unwrap();
                    for stream in ["stdout", "stderr"] {
                        let fields = process.as_object_mut().unwrap();
                        assert!(!fields.contains_key(stream));
                        assert!(!fields.contains_key(&format!("{stream}_bytes")));
                        let original = fields.remove(&format!("{stream}_original")).unwrap();
                        assert_eq!(original["path"], format!(".chrono-harness/state/{stream}"));
                        println!("{}", json!({"read_original":original}));
                        io::stdout().flush().unwrap();
                        let mut line = String::new();
                        input.read_line(&mut line).unwrap();
                        let length = serde_json::from_str::<Result<usize, String>>(&line)
                            .unwrap()
                            .unwrap();
                        left = left.checked_sub(length as u64).unwrap();
                        println!("{}", json!({"send_original":true}));
                        io::stdout().flush().unwrap();
                        let mut bytes = vec![0; length];
                        input.read_exact(&mut bytes).unwrap();
                        assert_eq!(hash(&bytes), original["sha256"]);
                        assert_eq!(
                            original["sha256"],
                            fields.get(&format!("{stream}_sha256")).unwrap().clone()
                        );
                        log(stream);
                        fields.insert(stream.into(), json!(String::from_utf8_lossy(&bytes)));
                        fields.insert(format!("{stream}_bytes"), json!(bytes));
                    }
                    log(&format!("remaining:{left}"));
                    println!("{}", json!({"Ok": process}));
                    io::stdout().flush().unwrap();
                    continue;
                }
                if op == "retain-read" && frame["path"] == ".chrono-harness/state/manifest" {
                    held = true;
                }
                if held
                    && op == "scoped-descriptors"
                    && matches!(
                        fault,
                        "lease" | "lease-both" | "lease-marker" | "lease-short"
                    )
                {
                    assert_eq!(operation, "retained-artifacts-v1");
                    assert_eq!(frame, json!({"operation":"scoped-descriptors","offset":0}));
                    println!("{}", json!({"Ok":if fault=="lease-short" {2} else {1}}));
                    io::stdout().flush().unwrap();
                    send_lease(if fault == "lease-marker" { 2 } else { 1 });
                    continue;
                }
                if op == "scoped-reference-publication" && fault == "lease" {
                    observe_lease(op, &[".chrono-harness/state/manifest"]);
                }
                if op == "checkout-excluding" {
                    checkouts += 1;
                }
                let repeated = !fixture["startup"].is_null()
                    && !seen.insert((op.to_owned(), frame.to_string()));
                let result = session(&fixture, op, &frame, checkouts, repeated);
                let refused = operation == "retained-artifacts-v1"
                    && op == "compact-process"
                    && result.is_err();
                if refused {
                    let parent = rustix::process::getppid().unwrap().as_raw_nonzero().get();
                    fs::write(
                        "compact.pid",
                        json!([parent, std::process::id()]).to_string(),
                    )
                    .unwrap();
                }
                if operation == "retained-artifacts-v1" {
                    late_exit |= matches!(
                        (op, fault),
                        ("resolve-original", "resolve-exit")
                            | ("checked-path", "read-exit" | "read-both")
                    );
                }
                println!("{}", json!(result));
                io::stdout().flush().unwrap();
                if refused {
                    finish_failed_compact(&mut input);
                }
            }
            if late_exit {
                log("storage-eof-exit-9");
                std::process::exit(9);
            }
            if operation == "git-facts-v1" && fault.starts_with("coordinates-") {
                log("coordinates-eof");
                if fault == "coordinates-trailing" {
                    println!("unexpected");
                }
            }
            if operation == "git-facts-v1"
                && matches!(fault, "reader-exit" | "coordinates-exit" | "late-errors")
            {
                std::process::exit(9);
            }
        }
        "observed-command-v1" => {
            let mut first = String::new();
            input.read_line(&mut first).unwrap();
            let header: Value = serde_json::from_str(&first).unwrap();
            let command = &header["command"];
            assert_eq!(command["timeout_seconds"], 7);
            let op = command["args"][0].as_str().unwrap();
            assert_eq!(command["args"], json!([op]));
            assert_eq!(header["expected_sha256"], hash(&[]));
            let mut business = command["env"].clone();
            let link = business
                .as_object_mut()
                .unwrap()
                .remove(chrono_bulk::ENV)
                .map(|text| {
                    chrono_bulk::Receiver::parse(
                        op,
                        text.as_str().unwrap(),
                        268_435_456,
                        268_435_456,
                    )
                    .unwrap()
                });
            if op == "endpoint-tests" && fault == "remove-path" {
                assert!(link.is_some());
                assert_eq!(business, json!({"EMPTY":""}));
            } else {
                assert_eq!(
                    command["env"]["PATH"],
                    json!(root.join(".chrono-harness/bin"))
                );
            }
            let mut bytes = Vec::new();
            input.read_to_end(&mut bytes).unwrap();
            if fault == "large-originals" {
                log(&format!("wire {op} {}", bytes.len()));
                if bytes.len() > 67_108_864 {
                    eprintln!("observed command input exceeds 64 MiB");
                    std::process::exit(2);
                }
            }
            let bytes = if let Some(receiver) = &link {
                receiver.read(bytes.as_slice()).unwrap()
            } else {
                bytes
            };
            if fault == "large-originals" {
                log(&format!("body {op} {}", bytes.len()));
                match op {
                    "impact-views-v1" => assert!(bytes.len() > 67_108_864),
                    "ci-transition-v1" => assert!((66_000_000..67_108_864).contains(&bytes.len())),
                    _ => {}
                }
            }
            let request: Value = serde_json::from_slice(&bytes).unwrap();
            log(op);
            let data = if op == "check-pairs-v1" {
                assert_eq!(
                    request["owners"],
                    if !fixture["runner_order"].is_null() {
                        json!([
                            "file:.chrono-harness/ci/bootstrap-core.json",
                            "file:src.rs",
                            "project:app"
                        ])
                    } else if !fixture["history"].is_null() {
                        json!(["file:map", "file:profile", "file:src.rs", "project:app"])
                    } else if !fixture["tree_modes"].is_null() {
                        json!(["file:projects", "file:src.rs", "project:app"])
                    } else {
                        json!(["file:src.rs", "project:app"])
                    }
                );
                Vec::new()
            } else {
                serde_json::to_vec(&observe(&fixture, op, &request)).unwrap()
            };
            let data = if let Some(receiver) = &link {
                let mut wire = Vec::new();
                receiver.write(&mut wire, &data).unwrap();
                if fault == "large-originals" {
                    log(&format!("reply {op} {} {}", data.len(), wire.len()));
                }
                wire
            } else {
                data
            };
            assert!(data.len() as u64 <= command["output_limit_bytes"].as_u64().unwrap());
            let (exit, stderr) = match (op, fault) {
                ("collected-selection-v1" | "full-operations-v1", target) if op == target => {
                    (17, b"collection refused\n".to_vec())
                }
                ("ci-transition-v1" | "global-selection" | "source-plan-v1", target)
                    if op == target =>
                {
                    (17, b"schedule refused\n".to_vec())
                }
                ("configuration-edges-v1", "configuration-error") => {
                    (7, b"edge expansion refused\n".to_vec())
                }
                ("check-pairs-v1", "pair-error") => (9, b"project ownership refused\n".to_vec()),
                _ => (0, Vec::new()),
            };
            let terminal = json!({"launcher_pid":std::process::id(),"child_pid":1,"sha256":hash(&[]),
                "exit_code":exit,"failure":null,"stdout_size":data.len(),"stderr_size":stderr.len(),
                "stdout_sha256":hash(&data),"stderr_sha256":hash(&stderr)});
            let mut stdout = io::stdout().lock();
            for (tag, frame) in [
                (b'O', data),
                (b'E', stderr),
                (b'T', serde_json::to_vec(&terminal).unwrap()),
            ] {
                if tag == b'E' && frame.is_empty() {
                    continue;
                }
                stdout.write_all(&[tag]).unwrap();
                stdout
                    .write_all(&(frame.len() as u64).to_be_bytes())
                    .unwrap();
                stdout.write_all(&frame).unwrap();
            }
        }
        op => {
            log(op);
            if matches!(fault, "lease" | "lease-both") && op == "check-scoped-plan-v1" {
                assert!(env::var_os("PATH").is_none());
                if fault == "lease-both" {
                    observe_lease(op, &["profile", ".chrono-harness/state/manifest"]);
                } else {
                    observe_lease(op, &[".chrono-harness/state/manifest"]);
                }
            }
            if fault == "inherited" && matches!(op, "execute-plan-v1" | "prepare-scoped-plan-v1") {
                assert!(env::var_os("PATH").is_none());
                assert_eq!(
                    env::var("A").ok(),
                    (op == "execute-plan-v1").then(|| "local".to_owned())
                );
                observe_lease(op, &["profile"]);
            }
            if !plan_exchange {
                let request: Value = serde_json::from_reader(input).unwrap();
                println!("{}", single(&fixture, op, &request));
            } else {
                let receiver = chrono_bulk::Receiver::from_env(op, 268_435_456, 268_435_456)
                    .unwrap()
                    .unwrap();
                let bytes = receiver.read(input).unwrap();
                let request: Value = serde_json::from_slice(&bytes).unwrap();
                let mut body = format!("{}\n", single(&fixture, op, &request)).into_bytes();
                if op == "execute-plan-v1" && fault.starts_with("terminal-") {
                    body.resize(67_108_864, b' ');
                }
                let mut wire = Vec::new();
                receiver.write(&mut wire, &body).unwrap();
                if op == "execute-plan-v1" && fault.starts_with("terminal-") {
                    assert_eq!(wire.len(), 80);
                    if fault != "terminal-valid" {
                        wire[30] ^= 1;
                    }
                }
                io::stdout().write_all(&wire).unwrap();
                if op == "execute-plan-v1" && fault == "terminal-exit" {
                    eprint!("project failure after execution");
                    std::process::exit(9);
                }
            }
        }
    }
}

#[cfg(not(verus_keep_ghost))]
fn cli_events(fault: &str) {
    log("cli-events-v1");
    match fault {
        "truncated" => {
            print!("{{");
            io::stdout().flush().unwrap();
            return;
        }
        "bad-json" => {
            println!("{{");
            return;
        }
        "denied" | "denied-closed" => {
            println!("{}", json!({"ready":false}));
            return;
        }
        "extra" => {
            println!("{}", json!({"ready":true,"extra":false}));
            return;
        }
        _ => println!("{}", json!({"ready":true})),
    }
    io::stdout().flush().unwrap();
    for line in io::stdin().lock().lines() {
        let row: Value = serde_json::from_str(&line.unwrap()).unwrap();
        if let Some(code) = row["exit_code"].as_i64() {
            log(&format!("cli-exit-{code}"));
            std::process::exit(if fault == "cli-exit" {
                7
            } else {
                i32::try_from(code).unwrap()
            });
        }
        assert!(row.get("event").is_some());
        log("cli-event");
    }
    panic!("CLI did not send its exit code");
}

#[cfg(not(verus_keep_ghost))]
fn trace_events(fault: &str) {
    log("trace-events-v1");
    if fault == "trace-ready" {
        println!("{}", json!("accepted"));
        return;
    }
    println!("{}", json!("ready"));
    io::stdout().flush().unwrap();
    let mut lines = io::stdin().lock().lines();
    let mut probe = matches!(fault, "trace-write" | "trace-closed");
    while let Some(line) = lines.next() {
        let row: Value = serde_json::from_str(&line.unwrap()).unwrap();
        if row == "finish" {
            log("trace-finished");
            println!("{}", json!({"finished":[]}));
            io::stdout().flush().unwrap();
            if fault == "trace-exit" {
                std::process::exit(9);
            }
            if matches!(fault, "trace-stderr" | "late-errors") {
                eprintln!("late diagnostic error");
            }
            return;
        }
        assert!(row.get("event").is_some());
        log("trace-event");
        if probe {
            probe = false;
            for request in [json!({"write":"trace record\n"}), json!("flush")] {
                println!("{request}");
                io::stdout().flush().unwrap();
                let ack: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
                if fault == "trace-closed" {
                    assert!(request.get("write").is_some());
                    assert_eq!(ack["error"]["native_code"], 9);
                    assert_eq!(ack["error"]["custom_source"], false);
                    log("write-refused");
                    println!("{}", json!({"finished":[ack]}));
                    io::stdout().flush().unwrap();
                    std::process::exit(2);
                }
                assert_eq!(ack, "ok");
                log(if request == "flush" {
                    "flush-ok"
                } else {
                    "write-ok"
                });
            }
        }
        println!("{}", json!("accepted"));
        io::stdout().flush().unwrap();
    }
    panic!("trace did not send finish");
}

#[cfg(not(verus_keep_ghost))]
fn session(
    f: &Value,
    op: &str,
    q: &Value,
    checkouts: usize,
    repeated: bool,
) -> Result<Value, String> {
    let base = &f["base"];
    let head = &f["head"];
    let fault = &f["fault"];
    let root = env::current_dir().unwrap();
    let config = &f["documents"]["config"];
    Ok(match op {
        "config" | "scoped" | "prepared-collection" => {
            assert_eq!(&q["base"], base);
            assert_eq!(&q["candidate"], head);
            if op == "prepared-collection" {
                assert_eq!(q["context"], "ctx");
                if fault
                    .as_str()
                    .is_some_and(|s| s.starts_with("coordinates-"))
                {
                    return Ok(json!({"config":config,"request":{}}));
                }
                let runner = root
                    .join(".chrono-harness/bin/chrono-harness")
                    .canonicalize()
                    .unwrap();
                let sha = chrono_judge_ci::verified_collection::file_counts::file_identity(&runner)
                    .unwrap()
                    .0;
                let mut header = json!({"config":config,"request":{"request_id":"full","config_path":"config","scope":q["scope"],
                    "base":{"commit":base,"root":root},"candidate":{"commit":head,"root":root},
                    "runner":{"path":runner,"sha256":sha}}});
                match fault.as_str() {
                    Some("runner-missing") => header["config"]["runner"] = Value::Null,
                    Some("runner-linked-parent") => {
                        header["config"]["runner"]["path"] = json!("linked-parent/chrono-harness")
                    }
                    Some("runner-unresolved") => {
                        header["config"]["runner"]["path"] = json!("missing-runner")
                    }
                    Some("runner-relative") => {
                        header["config"]["runner"]["path"] = json!("../runner")
                    }
                    Some("runner-moved") => header["request"]["runner"]["path"] = json!("other"),
                    Some("runner-changed") => {
                        header["request"]["runner"]["sha256"] = json!("changed")
                    }
                    _ => {}
                }
                header
            } else {
                json!({"bound":true})
            }
        }
        "verify-config" => {
            assert_eq!(&q["candidate"], head);
            Value::Null
        }
        "verify-tree" => json!("tree"),
        "tree-entries" => {
            if repeated && q["endpoint"] == "base" {
                log("base-tree-recheck");
            }
            let mut tree = json!({});
            for file in f["documents"]["map"]["files"].as_array().unwrap() {
                let name = file["path"].as_str().unwrap();
                let changed = name == "src.rs"
                    || name == ".chrono-harness/ci/bootstrap-core.json"
                    || (!f["history"].is_null() && matches!(name, "map" | "profile"));
                let side = q["endpoint"].as_str().unwrap();
                let mode = f["tree_modes"][side][name].as_str().unwrap_or("100644");
                let kind = if mode == "160000" { "commit" } else { "blob" };
                tree[name] = json!({"kind":kind,"mode":mode,
                    "oid":if changed && q["endpoint"]=="candidate" {head} else {base}});
            }
            if let Some(extra) = f["extra_tracked"][q["endpoint"].as_str().unwrap()].as_array() {
                for path in extra {
                    tree[path.as_str().unwrap()] =
                        json!({"kind":"blob","mode":"100644","oid":base});
                }
            }
            tree
        }
        "filemap-at" => {
            assert_eq!(q["path"], "map");
            assert!(matches!(q["endpoint"].as_str(), Some("base" | "candidate")));
            json!({"values":{"map":f["documents"]["map"],"projects":f["documents"]["projects"]}})
        }
        "registry-at" | "registry-snapshot" => {
            if fault == "large-originals" {
                // Use identical fixed documents on each side. Only the collection query
                // escapes JSON strings in the original map, pushing the pair over 64 MiB.
                let mut values = f["documents"].clone();
                let files = values["map"]["files"].as_array_mut().unwrap();
                let component = "abcdef0123456789".repeat(12);
                let suffix: String = (0..19).map(|i| format!("/{i}-{component}")).collect();
                for i in 0..8_809 {
                    files.push(json!({"path":format!("docs/{i}{suffix}"),"owner":"host",
                        "surface":"product","cost":"unknown","edges":[]}));
                }
                let originals: std::collections::BTreeMap<_, _> = values
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(path, document)| (path, document.to_string()))
                    .collect();
                return Ok(
                    json!({"effective_path":"config","values":values,"originals":originals}),
                );
            }
            if fault == "missing-tool-source" {
                assert_eq!(q["config"], "config");
                assert_eq!(q["endpoint"], "candidate");
                return Ok(json!({"effective_path":"missing","values":f["documents"]}));
            }
            if q["endpoint"] == "base" && !f["history"].is_null() {
                let mut values = f["documents"].clone();
                values["map"] = f["history"]["map"].clone();
                return Ok(
                    json!({"effective_path":"config","values":values,"originals":{"config":"base"}}),
                );
            }
            if !f["startup"].is_null() {
                assert_eq!(q["config"], "config");
                let side = q["endpoint"].as_str().unwrap();
                if repeated {
                    log(&format!("startup-{side}"));
                }
                let mut values = f["documents"].clone();
                if !(fault == "no-effective" && repeated) {
                    values["effective"] = config.clone();
                }
                return Ok(
                    json!({"effective_path":"effective","values":values,"originals":{"config":side}}),
                );
            }
            json!({"effective_path":"config","values":f["documents"],
            "originals":{"config":q["endpoint"]}})
        }
        "blob-bytes" => {
            if q["path"] == "src.rs" {
                let side = if &q["commit"] == base {
                    "base"
                } else {
                    assert_eq!(&q["commit"], head);
                    "candidate"
                };
                assert_eq!(f["tree_modes"][side]["src.rs"], "120000");
                log(&format!("link-{side}"));
                if fault == "link-read" {
                    return Err("link blob unavailable".into());
                }
                return Ok(f["link_bytes"][side].clone());
            }
            if &q["commit"] == base && !f["history"].is_null() {
                assert_eq!(q["path"], "profile");
                return Ok(json!(serde_json::to_vec(&f["history"]["profile"]).unwrap()));
            }
            if !f["startup"].is_null() {
                let side = if &q["commit"] == base {
                    "base"
                } else {
                    assert_eq!(&q["commit"], head);
                    "candidate"
                };
                let path = q["path"].as_str().unwrap();
                log(&format!("{side}:{path}"));
                match path {
                    "profile" if repeated && fault == "base-read" && side == "base" => {
                        return Err("historical profile unreadable".into());
                    }
                    "profile" => {}
                    "config" | "effective" => {
                        return Ok(json!(serde_json::to_vec(config).unwrap()));
                    }
                    ".chrono-harness/ci/bootstrap-core.json"
                        if side == "base" && !f["runner_order"].is_null() =>
                    {
                        let mut old = f["startup"][path].clone();
                        old["operations"].as_array_mut().unwrap().swap(1, 2);
                        return Ok(json!(serde_json::to_vec(&old).unwrap()));
                    }
                    _ => {
                        return Ok(json!(
                            serde_json::to_vec(f["startup"].get(path).unwrap()).unwrap()
                        ));
                    }
                }
            }
            assert_eq!(q["path"], "profile");
            json!(fs::read("profile").unwrap())
        }
        "checkout-excluding" => {
            json!({"head":head,"tracked":if fault=="post" && checkouts==2 {vec!["src.rs"]}else{vec![]},
            "untracked":f.get("untracked").cloned().unwrap_or_else(||json!([])),"index_flags":[]})
        }
        "observation" if checkouts == 2 && f.get("after_clean").is_some() => {
            f["after_clean"].clone()
        }
        "observation" => f["facts"].clone(),
        "validate-request" if fault == "runner-refused" || fault == "runner-linked-parent" => {
            assert_eq!(q["request"]["request_id"], "full");
            assert_eq!(q["request"]["base"]["commit"], *base);
            assert_eq!(q["request"]["candidate"]["commit"], *head);
            return Err("collection validation refused".into());
        }
        "checkout-index-issue" | "validate-request" => Value::Null,
        "required-units" | "unit-tests" => {
            assert_eq!(&q["units"], &config["execution_units"]["units"]);
            let two_units = !f["runner_order"].is_null();
            let expected = if fault == "retired-unplanned" {
                json!(["test:app", "test:x", "test:z"])
            } else if two_units {
                json!(["test:app", "test:host-bootstrap-native-tests"])
            } else {
                json!(["test:app"])
            };
            assert_eq!(q["selected"], expected);
            if op == "required-units"
                && (fault == "required-refused" || fault == "collection-lookup")
            {
                return Err("unit lookup refused".into());
            }
            if two_units {
                return Ok(if op == "required-units" {
                    json!(["ci", "runner"])
                } else {
                    match q["unit"].as_str().unwrap() {
                        "ci" => json!(["test:app"]),
                        "runner" => json!(["test:host-bootstrap-native-tests"]),
                        _ => panic!("unexpected unit"),
                    }
                });
            }
            if op == "unit-tests" {
                assert_eq!(q["unit"], "ci");
                json!(["test:app"])
            } else {
                json!(["ci"])
            }
        }
        "full-execution-units" => {
            let mut block = config["execution_units"].clone();
            match fault.as_str().unwrap() {
                "no-registration" => block = Value::Null,
                "no-report-limit" => block["collection_limits"]["report_bytes"] = Value::Null,
                "missing-provider" => block["units"] = json!({}),
                "short-report-limit" => block["collection_limits"]["report_bytes"] = json!(2),
                _ => {}
            }
            block
        }
        "scoped-reference-publication" => {
            assert_eq!(
                q["config"]["policy"]["report_publication"],
                "fixture-reference"
            );
            Value::Bool(true)
        }
        "retain-original-text" => {
            let directory = ".chrono-harness/state/preparation/";
            assert_eq!(q["directory"], directory);
            if q["prefix"] == "ci-response" {
                let text = q["text"].as_str().unwrap();
                let sha = hash(text.as_bytes());
                let path = format!("{directory}ci-response-{sha}.json");
                fs::create_dir_all(directory).unwrap();
                fs::write(&path, text).unwrap();
                return Ok(json!({"path":path,"sha256":sha}));
            }
            assert_eq!(q["prefix"], "git-facts");
            let text = q["text"].as_str().unwrap();
            assert_eq!(serde_json::from_str::<Value>(text).unwrap(), f["facts"]);
            if fault == "write" {
                return Err("Git facts write refused".into());
            }
            let sha = hash(text.as_bytes());
            let path = format!("{directory}git-facts-{sha}.json");
            fs::create_dir_all(directory).unwrap();
            fs::write(&path, text).unwrap();
            json!({"path": if fault=="misplaced" {"other"} else {&path},
                "sha256":if fault=="hash" { hash(&[]) } else {sha}})
        }
        "validate-portable-binding" => {
            let scope = &q["binding"]["result"]["scope"];
            if fault == "wrong-unit" || fault == "binding-refused" {
                assert_eq!(scope, &json!({"kind":"unit","unit":"other"}));
                assert_eq!(q["transport"], Value::Null);
                if fault == "binding-refused" {
                    return Err("portable binding refused".into());
                }
                return Ok(Value::Null);
            }
            assert_eq!(scope["kind"], "unit");
            assert!(
                scope["unit"] == "ci"
                    || (!f["runner_order"].is_null() && scope["unit"] == "runner")
            );
            assert_eq!(q["transport"], f["transport"]);
            Value::Null
        }
        "resolve-original" if !f["transport"].is_null() => {
            assert_eq!(q["transport"], f["transport"]);
            assert_eq!(q["original"]["path"], ".chrono-harness/state/ci");
            json!(".chrono-harness/state/download/ci")
        }
        "resolve-original" => {
            assert!(q["transport"].is_null());
            let path = q["original"]["path"].as_str().unwrap();
            if f["streams"] == true
                && matches!(
                    path,
                    ".chrono-harness/state/stdout" | ".chrono-harness/state/stderr"
                )
            {
                assert_eq!(hash(&fs::read(path).unwrap()), q["original"]["sha256"]);
            } else if path.starts_with(".chrono-harness/state/preparation/ci-response-") {
                assert_eq!(
                    path,
                    format!(
                        ".chrono-harness/state/preparation/ci-response-{}.json",
                        q["original"]["sha256"].as_str().unwrap()
                    )
                );
            } else if path != ".chrono-harness/state/retained-report" {
                let digest = hash(&serde_json::to_vec(&f["facts"]).unwrap());
                assert_eq!(q["original"]["sha256"], digest);
                assert_eq!(
                    q["original"]["path"],
                    format!(".chrono-harness/state/preparation/git-facts-{digest}.json")
                );
                log("resolve-git");
            }
            q["original"]["path"].clone()
        }
        "scoped-report-path" => {
            if q["scope"]["kind"] == "unit" {
                config["execution_units"]["units"][q["scope"]["unit"].as_str().unwrap()]["report_path"].clone()
            } else {
                json!(".chrono-harness/state/main")
            }
        }
        "artifact-directories" => json!([".chrono-harness/state/"]),
        "prepare-output-binding" => {
            if q["methods"][0]["operation"] == "test.host-bootstrap-native-tests" {
                assert_eq!(q["methods"].as_array().unwrap().len(), 1);
                assert_eq!(
                    q["methods"][0]["argv"],
                    json!(["test.host-bootstrap-native-tests"])
                );
            } else {
                assert_eq!(q["methods"][0]["operation"], "build");
                assert_eq!(q["methods"][1]["operation"], "check");
            }
            let expected = f.get("expected_filemap").unwrap_or(&f["documents"]["map"]);
            assert_eq!(&q["registry"], expected);
            Value::Null
        }
        "bind-operation-output" => {
            log(&format!("bind-{}", q["operation"].as_str().unwrap()));
            if !q["original"].is_null() {
                assert_eq!(q["original"]["operation"], q["operation"]);
                assert_eq!(q["original"]["stdout"], json!([]));
            }
            if fault == "source" && q["operation"] == "build" {
                return Err("bound output rejected".into());
            }
            Value::Null
        }
        "compact-process" => {
            if fault == "reply-late-fault" && q["process"]["argv"][1] == "check" {
                return Err("blocked compact refused".into());
            }
            if fault == "compact" {
                return Err("compact refused".into());
            }
            json!({"encoding":"fixture","value":q["process"]})
        }
        "expand-record" => {
            let mut receipt = q["record"].clone();
            assert_eq!(receipt["process"]["encoding"], "fixture");
            if fault == "expand" && receipt["operation"] == "build" {
                return Err("first receipt unreadable".into());
            }
            receipt["process"] = receipt["process"]["value"].take();
            receipt
        }
        "scoped-descriptors" => json!(0),
        "retain-read" => Value::Null,
        "checked-path" if matches!(fault.as_str(), Some("read-error" | "read-both")) => {
            return Err("retained path refused".into());
        }
        "checked-path"
            if fault == "missing" && q["path"].as_str().unwrap().contains("/git-facts-") =>
        {
            json!(root.join("absent"))
        }
        "checked-path" => json!(root.join(q["path"].as_str().unwrap())),
        "restore-scoped-process" if fault == "process-refused" => {
            assert!(q["limit"].as_u64().is_some());
            assert!(q["process"].is_object());
            return Err("stream recovery refused".into());
        }
        "restore-scoped-process" => q["process"].clone(),
        _ => panic!("unexpected frame {op}"),
    })
}

#[cfg(not(verus_keep_ghost))]
fn observe(f: &Value, op: &str, q: &Value) -> Value {
    let docs = &f["documents"];
    if op == "endpoint-tests" && f["fault"] == "remove-path" {
        assert_eq!(
            q,
            &json!({"config":"profile","base":f["base"],"candidate":f["head"],"scheduling":true})
        );
    }
    if matches!(op, "ci-transition-v1" | "source-plan-v1") {
        if let Some(expected) = f.get("expected_git") {
            assert_eq!(&q["git"], expected, "{op}");
        }
    }
    let selected = f
        .get("full_selection")
        .cloned()
        .unwrap_or_else(|| json!(["test:app"]));
    let endpoint =
        json!({"config":docs["config"],"filemap":docs["map"],"projects":docs["projects"]});
    let planning = json!({"previous":endpoint,"candidate":endpoint,"test_operations":{"test:app":["build","check"]}});
    match op {
        "filemap-view-v1" => {
            json!({"filemap":q["documents"]["map"],"projects":docs["projects"],"config":q["documents"]["profile"]})
        }
        "configuration-edges-v1" => {
            assert_eq!(q["effective_config"], "config");
            assert_eq!(q["filemap"], docs["map"]);
            f["expanded_edges"].clone()
        }
        "scoped-execution-v1" => {
            let mut bindings = json!({"test:app":[{"operation":"build","owner":"project:app"}]});
            if !q["filemap"]["execution_plans"]["test:alpha"].is_null() {
                for name in ["test:alpha", "test:beta", "test:gamma"] {
                    bindings[name] = bindings["test:app"].clone();
                }
            }
            bindings
        }
        "scoped-startup-v1" => {
            let mut bindings = json!({"test:app":[{"operation":"build","owner":"project:app"}]});
            if !f["runner_order"].is_null() {
                assert_eq!(
                    q["filemap"]["execution_scheduling"],
                    docs["map"]["execution_scheduling"]
                );
                bindings["test:host-bootstrap-native-tests"] = json!([{"operation":"test.host-bootstrap-native-tests","owner":"project:bootstrap"}]);
            }
            json!({"bindings":bindings,
            "startup":f["startup"]["startup_execution"]})
        }
        "check-unit-assignments-v1" => {
            if !f["runner_order"].is_null() {
                assert_eq!(
                    q["execution_units"]["units"],
                    docs["config"]["execution_units"]["units"]
                );
                assert_eq!(q["plans"], docs["map"]["execution_plans"]);
            }
            Value::Null
        }
        "closure-v1" => {
            let mut reached = if !f["runner_order"].is_null() {
                vec!["file:.chrono-harness/ci/bootstrap-core.json", "file:src.rs"]
            } else if !f["history"].is_null() {
                vec!["file:map", "file:profile", "file:src.rs"]
            } else if !f["tree_modes"].is_null() {
                // The executable bit on projects changed, even with the same OID.
                vec!["file:projects", "file:src.rs"]
            } else {
                vec!["file:src.rs"]
            };
            assert_eq!(
                q["seeds"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x["node"].as_str().unwrap())
                    .collect::<Vec<_>>(),
                reached
            );
            if f["fault"] == "affected" {
                reached.push("file:effective");
            }
            if let Some(graph) = f.get("expected_graph") {
                assert_eq!(&q["base"], graph);
                assert_eq!(&q["candidate"], graph);
            }
            if f["fault"] == "missing-closure" {
                let graph = json!([{"from":"file:src.rs","kind":"test-execution","to":"test:app"}]);
                assert_eq!(q["base"], graph);
                assert_eq!(q["candidate"], graph);
                log(if q["reachable_only"].as_bool().unwrap() {
                    "reachable-only"
                } else {
                    "full-graph"
                });
                return json!({"selected_tests":selected,"reached":reached,"edges":q["candidate"]});
            }
            json!({"selected_tests":selected,"reached":reached,"edges":q["candidate"],"closure":{"selected":selected}})
        }
        "check-documents-v1" => {
            assert_eq!(q["entry"], "config");
            if f["startup"].is_null() || f["fault"] == "wrong-admission" {
                json!("config")
            } else {
                assert_eq!(q["documents"]["effective"], docs["config"]);
                json!("effective")
            }
        }
        "ci-transition-v1" => {
            let result = if q["mode"] == "full-schedule" {
                planning
            } else if !f["history"].is_null() {
                assert_eq!(
                    q["retired"],
                    json!(["test:alpha", "test:beta", "test:gamma"])
                );
                assert_eq!(q["documents"][0]["map"], f["history"]["map"]);
                assert_eq!(q["documents"][1]["map"], docs["map"]);
                let mut rows = json!({
                    "test:alpha":{"replacement":"test:app","context":"A"},
                    "test:beta":{"replacement":null,"context":"B"},
                    "test:gamma":{"replacement":"test:app","context":"C"}});
                match f["fault"].as_str() {
                    Some("retired-short") => {
                        rows.as_object_mut().unwrap().remove("test:gamma");
                    }
                    Some("retired-swapped") => {
                        let last = rows.as_object_mut().unwrap().remove("test:gamma").unwrap();
                        rows["test:other"] = last;
                    }
                    Some("retired-unplanned") => {
                        rows["test:alpha"]["replacement"] = json!("test:z");
                        rows["test:gamma"]["replacement"] = json!("test:x");
                    }
                    _ => {}
                }
                json!({"tools":docs["config"]["tools"],"reused":{},"conversion":null,"retirements":rows})
            } else if f["fault"] == "reused-tool" {
                let path = env::current_dir().unwrap().join("compiler");
                let mut observed = process(&path, "--version", &json!({"A":"local"}));
                let text = "compiler 2.2.0\n";
                observed["stdout"] = json!(text);
                observed["stdout_bytes"] = json!(text.as_bytes());
                observed["stdout_sha256"] = json!(hash(text.as_bytes()));
                json!({"tools":docs["config"]["tools"],"reused":{"compiler":{"program":"./compiler",
                    "path":path,"basename":"compiler","sha256":hash(&[]),"version":observed}},
                    "conversion":{"source":"fixed","status":"retained"},"retirements":{}})
            } else {
                json!({"tools":docs["config"]["tools"],"reused":{},"conversion":null,"retirements":{}})
            };
            json!({"previous":f["base"],"candidate":f["head"],"git_facts":f["transition_facts"],"result":{"Ok":result}})
        }
        "source-plan-v1" => {
            assert_eq!(q["methods"], f["methods"]);
            if let Some(expected) = f.get("expected_affected") {
                assert_eq!(&q["affected"], expected);
            }
            assert_eq!(q["previous"]["commit"], f["base"]);
            assert_eq!(q["candidate"]["commit"], f["head"]);
            assert_eq!(q["operations"][1]["method"]["operation"], "check");
            if let Some(expected) = f.get("expected_filemap") {
                for side in ["previous", "candidate"] {
                    assert_eq!(&q[side]["filemap"], expected);
                }
            }
            if !f["runner_order"].is_null() {
                assert_eq!(
                    q["operations"][2]["method"]["operation"],
                    "test.host-bootstrap-native-tests"
                );
                log("source-evidence");
            }
            json!({"previous":f["base"],"candidate":f["head"],"error":null,"git_facts":f["source_facts"]})
        }
        "impact-views-v1" => {
            let migration = &q["operation"]["migration"];
            let outcome = if migration.is_null() {
                json!({"needed":["ci"]})
            } else {
                assert_eq!(migration["units"], json!(["ci"]));
                assert_eq!(
                    migration["originals"]["reports"][0]["sha256"],
                    hash(&fs::read(".chrono-harness/state/ci").unwrap())
                );
                let mut planning = planning;
                planning["previous"]["config"]["execution_units"]["units"] = json!({});
                json!({"ready":planning})
            };
            let facts = if migration.is_null() {
                &f["needed_facts"]
            } else {
                &f["ready_facts"]
            };
            json!({"request_id":"full","commits":[f["base"],f["head"]],"outcome":outcome,"git_facts":facts})
        }
        "endpoint-tests" | "collection-tests-v1"
            if matches!(
                (op, f["fault"].as_str()),
                ("endpoint-tests", Some("schedule-blocked"))
                    | ("collection-tests-v1", Some("collection-blocked"))
            ) =>
        {
            json!({"tests":selected,"retired_tests":[],"reached":[],
                "findings":[{"code":"X","level":"error","message":"blocked","delta_refs":[],"causes":[]}],
                "git_facts":{"filemap":true}})
        }
        "endpoint-tests" if f["fault"] == "schedule-no-paths" => {
            json!({"tests":selected,"retired_tests":[],"reached":["file:src.rs"],
                "findings":[],"git_facts":{"filemap":true}})
        }
        "endpoint-tests" | "collection-tests-v1" => {
            if op == "collection-tests-v1" {
                assert_eq!(q["request"]["request_id"], "full");
                assert_eq!(q["migration"]["units"], json!(["ci"]));
                assert_eq!(
                    q["migration"]["originals"]["reports"][0]["sha256"],
                    hash(&fs::read(".chrono-harness/state/ci").unwrap())
                );
            }
            let retired = if op == "collection-tests-v1" {
                json!(["test:gone"])
            } else {
                json!([])
            };
            json!({"tests":selected,"retired_tests":retired,"reached":["file:src.rs"],
            "changed_paths":["src.rs"],"findings":[],"git_facts":{"filemap":true}})
        }
        "collected-selection-v1" | "global-selection" => {
            if op == "collected-selection-v1" {
                assert_eq!(q["retired_tests"], json!(["test:gone"]));
                assert_eq!(q["request"]["request_id"], "full");
                assert_eq!(q["migration"]["units"], json!(["ci"]));
            }
            assert_eq!(q["tests"], selected);
            selected
        }
        "full-operations-v1" => {
            assert_eq!(q["selected"], selected);
            let mut ordered = f["order"].clone();
            ordered["methods"] = f["methods"].clone();
            if f["fault"] == "required-refused" || f["fault"] == "unexpected-assignment" {
                ordered["required_units"] = json!([]);
            } else if !q["execution_units"].is_null() {
                ordered["required_units"] = json!(["ci"]);
            }
            ordered
        }
        _ => panic!("unexpected observed command {op}"),
    }
}

#[cfg(not(verus_keep_ghost))]
fn process(tool: &Path, arg: &str, environment: &Value) -> Value {
    let empty = hash(&[]);
    json!({"executable":tool,"argv":[tool,arg],"cwd":env::current_dir().unwrap(),
        "environment":environment,"environment_digest":codec::digest(environment).unwrap(),
        "stdin_sha256":empty,"stdout_sha256":empty,"stderr_sha256":empty,
        "stdout_bytes":[],"stderr_bytes":[],"stderr":"","stdout":"","sha256":empty,"exit_code":0,
        "stdout_complete":true,"stderr_complete":true,"owned_work_joined":true})
}

#[cfg(not(verus_keep_ghost))]
fn single(f: &Value, op: &str, q: &Value) -> Value {
    const EVIDENCE: &str = "test:host-bootstrap-native-tests";
    const RUN: &str = "test.host-bootstrap-native-tests";
    let root = env::current_dir().unwrap();
    let tool = root.join("compiler");
    let fault = &f["fault"];
    let expected_environment = if fault == "mixed-inheritance" {
        json!({"A":"local","EMPTY":"","FIXED":"literal","Z":"last"})
    } else {
        json!({"A":"local"})
    };
    match op {
        "compiler-output-v1" => {
            assert_eq!(
                q,
                &json!({"operation":"validate-contract",
                "contract":f["methods"]["check"][0]["output_contract"]})
            );
            if fault == "contract-error" {
                eprintln!("compiler contract refused");
                std::process::exit(7);
            }
            Value::Null
        }
        "selected-host-config-v1" => f["documents"]["config"].clone(),
        "check-invocation-v1" => {
            if let Some(expected) = f.get("expected_query") {
                assert_eq!(q["mode"], "scoped-request");
                assert_eq!(q["admit_entry"], false);
                assert_eq!(&q["request"], expected);
            }
            Value::Null
        }
        "scoped-operations-v1" | "prepare-scoped-plan-v1" => {
            let selection = &q["graph"]["selected"];
            let runner = selection == &json!([EVIDENCE]);
            let mut order = if runner {
                f["runner_order"].clone()
            } else {
                f["order"].clone()
            };
            if !runner && selection != &json!(["test:app"]) {
                assert_eq!(op, "scoped-operations-v1");
                assert_eq!(selection, &json!(["test:app", EVIDENCE]));
                order["selected"][EVIDENCE] = f["runner_order"]["selected"][EVIDENCE].clone();
                order["operations"]
                    .as_array_mut()
                    .unwrap()
                    .push(f["runner_order"]["operations"][0].clone());
            }
            assert_eq!(q["graph"]["methods"], f["methods"]);
            if op == "scoped-operations-v1" {
                return order;
            }
            if let Some(declarations) = f.get("expected_declarations") {
                assert_eq!(&q["declarations"], declarations);
            }
            assert_eq!(q["environment"], expected_environment);
            if fault == "reused-tool" {
                let tools = &q["reused"];
                assert_eq!(tools.as_object().unwrap().len(), 1);
                assert_eq!(tools["compiler"]["program"], "./compiler");
                assert_eq!(tools["compiler"]["path"], json!(tool));
                assert_eq!(tools["compiler"]["sha256"], hash(&[]));
                assert_eq!(tools["compiler"]["version"]["stdout"], "compiler 2.2.0\n");
                assert_eq!(
                    tools["compiler"]["version"]["environment"],
                    expected_environment
                );
            }
            assert_eq!(q["binding"]["candidate"], f["head"]);
            assert_eq!(
                q["report_path"],
                if f["global"] == true {
                    ".chrono-harness/state/main"
                } else if runner {
                    ".chrono-harness/state/runner"
                } else {
                    ".chrono-harness/state/ci"
                }
            );
            let mut version = process(&tool, "--version", &expected_environment);
            let text = "compiler 2.2.0\n";
            version["stdout"] = json!(text);
            version["stdout_bytes"] = json!(text.as_bytes());
            version["stdout_sha256"] = json!(hash(text.as_bytes()));
            json!({"schema":"plan","identity":"fixed","binding":q["binding"],"root":root,
                "environment":q["environment"],"selected":order["selected"],"operations":order["operations"],"scheduling":q["scheduling"],
                "tools":{"compiler":{"program":"./compiler","path":tool,"basename":"compiler",
                "sha256":hash(&[]),"version":version}}})
        }
        "retained-tool-v1" => {
            assert_eq!(q["program"], "./compiler");
            assert_eq!(q["version_argv"], json!(["--version"]));
            assert_eq!(
                q["version_requirements"],
                f["documents"]["config"]["tools"][0]["version_requirements"]
            );
            assert_eq!(q["environment"], expected_environment);
            assert_eq!(q["root"], json!(root));
            assert_eq!(q["consumers"], json!(["build", "check"]));
            let version = &q["tool"]["version"];
            assert_eq!(version["argv"], json!([tool, "--version"]));
            assert_eq!(version["stdout"], "compiler 2.2.0\n");
            assert_eq!(version["sha256"], q["tool"]["sha256"]);
            match fault.as_str().unwrap() {
                "feature-error" => {
                    eprintln!("feature service refused");
                    std::process::exit(7);
                }
                "wrong-tool" => json!({"sha256":"f".repeat(64)}),
                "wrong-type" => json!({"sha256":7}),
                "extra" => json!({"sha256":q["tool"]["sha256"],"other":true}),
                _ => json!({"sha256":q["tool"]["sha256"]}),
            }
        }
        "check-scoped-plan-v1" => {
            assert_eq!(q["binding"], q["plan"]["binding"]);
            json!({"plan":if fault=="prepare" {"other"} else {"fixed"}})
        }
        "execute-plan-v1" => {
            assert_eq!(env::var("A").unwrap(), "local");
            if fault == "mixed-inheritance" {
                assert_eq!(env::var("EMPTY").as_deref(), Ok(""));
                assert_eq!(env::var("Z").as_deref(), Ok("last"));
                assert_eq!(env::var("FIXED").as_deref(), Ok("literal"));
                for name in ["MISSING", "UNLISTED"] {
                    assert!(env::var_os(name).is_none());
                }
            }
            assert_eq!(q["routes"]["timeout_seconds"], 7);
            assert_eq!(q["routes"]["output_limit_bytes"], 65536);
            assert_eq!(q["routes"]["sha256"], hash(&[]));
            let runner = q["plan"]["selected"].get(EVIDENCE).is_some();
            let test = if runner { EVIDENCE } else { "test:app" };
            let names: &[&str] = if runner { &[RUN] } else { &["build", "check"] };
            let order = if runner {
                &f["runner_order"]
            } else {
                &f["order"]
            };
            assert_eq!(q["plan"]["operations"], order["operations"]);
            let mut rows = vec![];
            let mut blocked = vec![];
            for &name in names {
                if fault == "blocked" && name == "check" {
                    blocked.push(
                        json!({"operation":name,"status":"blocked","error":"prerequisite failed"}),
                    );
                    continue;
                }
                let mut original = process(&tool, name, &expected_environment);
                let status = if fault == "blocked" {
                    "failed"
                } else {
                    "passed"
                };
                if fault == "blocked" {
                    original["exit_code"] = json!(4);
                }
                let path = format!(".chrono-harness/state/{name}");
                if f["global"] == true {
                    original["launch_original"] = json!({"path":format!("{path}/launch.json")});
                }
                let receipt = json!({"plan":if fault=="projects" {"wrong"} else {"fixed"},"operation":name,
                    "method":name,"process":original,"digest":"receipt"});
                let row = json!({"operation":name,"status":status,"receipt":receipt});
                if f["global"] == true {
                    fs::create_dir(&path).unwrap();
                    let mut saved = row.clone();
                    saved["schema"] = json!("chrono-project-operation-result/v1");
                    if fault == "retained" && name == "check" {
                        saved["receipt"]["digest"] = json!("different");
                    }
                    fs::write(format!("{path}/result.json"), saved.to_string()).unwrap();
                }
                rows.push(row);
            }
            // Isolate the test verdict from the two successful operation receipts.
            let status = if fault == "blocked" || fault == "replacement-failed" {
                "failed"
            } else {
                "passed"
            };
            let tests = if fault == "missing-test" {
                json!({})
            } else {
                json!({(test):status})
            };
            // Exercise the receiver with independent faults in both reply lists.
            match fault.as_str() {
                Some("reply-blocked") => {
                    // An ordinary gap must not mask a later invalid identity.
                    rows[0]["receipt"] = Value::Null;
                    blocked.push(json!({"operation":"build","status":"blocked"}));
                }
                Some("reply-order" | "reply-selection") => {
                    rows[0]["receipt"]["operation"] = json!("other");
                    blocked.push(json!({"operation":"unknown","status":"blocked"}));
                }
                Some("reply-ordinary" | "reply-both" | "reply-omitted") => {
                    rows[0]["receipt"] = Value::Null;
                    if fault == "reply-both" {
                        rows[1]["receipt"] = Value::Null;
                    } else if fault == "reply-omitted" {
                        rows.pop();
                    }
                }
                Some("reply-none" | "reply-tail" | "reply-late" | "reply-late-fault") => {
                    rows[0]["status"] = json!("failed");
                    rows[0]["error"] = json!("build stopped");
                    if fault == "reply-none" || fault == "reply-tail" {
                        rows[0]["receipt"] = Value::Null;
                    }
                    let mut tail = rows.pop().unwrap();
                    tail["status"] = json!("blocked");
                    tail["error"] = json!("waiting for build");
                    if fault == "reply-none" {
                        tail["receipt"] = Value::Null;
                    }
                    blocked.push(tail);
                }
                Some("reply-empty") => rows.clear(),
                _ => {}
            }
            let selected = if fault == "reply-selection" {
                json!([test, test])
            } else {
                json!([test])
            };
            let mut reply = json!({"results":{"plan":"fixed","selected":selected,"tests":tests,
                "executed":rows,"blocked":blocked,"operation_state":{"sample":"terminal"}}});
            if fault == "late-errors" {
                reply["diagnostic_error"] = json!("first project error");
                eprint!("second project error");
            }
            reply
        }
        "check-plan-receipts-v1" => {
            assert_eq!(q["plan"]["identity"], "fixed");
            if q["plan"]["selected"].get(EVIDENCE).is_some() {
                assert_eq!(q["receipts"][RUN]["operation"], RUN);
                return json!({"plan":"fixed","operations":{(RUN):null}});
            }
            assert_eq!(q["receipts"]["check"]["operation"], "check");
            if fault == "expand" {
                assert!(q["receipts"].get("build").is_none());
            } else {
                assert_eq!(q["receipts"]["build"]["operation"], "build");
            }
            json!({"plan":"fixed","operations":{
                "build":route_error(fault=="route",fault=="expand",0),
                "check":route_error(fault=="route",fault=="expand",1)}})
        }
        _ => panic!("unexpected single command {op}"),
    }
}
