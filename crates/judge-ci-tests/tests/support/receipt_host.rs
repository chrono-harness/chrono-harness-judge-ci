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
            Ok(json!(chrono_judge_ci::judge(&request)))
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

#[cfg(not(verus_keep_ghost))]
fn main() {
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
    let operation = match args.as_slice() {
        [op] if op == "git-facts-v1" => op,
        [carrier, program, op] if carrier == "exec-with-descriptors-v1" => {
            let bound = match op.as_str() {
                "execute-plan-v1" => root.join(".chrono-harness/bin/chrono-judge-projects"),
                "scoped-operations-v1"
                | "prepare-scoped-plan-v1"
                | "check-scoped-plan-v1"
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
            for line in input.lines() {
                let frame: Value = serde_json::from_str(&line.unwrap()).unwrap();
                let op = ["op", "operation", "mode"]
                    .iter()
                    .find_map(|key| frame[*key].as_str())
                    .unwrap();
                log(op);
                if op == "checkout-excluding" {
                    checkouts += 1;
                }
                let result = session(&fixture, op, &frame, checkouts);
                println!("{}", json!(result));
                io::stdout().flush().unwrap();
            }
            if operation == "git-facts-v1" && fault == "reader-exit" {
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
            assert_eq!(
                command["env"]["PATH"],
                json!(root.join(".chrono-harness/bin"))
            );
            let mut bytes = Vec::new();
            input.read_to_end(&mut bytes).unwrap();
            let request: Value = serde_json::from_slice(&bytes).unwrap();
            log(op);
            let data = if op == "check-pairs-v1" {
                assert_eq!(request["owners"], json!(["file:src.rs", "project:app"]));
                Vec::new()
            } else {
                serde_json::to_vec(&observe(&fixture, op, &request)).unwrap()
            };
            assert!(data.len() as u64 <= command["output_limit_bytes"].as_u64().unwrap());
            let terminal = json!({"launcher_pid":std::process::id(),"child_pid":1,"sha256":hash(&[]),
                "exit_code":0,"failure":null,"stdout_size":data.len(),"stderr_size":0,
                "stdout_sha256":hash(&data),"stderr_sha256":hash(&[])});
            let mut stdout = io::stdout().lock();
            for (tag, frame) in [(b'O', data), (b'T', serde_json::to_vec(&terminal).unwrap())] {
                stdout.write_all(&[tag]).unwrap();
                stdout
                    .write_all(&(frame.len() as u64).to_be_bytes())
                    .unwrap();
                stdout.write_all(&frame).unwrap();
            }
        }
        op => {
            log(op);
            let request: Value = serde_json::from_reader(input).unwrap();
            println!("{}", single(&fixture, op, &request));
        }
    }
}

#[cfg(not(verus_keep_ghost))]
fn session(f: &Value, op: &str, q: &Value, checkouts: usize) -> Result<Value, String> {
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
                let runner = root
                    .join(".chrono-harness/bin/chrono-harness")
                    .canonicalize()
                    .unwrap();
                let sha = chrono_judge_ci::verified_collection::file_counts::file_identity(&runner)
                    .unwrap()
                    .0;
                json!({"config":config,"request":{"request_id":"full","config_path":"config","scope":q["scope"],
                    "base":{"commit":base,"root":root},"candidate":{"commit":head,"root":root},
                    "runner":{"path":runner,"sha256":sha}}})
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
            let mut tree = json!({});
            for name in ["profile", "config", "projects", "map", "judges", "src.rs"] {
                tree[name] = json!({"kind":"blob","mode":"100644",
                    "oid":if name=="src.rs" && q["endpoint"]=="candidate" {head} else {base}});
            }
            tree
        }
        "registry-at" | "registry-snapshot" => {
            json!({"effective_path":"config","values":f["documents"],
            "originals":{"config":q["endpoint"]}})
        }
        "blob-bytes" => {
            assert_eq!(q["path"], "profile");
            json!(fs::read("profile").unwrap())
        }
        "checkout-excluding" => {
            json!({"head":head,"tracked":if fault=="post" && checkouts==2 {vec!["src.rs"]}else{vec![]},
            "untracked":[],"index_flags":[]})
        }
        "observation" => f["facts"].clone(),
        "checkout-index-issue" | "validate-request" => Value::Null,
        "required-units" | "unit-tests" => {
            assert_eq!(q["selected"], json!(["test:app"]));
            assert_eq!(&q["units"], &config["execution_units"]["units"]);
            if op == "unit-tests" {
                assert_eq!(q["unit"], "ci");
                json!(["test:app"])
            } else {
                json!(["ci"])
            }
        }
        "full-execution-units" => config["execution_units"].clone(),
        "scoped-reference-publication" => {
            assert_eq!(
                q["config"]["policy"]["report_publication"],
                "fixture-reference"
            );
            Value::Bool(true)
        }
        "resolve-original" => {
            assert!(q["transport"].is_null());
            assert_eq!(
                q["original"]["path"],
                ".chrono-harness/state/retained-report"
            );
            q["original"]["path"].clone()
        }
        "scoped-report-path" => {
            if q["scope"]["kind"] == "unit" {
                json!(".chrono-harness/state/ci")
            } else {
                json!(".chrono-harness/state/main")
            }
        }
        "artifact-directories" => json!([".chrono-harness/state/"]),
        "prepare-output-binding" => {
            assert_eq!(q["methods"][0]["operation"], "build");
            assert_eq!(q["methods"][1]["operation"], "check");
            assert_eq!(q["registry"], f["documents"]["map"]);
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
        "checked-path" => json!(root.join(q["path"].as_str().unwrap())),
        "restore-scoped-process" => q["process"].clone(),
        _ => panic!("unexpected frame {op}"),
    })
}

#[cfg(not(verus_keep_ghost))]
fn observe(f: &Value, op: &str, q: &Value) -> Value {
    let docs = &f["documents"];
    let selected = json!(["test:app"]);
    let endpoint =
        json!({"config":docs["config"],"filemap":docs["map"],"projects":docs["projects"]});
    let planning = json!({"previous":endpoint,"candidate":endpoint,"test_operations":{"test:app":["build","check"]}});
    match op {
        "filemap-view-v1" => {
            json!({"filemap":docs["map"],"projects":docs["projects"],"config":q["documents"]["profile"]})
        }
        "scoped-execution-v1" => json!({"test:app":[{"operation":"build","owner":"project:app"}]}),
        "check-unit-assignments-v1" => Value::Null,
        "closure-v1" => {
            assert_eq!(q["seeds"][0]["node"], "file:src.rs");
            json!({"selected_tests":selected,"reached":["file:src.rs"],"edges":q["candidate"],"closure":{"selected":selected}})
        }
        "check-documents-v1" => json!("config"),
        "ci-transition-v1" => {
            let result = if q["mode"] == "full-schedule" {
                planning
            } else {
                json!({"tools":docs["config"]["tools"],"reused":{},"conversion":null,"retirements":{}})
            };
            json!({"previous":f["base"],"candidate":f["head"],"git_facts":null,"result":{"Ok":result}})
        }
        "source-plan-v1" => {
            assert_eq!(q["previous"]["commit"], f["base"]);
            assert_eq!(q["candidate"]["commit"], f["head"]);
            assert_eq!(q["operations"][1]["method"]["operation"], "check");
            json!({"previous":f["base"],"candidate":f["head"],"error":null,"git_facts":null})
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
                json!({"ready":planning})
            };
            json!({"request_id":"full","commits":[f["base"],f["head"]],"outcome":outcome})
        }
        "endpoint-tests" | "collection-tests-v1" => {
            json!({"tests":selected,"retired_tests":[],"reached":["file:src.rs"],
            "changed_paths":["src.rs"],"findings":[],"git_facts":{"filemap":true}})
        }
        "collected-selection-v1" | "global-selection" => {
            assert_eq!(q["tests"], selected);
            selected
        }
        "full-operations-v1" => {
            let mut ordered = f["order"].clone();
            ordered["methods"] = f["methods"].clone();
            if !q["execution_units"].is_null() {
                ordered["required_units"] = json!(["ci"]);
            }
            ordered
        }
        _ => panic!("unexpected observed command {op}"),
    }
}

#[cfg(not(verus_keep_ghost))]
fn process(tool: &Path, arg: &str) -> Value {
    let empty = hash(&[]);
    let environment = json!({"A":"local"});
    json!({"executable":tool,"argv":[tool,arg],"cwd":env::current_dir().unwrap(),
        "environment":environment,"environment_digest":codec::digest(&environment).unwrap(),
        "stdin_sha256":empty,"stdout_sha256":empty,"stderr_sha256":empty,
        "stdout_bytes":[],"stderr_bytes":[],"stderr":"","stdout":"","sha256":empty,"exit_code":0,
        "stdout_complete":true,"stderr_complete":true,"owned_work_joined":true})
}

#[cfg(not(verus_keep_ghost))]
fn single(f: &Value, op: &str, q: &Value) -> Value {
    let root = env::current_dir().unwrap();
    let tool = root.join("compiler");
    let fault = &f["fault"];
    match op {
        "selected-host-config-v1" => f["documents"]["config"].clone(),
        "check-invocation-v1" => Value::Null,
        "scoped-operations-v1" | "prepare-scoped-plan-v1" => {
            assert_eq!(q["graph"]["selected"], json!(["test:app"]));
            assert_eq!(q["graph"]["methods"], f["methods"]);
            if op == "scoped-operations-v1" {
                return f["order"].clone();
            }
            assert_eq!(q["environment"], json!({"A":"local"}));
            assert_eq!(q["binding"]["candidate"], f["head"]);
            assert_eq!(
                q["report_path"],
                if f["global"] == true {
                    ".chrono-harness/state/main"
                } else {
                    ".chrono-harness/state/ci"
                }
            );
            json!({"schema":"plan","identity":"fixed","binding":q["binding"],"root":root,
                "environment":q["environment"],"selected":f["order"]["selected"],"operations":f["order"]["operations"],
                "tools":{"compiler":{"program":"./compiler","path":tool,"basename":"compiler",
                "sha256":hash(&[]),"version":process(&tool,"--version")}}})
        }
        "check-scoped-plan-v1" => {
            assert_eq!(q["binding"], q["plan"]["binding"]);
            json!({"plan":if fault=="prepare" {"other"} else {"fixed"}})
        }
        "execute-plan-v1" => {
            assert_eq!(env::var("A").unwrap(), "local");
            assert_eq!(q["routes"]["timeout_seconds"], 7);
            assert_eq!(q["routes"]["output_limit_bytes"], 65536);
            assert_eq!(q["routes"]["sha256"], hash(&[]));
            assert_eq!(q["plan"]["operations"], f["order"]["operations"]);
            let mut rows = vec![];
            let mut blocked = vec![];
            for name in ["build", "check"] {
                if fault == "blocked" && name == "check" {
                    blocked.push(
                        json!({"operation":name,"status":"blocked","error":"prerequisite failed"}),
                    );
                    continue;
                }
                let mut original = process(&tool, name);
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
            json!({"results":{"plan":"fixed","selected":["test:app"],"tests":{"test:app":if fault=="blocked" {"failed"}else{"passed"}},
                "executed":rows,"blocked":blocked,"operation_state":{"sample":"terminal"}}})
        }
        "check-plan-receipts-v1" => {
            assert_eq!(q["plan"]["identity"], "fixed");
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
