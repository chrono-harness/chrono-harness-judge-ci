//! Verify the runner response protocol consumed by CI.
#![allow(unexpected_cfgs)]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
verus! {
/// A later failure retains the first receipt and checks only through the failing row.
pub fn publication_stops_with_the_original_prefix() {
    use super::policy::judge_request::{publish_rows, published_prefix};
    let rows = vec![1u8, 2u8, 3u8];
    let mut results = Vec::new();
    let mut receipts = Vec::new();
    let inspect = |r: &u8| -> (v: u8) ensures v == *r, { *r };
    let store = |r: &u8| -> (v: Option<Result<u8,String>>)
        ensures if *r == 2 { v matches Some(Err(_)) } else { v == Some(Ok(*r)) },
    { if *r == 2 { Some(Err("changed".to_string())) } else { Some(Ok(*r)) } };
    let result = publish_rows(rows.as_slice(), &mut results, &mut receipts, inspect, store);
    reveal_with_fuel(published_prefix, 5);
    assert(result is Err);
    assert(results@ =~= seq![1u8,2u8]);
    assert(receipts@ =~= seq![1u8]);
}
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn ci_rows_preserve_the_runner_protocol_in_both_directions() {
    use chrono_judge_ci::verified_collection::result_types::Status;
    for (wire, expected, operation_exit, judge_exit) in [
        ("passed", Status::Passed, Some(0), 0),
        ("failed", Status::Failed, Some(-7), 1),
        ("not-required", Status::NotRequired, None, 0),
        ("blocked", Status::Blocked, Some(-7), 1),
    ] {
        let raw = serde_json::json!({
            "protocol":"chrono-ci-judge/v2", "request_id":"unit-fixture", "status":wire,
            "results":[{"id":"build", "status":wire, "cause":"原始错误\0é", "exit_code":operation_exit}],
            "evidence":{"unit":"build"}
        });
        let mut report = chrono_judge_ci::unit_response(&raw, "unit-fixture", judge_exit).unwrap();
        assert!(chrono_judge_ci::unit_response(&raw, "another-unit", judge_exit).is_err());
        assert!(chrono_judge_ci::unit_response(&raw, "unit-fixture", 1 - judge_exit).is_err());
        let row = report.results.pop().unwrap();
        assert!(row.status == expected);
        assert_eq!(row.cause, "原始错误\0é");
        assert_eq!(row.exit_code, operation_exit);
        report.results.push(row);
        assert_eq!(serde_json::to_value(report).unwrap(), raw);
    }
}

#[cfg(not(verus_keep_ghost))]
mod publication {
    use chrono_judge_ci::{codec, wire::Request};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        io::Write,
        path::PathBuf,
        process::{Command, Stdio},
    };

    const HOST: &str = env!("CARGO_BIN_EXE_receipt-host");
    const UNIT: &str = ".chrono-harness/state/ci";
    const MANIFEST: &str = ".chrono-harness/state/manifest";
    const ORIGINAL: &str = ".chrono-harness/state/retained-report";

    fn hash(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    struct Fixture {
        root: PathBuf,
        data: Value,
        request: Value,
    }
    impl Fixture {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("judge-ci-replay-{}-{name}", std::process::id()));
            fs::create_dir(&root).unwrap();
            let bin = root.join(".chrono-harness/bin");
            fs::create_dir_all(&bin).unwrap();
            fs::create_dir(root.join(".chrono-harness/state")).unwrap();
            std::os::unix::fs::symlink(HOST, bin.join("chrono-harness")).unwrap();
            // Only the Rust double runs. Other tools are identity inputs, never programs.
            let mut tools =
                vec![json!({"id":"compiler","program":"./compiler","version_argv":["--version"]})];
            for role in ["registration", "projects", "filemap", "routes"] {
                let id = format!("chrono-judge-{role}");
                fs::write(bin.join(&id), []).unwrap();
                tools.push(json!({"id":id,"program":id}));
            }
            let units = json!({"ci":{"tests":["test:app"],"report_path":UNIT}});
            let config = json!({"schema_version":5,"registries":{"filemap":"map","projects":"projects","judges":"judges"},
                "tools":tools,"runner":{"path":".chrono-harness/bin/chrono-harness"},
                "protocol":{"timeout_seconds":7,"stdout_limit_bytes":65536},
                "execution_units":{"units":units,"collection_limits":{"report_bytes":1048576}},
                "environment":{"inputs":[],"inherit":[],"values":{"A":"local"}},
                "artifacts":[{"path":".chrono-harness/state/"}]});
            let profile = json!({"schema":"chrono-ci-check/v3","judge":{"program":"tools/judge","timeout_seconds":7,"output_limit_bytes":65536},
                "report_path":".chrono-harness/state/main","policy":{
                    "projects":"projects","filemap":"map","registration_config":"config",
                    "facts_config":".chrono-harness/config.json","units":units,"shared_operations":{},
                    "artifacts":[".chrono-harness/state/"],"required_inputs":[],
                    "operation_timeout_seconds":7,"operation_output_limit_bytes":65536,
                    "global_execution_evidence":"retained-results/v1"}});
            let raw = serde_json::to_vec(&profile).unwrap();
            fs::write(root.join("profile"), &raw).unwrap();
            let plans = json!({"test:app":{"operations":["build","check"],"timeout_seconds":4,"output_limit_bytes":512}});
            let mut files = vec![];
            for path in ["profile", "config", "projects", "map", "judges", "src.rs"] {
                let edges = if path == "src.rs" {
                    json!([{"kind":"test-execution","to":"test:app"}])
                } else {
                    json!([])
                };
                files.push(json!({"path":path,"owner":"app","surface":"product","cost":"unknown","edges":edges}));
            }
            let filemap = json!({"schema_version":2,"files":files,"project_edges":[],"execution_plans":plans});
            let mut actions = json!({});
            let mut methods = json!({});
            let mut operations = vec![];
            for name in ["build", "check"] {
                actions[name] = json!({"operation":name,"tool":"compiler","argv":[name]});
                let mut method = actions[name].clone();
                method["owner"] = json!("project:app");
                methods[name] = json!([method]);
                operations.push(
                    json!({"method":method,"timeout_seconds":4,"output_limit_bytes":512,
                    "predecessors":if name=="build"{vec![]}else{vec!["build"]}}),
                );
            }
            let projects = json!({"schema_version":2,"owners":["app"],"projects":[{"id":"app","actions":actions}],"scripts":[]});
            let base = "a".repeat(40);
            let head = "b".repeat(40);
            let data = json!({"documents":{"config":config,"map":filemap,"projects":projects,"judges":{"judges":[]}},
                "order":{"selected":plans,"operations":operations},"methods":methods,"base":base,"head":head,
                "facts":{"processes":["reader"],"environment":{"inherited":{}}},"fault":""});
            let request = json!({"protocol":"chrono-ci-judge/v2","scope":{"kind":"unit","unit":"ci"},"request_id":"sample",
                "host_root":root,"config_path":"profile","config_sha256":hash(&raw),"base":base,"candidate":head,"initial":false});
            Self {
                root,
                data,
                request,
            }
        }

        fn run(&self, input: Value, fault: &str) -> (Value, Vec<String>) {
            let mut fixture = self.data.clone();
            fixture["fault"] = json!(fault);
            fixture["global"] = json!(input["request"]["protocol"] == "chrono-ci-judge/v1");
            fs::write(self.root.join("fixture"), fixture.to_string()).unwrap();
            fs::write(self.root.join("calls"), []).unwrap();
            let mut child = Command::new(HOST)
                .arg("drive")
                .current_dir(&self.root)
                .env_clear()
                .env("PATH", self.root.join(".chrono-harness/bin"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.to_string().as_bytes())
                .unwrap();
            let output = child.wait_with_output().unwrap();
            let calls = fs::read_to_string(self.root.join("calls")).unwrap();
            assert!(
                output.status.success() && output.stderr.is_empty(),
                "{calls}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert!(reply.get("Ok").is_some(), "{calls}\n{reply}");
            (
                reply["Ok"].clone(),
                calls.lines().map(str::to_owned).collect(),
            )
        }

        fn judge(&self, request: &Value, fault: &str) -> (Value, Vec<String>) {
            self.run(json!({"entry":"judge","request":request}), fault)
        }

        fn collect(&self, response: &Value, fault: &str) -> (Value, Vec<String>) {
            // The transport double keeps the actual response and exact typed request bytes.
            let typed: Request = serde_json::from_value(self.request.clone()).unwrap();
            let stdout = serde_json::to_vec(response).unwrap();
            let exe = self.root.join("tools/judge");
            let mut report = json!({"schema":"chrono-check-report/v1","request":typed,"response":response,
                "runner":{"sha256":"b".repeat(64)},"judge":{"argv":[exe],"cwd":self.root,"executable":exe,
                "environment":{},"environment_digest":codec::digest(&json!({})).unwrap(),"sha256":"c".repeat(64),
                "stdin_sha256":hash(&serde_json::to_vec(&typed).unwrap()),"stdout_bytes":stdout,"stdout_sha256":hash(&stdout),
                "stdout":String::from_utf8(stdout.clone()).unwrap(),"stderr_bytes":[],"stderr_sha256":hash(&[]),
                "stderr":"","exit_code":if response["status"]=="passed" {0}else{1}}});
            if self.data["reference"] == true {
                report["schema"] = json!("chrono-check-report/v2");
                report["retained_report"] = json!(ORIGINAL);
                if fault != "ambiguous" {
                    report.as_object_mut().unwrap().remove("response");
                }
                let mut saved = serde_json::to_vec(&report).unwrap();
                report = json!({"schema":"chrono-check-reference/v1",
                    "original":{"path":ORIGINAL,"sha256":hash(&saved)}});
                if fault == "drift" {
                    saved.push(b' ');
                }
                fs::write(self.root.join(ORIGINAL), saved).unwrap();
            }
            let bytes = serde_json::to_vec(&report).unwrap();
            fs::write(self.root.join(UNIT), &bytes).unwrap();
            let manifest = json!({"schema":"chrono-ci-collection/v1","reports":[{
                "unit":"ci","path":UNIT,"runner_sha256":"b".repeat(64),"judge_sha256":"c".repeat(64),"sha256":hash(&bytes)}]});
            fs::write(self.root.join(MANIFEST), manifest.to_string()).unwrap();
            let mut request = self.request.clone();
            request["scope"] = json!({"kind":"collect","manifest":MANIFEST});
            let (result, calls) = self.judge(&request, fault);
            assert!(!calls.iter().any(|x| x == "execute-plan-v1"), "{calls:?}");
            assert_eq!(result["evidence"]["executed"], json!([]));
            (result, calls)
        }

        fn finish(self) {
            // Only remove the unique test-owned tree once its children and assertions finished.
            fs::remove_dir_all(self.root).unwrap();
        }
    }

    fn count(calls: &[String], name: &str) -> usize {
        calls.iter().filter(|x| *x == name).count()
    }

    #[test]
    fn compact_receipts_replay_in_order_without_executing_the_project_again() {
        let f = Fixture::new("compact");
        let (unit, calls) = f.judge(&f.request, "");
        assert_eq!(unit["status"], "passed", "{calls:?}\n{unit}");
        assert_eq!(count(&calls, "compact-process"), 2);
        assert_eq!(count(&calls, "checkout-excluding"), 2);
        assert_eq!(unit["evidence"]["operation_state"]["sample"], "terminal");
        assert_eq!(unit["evidence"]["operations"], json!(["build", "check"]));
        assert_eq!(
            unit["evidence"]["executed"][1]["receipt"]["process"]["encoding"],
            "fixture"
        );
        let (aggregate, calls) = f.collect(&unit, "");
        assert_eq!(aggregate["status"], "passed", "{calls:?}\n{aggregate}");
        assert_eq!(aggregate["evidence"]["reports"][0]["status"], "verified");
        assert_eq!(count(&calls, "expand-record"), 2);
        assert_eq!(count(&calls, "scoped-reference-publication"), 0);
        assert_eq!(count(&calls, "check-plan-receipts-v1"), 1);
        let bound: Vec<_> = calls
            .iter()
            .filter(|s| s.starts_with("bind-"))
            .map(String::as_str)
            .collect();
        assert_eq!(
            bound,
            [
                "bind-operation-output",
                "bind-build",
                "bind-operation-output",
                "bind-check"
            ]
        );

        for (fault, expected) in [
            ("route", "original rejected"),
            ("expand", "first receipt unreadable"),
        ] {
            let (rejected, calls) = f.collect(&unit, fault);
            assert_eq!(rejected["status"], "failed");
            assert!(
                rejected["results"].to_string().contains(expected),
                "{rejected}"
            );
            assert_eq!(
                rejected["evidence"]["collection_failure"]["rejected_report"]["unit"],
                "ci"
            );
            assert_eq!(count(&calls, "expand-record"), 2);
            assert_eq!(count(&calls, "check-plan-receipts-v1"), 1);
            assert_eq!(count(&calls, "bind-operation-output"), 0);
        }
        for (defect, expected) in [
            ("root", "unit plan binding mismatch"),
            ("env", "unit environment differs"),
        ] {
            let mut invalid = unit.clone();
            let plan = &mut invalid["evidence"]["plan"];
            plan["environment"]["A"] = json!("drift");
            if defect == "root" {
                plan["root"] = json!("/elsewhere");
            }
            let (rejected, calls) = f.collect(&invalid, "");
            assert_eq!(rejected["status"], "failed");
            assert!(
                rejected["results"].to_string().contains(expected),
                "{rejected}"
            );
            assert_eq!(count(&calls, "scoped-operations-v1"), 1);
            assert_eq!(count(&calls, "expand-record"), 0);
        }
        f.finish();
    }

    #[test]
    fn referenced_report_replays_stdout_only_after_checking_original_bytes() {
        let mut f = Fixture::new("reference");
        let path = f.root.join("profile");
        let mut profile: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        // The runner owns the meaning of the policy token.
        profile["policy"]["report_publication"] = json!("fixture-reference");
        let raw = serde_json::to_vec(&profile).unwrap();
        fs::write(path, &raw).unwrap();
        f.request["config_sha256"] = json!(hash(&raw));
        f.data["reference"] = json!(true);
        let (unit, _) = f.judge(&f.request, "");
        assert_eq!(unit["status"], "passed", "{unit}");
        let (aggregate, calls) = f.collect(&unit, "");
        assert_eq!(aggregate["status"], "passed", "{aggregate}");
        assert_eq!(
            aggregate["evidence"]["retained_originals"],
            json!([ORIGINAL])
        );
        assert_eq!(aggregate["evidence"]["reports"][0]["status"], "verified");
        assert!(calls.iter().any(|op| op == "scoped-reference-publication"));
        assert_eq!(count(&calls, "restore-scoped-process"), 1);
        assert_eq!(count(&calls, "expand-record"), 2);
        for (fault, message) in [
            ("drift", "original report digest mismatch"),
            (
                "ambiguous",
                "retained-stream report cannot contain a separate response",
            ),
        ] {
            let (rejected, calls) = f.collect(&unit, fault);
            assert_eq!(rejected["status"], "failed");
            assert!(
                rejected["results"].to_string().contains(message),
                "{rejected}"
            );
            assert_eq!(count(&calls, "restore-scoped-process"), 0);
            assert_eq!(count(&calls, "expand-record"), 0);
        }
        f.finish();
    }

    #[test]
    fn missing_git_reader_stops_global_admission_before_any_command_runs() {
        let f = Fixture::new("missing-reader");
        fs::remove_file(f.root.join(".chrono-harness/bin/chrono-harness")).unwrap();
        let mut request = f.request.clone();
        request["protocol"] = json!("chrono-ci-judge/v1");
        request.as_object_mut().unwrap().remove("scope");
        let (result, calls) = f.judge(&request, "");
        assert!(calls.is_empty(), "{calls:?}");
        assert_eq!(result["status"], "failed");
        assert_eq!(result["results"][0]["id"], "ci.inventory");
        assert!(
            result["results"][0]["cause"]
                .as_str()
                .unwrap()
                .starts_with("start git-facts-v1:"),
            "{result}"
        );
        assert_eq!(result["evidence"]["executed"], json!([]));
        f.finish();
    }

    #[test]
    fn preparation_project_and_publication_failures_stop_before_later_effects() {
        let f = Fixture::new("failed");
        for (fault, expected, projects, binds) in [
            (
                "prepare",
                "E_PLAN_IDENTITY: routes returned a different plan",
                0,
                0,
            ),
            (
                "projects",
                "E_PLAN_BINDING: unexpected operation or receipt build",
                1,
                0,
            ),
            ("compact", "compact refused", 1, 1),
        ] {
            let (result, calls) = f.judge(&f.request, fault);
            assert_eq!(result["status"], "failed");
            assert!(
                result["results"].to_string().contains(expected),
                "{calls:?}\n{result}"
            );
            assert_eq!(count(&calls, "execute-plan-v1"), projects);
            assert_eq!(count(&calls, "bind-operation-output"), binds);
            assert_eq!(result["evidence"]["executed"], json!([]));
        }
        let (blocked, calls) = f.judge(&f.request, "blocked");
        assert_eq!(blocked["status"], "failed", "{blocked}");
        assert_eq!(blocked["results"][1]["exit_code"], 4);
        assert_eq!(blocked["results"][2]["status"], "blocked");
        assert_eq!(count(&calls, "compact-process"), 1);
        assert_eq!(blocked["evidence"]["executed"].as_array().unwrap().len(), 1);
        let (rejected, calls) = f.collect(&blocked, "");
        assert_eq!(rejected["status"], "failed", "{rejected}");
        assert_eq!(
            rejected["evidence"]["reports"][0]["status"],
            "failed-original-retained"
        );
        assert_eq!(count(&calls, "expand-record"), 0);
        for (fault, expected) in [
            ("source", "bound output rejected"),
            ("post", "dirty tracked candidate inputs"),
            ("reader-exit", "E_GIT_FACTS"),
        ] {
            let (result, _) = f.judge(&f.request, fault);
            assert_eq!(result["status"], "failed", "{result}");
            assert!(result.to_string().contains(expected), "{result}");
            if fault == "reader-exit" {
                let error = &result["evidence"]["diagnostic_errors"][0]["error"];
                assert_eq!(error["code"], "E_GIT_FACTS");
                assert_eq!(
                    error["message"],
                    "chrono-harness git-facts-v1 exit status: 9"
                );
            }
            assert_eq!(result["evidence"]["executed"].as_array().unwrap().len(), 2);
        }
        f.finish();
    }

    #[test]
    fn retained_publication_reads_the_saved_receipt_and_rejects_late_drift() {
        for fault in ["", "retained"] {
            let f = Fixture::new(&format!("saved-{fault}"));
            let mut req = f.request.clone();
            req["protocol"] = json!("chrono-ci-judge/v1");
            req.as_object_mut().unwrap().remove("scope");
            let (result, calls) = f.judge(&req, fault);
            assert_eq!(count(&calls, "compact-process"), 0);
            assert_eq!(count(&calls, "restore-scoped-process"), 2, "{result}");
            if fault.is_empty() {
                assert_eq!(result["status"], "passed", "{result}");
                assert_eq!(
                    result["evidence"]["execution_evidence_schema"],
                    "chrono-ci-executions/retained-results-v1"
                );
                for (i, name) in ["build", "check"].into_iter().enumerate() {
                    let path = format!(".chrono-harness/state/{name}/result.json");
                    let raw = fs::read(f.root.join(&path)).unwrap();
                    assert_eq!(
                        result["evidence"]["executed"][i],
                        json!({"operation":name,"result_original":{"path":path,"length":raw.len(),"sha256":hash(&raw)}})
                    );
                }
            } else {
                assert_eq!(result["status"], "failed", "{result}");
                assert!(
                    result["results"]
                        .to_string()
                        .contains("retained receipt differs from operation check")
                );
                assert_eq!(result["evidence"]["executed"], json!([]));
            }
            f.finish();
        }
    }

    #[test]
    fn requirements_bind_both_endpoints_and_request_only_the_migration_original() {
        let f = Fixture::new("requirements");
        let raw = b"selected migration bytes";
        fs::write(f.root.join(UNIT), raw).unwrap();
        let scope = json!({"kind":"collect","manifest":MANIFEST});
        for operation in [
            "schedule",
            "collect",
            "full-schedule",
            "full-collect",
            "prepared",
        ] {
            let mut request = json!({"base":f.data["base"],"candidate":f.data["head"],"profile":"profile","operation":operation});
            match operation {
                "schedule" | "collect" => {
                    request["initial"] = json!(false);
                    if operation == "collect" {
                        request["manifest"] = json!(MANIFEST);
                    }
                }
                "full-collect" => {
                    request["scope"] = scope.clone();
                    request["context"] = json!("ctx");
                }
                "prepared" => {
                    request = json!({"schema":"prepared","request_sha256":"digest","source":"check","profile":"profile",
                        "base":f.data["base"],"candidate":f.data["head"],"scope":scope,
                        "initial":false,"evidence":{},"originals":[],"context":{"path":"ctx","raw":[],"sha256":"a","semantic_digest":"b"}});
                }
                _ => {}
            }
            let entry = if operation == "prepared" {
                "prepared"
            } else {
                "query"
            };
            let (reply,calls)=f.run(json!({"entry":entry,"request":request,"migration":{"schema":"chrono-full-collection/v1",
                "reports":[{"unit":"ci","path":UNIT,"sha256":hash(raw)}]}}),"");
            assert_eq!(
                reply["global_selected"],
                json!(["test:app"]),
                "{operation} {reply}"
            );
            assert_eq!(reply["required_units"], json!(["ci"]));
            assert_eq!(reply["git_facts"]["processes"], json!(["reader"]));
            assert_eq!(count(&calls, "git-facts-v1"), 1);
            assert_eq!(count(&calls, "execute-plan-v1"), 0);
            assert_eq!(count(&calls, "source-plan-v1"), 1);
            if matches!(operation, "full-collect" | "prepared") {
                assert_eq!(count(&calls, "impact-views-v1"), 2);
                assert_eq!(
                    count(&calls, "provide-originals"),
                    usize::from(operation == "prepared")
                );
                assert_eq!(
                    count(&calls, "retain-read"),
                    usize::from(operation == "full-collect")
                );
            } else if operation == "collect" {
                assert_eq!(count(&calls, "checkout-excluding"), 2);
            } else {
                assert_eq!(reply["changed_paths"], json!(["src.rs"]));
                assert_eq!(count(&calls, "checkout-excluding"), 0);
            }
        }
        f.finish();
    }
}
