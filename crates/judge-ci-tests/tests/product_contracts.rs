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
    const EVIDENCE: &str = "test:host-bootstrap-native-tests";
    const RUN: &str = "test.host-bootstrap-native-tests";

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

        fn policy(&mut self, key: &str, value: Value) {
            let path = self.root.join("profile");
            let mut profile: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            profile["policy"][key] = value;
            let raw = serde_json::to_vec(&profile).unwrap();
            fs::write(path, &raw).unwrap();
            self.request["config_sha256"] = json!(hash(&raw));
        }

        fn adopt_startup(&mut self) {
            let mut startup: Value =
                serde_json::from_str(include_str!("fixtures/startup.json")).unwrap();
            let settings = &startup[".chrono-harness/git/macos-27.json"];
            let mut config = self.data["documents"]["config"].clone();
            config["tools"]
                .as_array_mut()
                .unwrap()
                .extend(settings["tools"].as_array().unwrap().iter().cloned());
            config["canonical_check"] = settings["canonical_check"].clone();
            config["execution_units"]["units"]["runner"] =
                json!({"tests":[EVIDENCE],"report_path":".chrono-harness/state/runner"});
            self.policy("units", config["execution_units"]["units"].clone());
            self.policy(
                "causal_consumption",
                startup[".chrono-harness/ci/check.json"]["policy"]["causal_consumption"].clone(),
            );
            self.data["documents"]["config"] = config;
            startup[".chrono-harness/ci/bootstrap-unit.json"]["projects"] = json!("projects");
            // The closure reaches project:app only. Startup evidence must be
            // selected by the changed core document, not by a shared owner.
            startup["startup_execution"]["methods"]["Ok"][RUN][0] =
                json!({"owner":"project:bootstrap","tool":"compiler","argv":[RUN]});
            startup["startup_execution"]["owners"]["Ok"][EVIDENCE] = json!(["project:bootstrap"]);
            let mut method = json!({"operation":RUN,"tool":"compiler","argv":[RUN]});
            let projects = &mut self.data["documents"]["projects"];
            projects["owners"]
                .as_array_mut()
                .unwrap()
                .push(json!("bootstrap"));
            projects["projects"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id":"bootstrap","actions":{(RUN):method}}));
            method["owner"] = json!("project:bootstrap");
            self.data["methods"][RUN] = json!([method]);
            let plan = json!({"operations":[RUN],"timeout_seconds":4,"output_limit_bytes":512});
            self.data["runner_order"] = json!({"selected":{(EVIDENCE):plan},
                "operations":[{"method":method,"timeout_seconds":4,"output_limit_bytes":512,"predecessors":[]}]});
            let map = &mut self.data["documents"]["map"];
            map["execution_plans"][EVIDENCE] = plan;
            let registry = &startup[".chrono-harness/FILEMAP.json"];
            for path in registry["files"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row["path"].as_str().unwrap())
                .chain(["effective"])
            {
                map["files"].as_array_mut().unwrap().push(json!({"path":path,"owner":"app","surface":"product","cost":"unknown","edges":[]}));
            }
            let mut scheduling = registry["execution_scheduling"].clone();
            scheduling["max_running"] = json!(2);
            scheduling["resources"] = json!([]);
            for claim in scheduling["claims"].as_object_mut().unwrap().values_mut() {
                claim["resources"] = json!([]);
            }
            map["execution_scheduling"] = scheduling;
            self.data["startup"] = startup;
        }

        fn launch(
            &self,
            args: &[&str],
            input: &[u8],
            global: bool,
            fault: &str,
        ) -> (std::process::Output, Vec<String>) {
            self.launch_with(args, input, global, fault, None)
        }

        fn launch_with(
            &self,
            args: &[&str],
            input: &[u8],
            global: bool,
            fault: &str,
            exchange: Option<&chrono_bulk::Exchange>,
        ) -> (std::process::Output, Vec<String>) {
            let mut fixture = self.data.clone();
            fixture["fault"] = json!(fault);
            fixture["global"] = json!(global);
            fs::write(self.root.join("fixture"), fixture.to_string()).unwrap();
            fs::write(self.root.join("calls"), []).unwrap();
            let mut command = Command::new(HOST);
            command
                .args(args)
                .current_dir(&self.root)
                .env_clear()
                .env("PATH", self.root.join(".chrono-harness/bin"));
            if let Some(link) = exchange {
                let mut env = std::collections::BTreeMap::new();
                link.configure(&mut env);
                command.envs(env);
            }
            if fault == "cli-carrier" {
                command.env("CHRONO_PROCESS_FDS", "7,11");
            }
            if fault == "local-inherited" {
                command.env("A", "local").env("UNLISTED", "unused");
            }
            if fault == "mixed-inheritance" {
                command
                    .env("A", "local")
                    .env("EMPTY", "")
                    .env("Z", "last")
                    .env("UNLISTED", "unused");
            }
            if matches!(fault, "inherited" | "lease-both") {
                use std::os::{fd::AsRawFd, unix::process::CommandExt};
                let file = fs::File::open(self.root.join("profile")).unwrap();
                command.env("CHRONO_PROCESS_FDS", file.as_raw_fd().to_string());
                // SAFETY: the child only invokes fcntl on the captured file before exec.
                unsafe {
                    command.pre_exec(move || {
                        rustix::io::fcntl_setfd(&file, rustix::io::FdFlags::empty())
                            .map_err(std::io::Error::from)
                    });
                }
            }
            let stderr = if matches!(fault, "trace-closed" | "denied-closed") {
                // A read-only descriptor gives the actual Unix stderr writer EBADF.
                Stdio::from(fs::File::open(self.root.join("profile")).unwrap())
            } else {
                Stdio::piped()
            };
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(stderr)
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(input).unwrap();
            let output = child.wait_with_output().unwrap();
            let calls = fs::read_to_string(self.root.join("calls")).unwrap();
            (output, calls.lines().map(str::to_owned).collect())
        }

        fn cli(&self, fault: &str, code: i32) -> (std::process::Output, Vec<String>) {
            let typed: Request = serde_json::from_value(self.request.clone()).unwrap();
            let (output, calls) =
                self.launch(&[], &serde_json::to_vec(&typed).unwrap(), false, fault);
            assert_eq!(
                output.status.code(),
                Some(code),
                "{fault} {calls:?} {output:?}"
            );
            if code != 2 {
                assert!(output.stderr.is_empty(), "{output:?}");
                assert_eq!(output.stdout.last(), Some(&b'\n'));
            }
            (output, calls)
        }

        fn run(&self, input: Value, fault: &str) -> (Value, Vec<String>) {
            let (output, calls) = self.launch(
                &["drive"],
                input.to_string().as_bytes(),
                input["request"]["protocol"] == "chrono-ci-judge/v1",
                fault,
            );
            assert!(
                output.status.success() && output.stderr.is_empty(),
                "{calls:?}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert!(reply.get("Ok").is_some(), "{calls:?}\n{reply}");
            (reply["Ok"].clone(), calls)
        }

        fn judge(&self, request: &Value, fault: &str) -> (Value, Vec<String>) {
            self.run(json!({"entry":"judge","request":request}), fault)
        }

        fn collect(&self, response: &Value, fault: &str) -> (Value, Vec<String>) {
            self.collect_bytes(response, &serde_json::to_vec(response).unwrap(), fault)
        }

        fn collect_bytes(
            &self,
            response: &Value,
            stdout: &[u8],
            fault: &str,
        ) -> (Value, Vec<String>) {
            self.aggregate(vec![self.save_report(response, stdout, fault)], fault)
        }

        fn save_report(&self, response: &Value, stdout: &[u8], fault: &str) -> Value {
            // The transport double keeps the actual response and exact typed request bytes.
            let typed: Request = serde_json::from_value(self.request.clone()).unwrap();
            let exe = self.root.join("tools/judge");
            let mut report = json!({"schema":"chrono-check-report/v1","request":typed,"response":response,
                "runner":{"sha256":"b".repeat(64)},"judge":{"argv":[exe],"cwd":self.root,"executable":exe,
                "environment":{},"environment_digest":codec::digest(&json!({})).unwrap(),"sha256":"c".repeat(64),
                "stdin_sha256":hash(&serde_json::to_vec(&typed).unwrap()),"stdout_bytes":stdout,"stdout_sha256":hash(stdout),
                "stdout":std::str::from_utf8(stdout).unwrap(),"stderr_bytes":[],"stderr_sha256":hash(&[]),
                "stderr":"","exit_code":if response["status"]=="passed" {0}else{1}}});
            if self.data["reference"] == true {
                report["schema"] = json!("chrono-check-report/v2");
                report["retained_report"] = json!(ORIGINAL);
                if self.data["streams"] == true {
                    for (stream, bytes) in [("stdout", stdout), ("stderr", b"trace\n".as_slice())] {
                        let path = format!(".chrono-harness/state/{stream}");
                        fs::write(self.root.join(&path), bytes).unwrap();
                        let process = report["judge"].as_object_mut().unwrap();
                        process.remove(stream).unwrap();
                        process.remove(&format!("{stream}_bytes")).unwrap();
                        process.insert(format!("{stream}_sha256"), json!(hash(bytes)));
                        process.insert(
                            format!("{stream}_original"),
                            json!({"path":path,"sha256":hash(bytes)}),
                        );
                    }
                }
                if fault != "ambiguous" {
                    report.as_object_mut().unwrap().remove("response");
                }
                match fault {
                    "stored-path" => report["retained_report"] = json!("unexpected"),
                    "stored-schema" => report["schema"] = json!("chrono-check-report/v1"),
                    "stored-failure" => report["transport_failure"] = json!("unavailable"),
                    _ => {}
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
            let unit = self.request["scope"]["unit"].as_str().unwrap();
            let path =
                self.data["documents"]["config"]["execution_units"]["units"][unit]["report_path"]
                    .as_str()
                    .unwrap();
            fs::write(self.root.join(path), &bytes).unwrap();
            json!({"unit":unit,"path":path,"runner_sha256":"b".repeat(64),"judge_sha256":"c".repeat(64),"sha256":hash(&bytes)})
        }

        fn aggregate(&self, reports: Vec<Value>, fault: &str) -> (Value, Vec<String>) {
            let manifest = json!({"schema":"chrono-ci-collection/v1","reports":reports});
            fs::write(self.root.join(MANIFEST), manifest.to_string()).unwrap();
            let mut request = self.request.clone();
            request.as_object_mut().unwrap().remove("observations");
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

    const LATE: &str = "retained-artifacts-v1 exited exit status: 9";

    fn transferred_report(f: &mut Fixture) -> Vec<u8> {
        f.request["observations"] = json!({"preparation":{"request":{},
            "result":{"schema":"prepared","request_sha256":"digest","source":"check","profile":"profile",
            "base":f.data["base"],"candidate":f.data["head"],"scope":f.request["scope"],
            "initial":false,"evidence":{},"originals":[]}}});
        let (out, _) = f.cli("", 0);
        let report = f.save_report(
            &serde_json::from_slice(&out.stdout).unwrap(),
            &out.stdout,
            "",
        );
        fs::create_dir(f.root.join(".chrono-harness/state/download")).unwrap();
        fs::rename(
            f.root.join(UNIT),
            f.root.join(".chrono-harness/state/download/ci"),
        )
        .unwrap();
        f.data["transport"] = json!({"source_directory":".chrono-harness/state/",
            "directory":".chrono-harness/state/download/"});
        serde_json::to_vec(&json!({"operation":"unit-originals","profile":"profile",
            "profile_sha256":f.request["config_sha256"],"unit":"ci","transport":f.data["transport"],
            "report":{"path":UNIT,"sha256":report["sha256"]}}))
        .unwrap()
    }

    #[test]
    fn transported_report_requires_both_independent_sessions_to_finish() {
        let mut f = Fixture::new("transfer-close");
        let input = transferred_report(&mut f);
        let (ok, calls) = f.launch(&["requirements-v1"], &input, false, "");
        assert_eq!(ok.status.code(), Some(0), "{ok:?} {calls:?}");
        assert!(ok.stderr.is_empty());
        let receipt: Value = serde_json::from_slice(&ok.stdout).unwrap();
        assert_eq!(
            receipt,
            json!({"unit":"ci","report_sha256":hash(&fs::read(f.root.join(".chrono-harness/state/download/ci")).unwrap())})
        );
        let mut observations = vec![];
        for fault in ["resolve-exit", "read-exit"] {
            let (out, calls) = f.launch(&["requirements-v1"], &input, false, fault);
            assert_eq!(count(&calls, "storage-eof-exit-9"), 1, "{calls:?}");
            observations.push((out, calls));
        }
        for (i, (out, calls)) in observations.iter().enumerate() {
            assert_eq!(out.status.code(), Some(2), "{observations:?}");
            assert!(out.stdout.is_empty());
            assert_eq!(
                String::from_utf8_lossy(&out.stderr),
                format!("E_REQUIREMENTS: {LATE}\n")
            );
            assert_eq!(count(calls, "retain-read"), i);
            assert_eq!(count(calls, "validate-portable-binding"), 0);
        }
        f.finish();
    }

    #[test]
    fn original_read_error_precedes_a_late_session_failure() {
        let mut f = Fixture::new("read-close");
        let input = transferred_report(&mut f);
        for fault in ["read-error", "read-both"] {
            let (out, calls) = f.launch(&["requirements-v1"], &input, false, fault);
            assert_eq!(out.status.code(), Some(2), "{out:?} {calls:?}");
            assert!(out.stdout.is_empty());
            let both = fault == "read-both";
            let suffix = if both {
                format!("; closing retained originals: {LATE}")
            } else {
                String::new()
            };
            assert_eq!(count(&calls, "storage-eof-exit-9"), usize::from(both));
            assert_eq!(
                String::from_utf8_lossy(&out.stderr),
                format!("E_REQUIREMENTS: retained path refused{suffix}\n")
            );
        }
        f.finish();
    }

    #[test]
    fn global_retained_read_rejects_a_failed_storage_child() {
        let f = Fixture::new("global-close");
        let mut req = f.request.clone();
        req["protocol"] = json!("chrono-ci-judge/v1");
        req.as_object_mut().unwrap().remove("scope");
        let (reply, calls) = f.judge(&req, "read-exit");
        assert_eq!(reply["status"], "failed", "{calls:?} {}", reply["status"]);
        assert_eq!(reply["results"][0]["cause"], LATE);
        assert_eq!(reply["evidence"]["executed"], json!([]));
        assert_eq!(count(&calls, "storage-eof-exit-9"), 1);
        assert_eq!(count(&calls, "restore-scoped-process"), 0);
        f.finish();
    }

    #[test]
    fn shared_collection_reports_close_only_after_the_last_read() {
        let f = Fixture::new("shared-close");
        let (unit, _) = f.judge(&f.request, "");
        let (reply, calls) = f.collect(&unit, "read-exit");
        assert_eq!(reply["status"], "failed", "{calls:?}");
        assert_eq!(reply["results"][0]["cause"], LATE);
        assert_eq!(count(&calls, "storage-eof-exit-9"), 1);
        assert_eq!(count(&calls, "checked-path"), 2);
        assert_eq!(count(&calls, "check-plan-receipts-v1"), 1);
        f.finish();
    }

    #[test]
    fn unselected_bindings_follow_executed_rows_in_binding_order() {
        let mut f = Fixture::new("outside");
        let mut units = f.data["documents"]["config"]["execution_units"]["units"].clone();
        for name in ["test:gamma", "test:alpha", "test:beta"] {
            let plans = &mut f.data["documents"]["map"]["execution_plans"];
            plans[name] = plans["test:app"].clone();
            units["ci"]["tests"]
                .as_array_mut()
                .unwrap()
                .push(json!(name));
        }
        f.data["documents"]["config"]["execution_units"]["units"] = units.clone();
        f.policy("units", units);
        let (unit, calls) = f.judge(&f.request, "");
        assert_eq!(unit["status"], "passed", "{calls:?} {unit}");
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        let e = &unit["evidence"];
        assert_eq!(e["mode"], "delta");
        assert_eq!(e["selected"], json!(["test:app"]));
        assert_eq!(e["operations"], json!(["build", "check"]));
        assert_eq!(e["execution_evidence_schema"], "chrono-ci-executions/v2");
        assert_eq!(
            e["not_required"],
            json!(["test:alpha", "test:beta", "test:gamma"])
        );
        let rows = unit["results"].as_array().unwrap();
        assert_eq!(rows.len(), 6);
        assert_eq!(rows[0]["id"], "ci.inventory");
        for (row, name) in rows[3..]
            .iter()
            .zip(["test:alpha", "test:beta", "test:gamma"])
        {
            assert_eq!(
                row,
                &json!({"id":name,"status":"not-required","cause":"outside explicit DELTA execution closure","exit_code":null})
            );
        }
        let (aggregate, calls) = f.collect(&unit, "");
        assert_eq!(aggregate["status"], "passed", "{calls:?} {aggregate}");
        assert_eq!(count(&calls, "expand-record"), 2);
        f.finish();
    }

    #[test]
    fn retired_tests_append_only_selected_replacement_failures_in_order() {
        let mut f = Fixture::new("retired");
        let mut map = f.data["documents"]["map"].clone();
        let mut profile: Value =
            serde_json::from_slice(&fs::read(f.root.join("profile")).unwrap()).unwrap();
        for name in ["test:alpha", "test:beta", "test:gamma"] {
            map["execution_plans"][name] = map["execution_plans"]["test:app"].clone();
            profile["policy"]["units"]["ci"]["tests"]
                .as_array_mut()
                .unwrap()
                .push(json!(name));
        }
        f.data["history"] = json!({"map":map,"profile":profile});
        let (unit, calls) = f.judge(&f.request, "");
        assert_eq!(unit["status"], "passed", "{calls:?} {unit}");
        assert_eq!(
            unit["evidence"]["removed"],
            json!({"test:alpha":"test:app","test:beta":null,"test:gamma":"test:app"})
        );
        assert_eq!(
            unit["evidence"]["retirement_context"],
            json!({"test:alpha":"A","test:beta":"B","test:gamma":"C"})
        );
        assert_eq!(unit["evidence"]["selected"], json!(["test:app"]));
        assert_eq!(unit["results"].as_array().unwrap().len(), 3);
        let (success, calls) = f.collect(&unit, "");
        assert_eq!(success["status"], "passed", "{success} {calls:?}");
        assert_eq!(count(&calls, "expand-record"), 2);
        assert_eq!(
            success["evidence"]["retirement_context"],
            unit["evidence"]["retirement_context"]
        );
        for fault in ["retired-short", "retired-swapped", "retired-unplanned"] {
            let (local, unit_calls) = f.judge(&f.request, fault);
            let (aggregate, collect_calls) = f.collect(&unit, fault);
            for (reply, calls) in [(&local, &unit_calls), (&aggregate, &collect_calls)] {
                assert_eq!(reply["status"], "failed", "{fault} {calls:?} {reply}");
                assert_eq!(count(calls, "ci-transition-v1"), 1);
                for op in [
                    "source-plan-v1",
                    "prepare-scoped-plan-v1",
                    "execute-plan-v1",
                    "check-plan-receipts-v1",
                    "expand-record",
                ] {
                    assert_eq!(count(calls, op), 0, "{fault} {calls:?}");
                }
                if fault != "retired-unplanned" {
                    assert_eq!(
                        reply["results"][0]["cause"],
                        "E_PLAN_BINDING: registration returned different retired tests"
                    );
                }
            }
            if fault == "retired-unplanned" {
                let e = &local["evidence"];
                assert_eq!(e["mode"], "delta");
                assert_eq!(e["execution_evidence_schema"], "chrono-ci-executions/v2");
                assert_eq!(e["operations"], json!([]));
                assert_eq!(e["executed"], json!([]));
                assert_eq!(e.get("plan"), Some(&Value::Null));
                assert_eq!(e.get("operation_state"), Some(&Value::Null));
                assert_eq!(
                    local["results"],
                    json!([
                        {"id":"ci.inventory","status":"passed","cause":"fixed candidate and registered endpoint inventory validated","exit_code":null},
                        {"id":"ci.blocked.1","status":"blocked","cause":"affected binding removed: test:x","exit_code":null},
                        {"id":"ci.blocked.2","status":"blocked","cause":"affected binding removed: test:z","exit_code":null}
                    ])
                );
                assert_eq!(
                    local["evidence"]["blocked"],
                    json!([
                        "affected binding removed: test:x",
                        "affected binding removed: test:z"
                    ])
                );
                assert_eq!(
                    aggregate["results"][0]["cause"],
                    r#"blocked global obligations: ["affected binding removed: test:x", "affected binding removed: test:z"]"#
                );
            }
        }

        let (failed, calls) = f.judge(&f.request, "replacement-failed");
        assert_eq!(failed["status"], "failed", "{calls:?} {failed}");
        let rows = failed["results"].as_array().unwrap();
        assert_eq!(rows.len(), 5, "{failed}");
        assert_eq!(&rows[..3], unit["results"].as_array().unwrap());
        for (row, old) in rows[3..].iter().zip(["test:alpha", "test:gamma"]) {
            assert_eq!(
                row,
                &json!({"id":format!("replacement:{old}"),"status":"failed",
                "cause":"required replacement did not execute successfully","exit_code":null})
            );
        }
        let (denied, calls) = f.collect(&failed, "");
        assert_eq!(denied["status"], "failed");
        assert_eq!(
            denied["evidence"]["reports"][0]["status"],
            "failed-original-retained"
        );
        assert!(
            denied["results"][1]["cause"]
                .as_str()
                .unwrap()
                .starts_with("replacement:test:alpha | ")
        );
        assert_eq!(count(&calls, "expand-record"), 0);
        let (missing, calls) = f.judge(&f.request, "missing-test");
        assert_eq!(missing["status"], "failed");
        assert!(
            missing["results"]
                .to_string()
                .contains("projects returned a different plan or test selection"),
            "{missing}"
        );
        assert_eq!(count(&calls, "compact-process"), 0);
        f.finish();
    }

    #[test]
    fn unit_lookup_refusal_after_execution_publishes_only_the_inventory_failure() {
        let mut f = Fixture::new("refuse-unit-publication");
        f.adopt_startup();
        f.request["scope"]["unit"] = json!("runner");
        let (out, calls) = f.cli("required-refused", 1);
        let response: Value = serde_json::from_slice(&out.stdout).unwrap();
        let events: Vec<_> = calls
            .iter()
            .map(String::as_str)
            .filter(|op| matches!(*op, "execute-plan-v1" | "required-units"))
            .collect();
        assert_eq!(events, ["execute-plan-v1", "required-units"], "{calls:?}");
        assert_eq!(response["status"], "failed");
        assert_eq!(response["results"][0]["id"], "ci.inventory");
        assert_eq!(response["results"][0]["cause"], "unit lookup refused");
        let evidence = &response["evidence"];
        for key in ["selected", "executed"] {
            assert_eq!(evidence[key], json!([]));
        }
        for key in [
            "acceptance",
            "global_selected",
            "operation_state",
            "required_units",
            "assigned_elsewhere",
        ] {
            assert!(evidence.get(key).is_none(), "{key} leaked in {evidence}");
        }
        f.finish();
    }

    #[test]
    fn affected_startup_reaches_both_units_and_collection_replays_their_originals() {
        let mut f = Fixture::new("affected-startup");
        f.adopt_startup();
        let mut reports = vec![];
        for (unit, own, other, operations) in [
            ("ci", "test:app", EVIDENCE, json!(["build", "check"])),
            ("runner", EVIDENCE, "test:app", json!([RUN])),
        ] {
            f.request["scope"]["unit"] = json!(unit);
            let (out, calls) = f.cli("", 0);
            let response: Value = serde_json::from_slice(&out.stdout).unwrap();
            let e = &response["evidence"];
            assert_eq!(response["status"], "passed");
            assert_eq!(
                e["selection_explanation"]["causal_consumption"],
                json!({"checked":["runner-startup"],"historical":[],"required_tests":[EVIDENCE]})
            );
            assert_eq!(e["global_selected"], json!(["test:app", EVIDENCE]));
            assert_eq!(e["required_units"], json!(["ci", "runner"]));
            assert_eq!(e["selected"], json!([own]));
            assert_eq!(e["assigned_elsewhere"], json!([other]));
            assert_eq!(e["operations"], operations);
            for side in ["base", "candidate"] {
                assert_eq!(
                    count(
                        &calls,
                        &format!("{side}:.chrono-harness/ci/bootstrap-core.json")
                    ),
                    1
                );
            }
            assert_eq!(count(&calls, "source-evidence"), 1);
            assert_eq!(count(&calls, "execute-plan-v1"), 1);
            reports.push(f.save_report(&response, &out.stdout, ""));
        }
        let (result, calls) = f.aggregate(reports.clone(), "");
        assert_eq!(result["status"], "passed", "{calls:?} {result}");
        let e = &result["evidence"];
        assert_eq!(
            e["collection_limits"],
            json!({"manifest_bytes":67108864,"report_bytes":67108864})
        );
        assert_eq!(e["reports"].as_array().unwrap().len(), 2);
        for (i, original) in reports.iter().enumerate() {
            let row = &e["reports"][i];
            assert_eq!(row["status"], "verified");
            assert_eq!(row["unit"], original["unit"]);
            assert_eq!(row["sha256"], original["sha256"]);
        }
        assert_eq!(count(&calls, "source-evidence"), 1);
        assert_eq!(count(&calls, "expand-record"), 3);
        assert_eq!(count(&calls, "check-plan-receipts-v1"), 2);
        reports[1]["sha256"] = json!(hash(&[]));
        let (rejected, calls) = f.aggregate(reports.clone(), "");
        assert_eq!(rejected["status"], "failed");
        assert!(
            rejected["results"]
                .to_string()
                .contains("unit report digest mismatch: runner")
        );
        let failure = &rejected["evidence"]["collection_failure"];
        assert_eq!(failure["reports"], json!([e["reports"][0]]));
        assert_eq!(failure["unverified_units"], json!(["runner"]));
        assert_eq!(failure["rejected_report"]["unit"], "runner");
        assert_eq!(count(&calls, "expand-record"), 2);
        for (fault, id, cause) in [
            ("read-exit", "ci.retained-originals", LATE),
            (
                "post",
                "ci.post-snapshot",
                "dirty tracked candidate inputs/index",
            ),
        ] {
            let (reply, calls) = f.aggregate(reports.clone(), fault);
            assert_eq!(reply["status"], "failed", "{reply} {calls:?}");
            assert_eq!(count(&calls, "expand-record"), 2);
            assert_eq!(
                count(&calls, "storage-eof-exit-9"),
                usize::from(fault == "read-exit")
            );
            assert_eq!(
                reply["evidence"]["required_units"],
                json!(["ci", "runner"]),
                "{reply} {calls:?}"
            );
            assert_eq!(&reply["evidence"]["collection_failure"], failure);
            let rows = reply["results"].as_array().unwrap();
            let original = rejected["results"].as_array().unwrap();
            assert_eq!(rows.len(), original.len() + 1);
            assert_eq!(&rows[..original.len()], original);
            assert_eq!(
                rows.last().unwrap(),
                &json!({"id":id,"status":"failed","cause":cause,"exit_code":null})
            );
        }
        let policy =
            f.data["startup"][".chrono-harness/ci/check.json"]["policy"]["causal_consumption"]
                .clone();
        let mut shared = policy.clone();
        let mut first = shared["shared_startup"][0].clone();
        first["id"] = json!("also-runner");
        shared["shared_startup"].as_array_mut().unwrap().push(first);
        f.policy("causal_consumption", shared);
        let (verified, calls) = f.judge(&f.request, "");
        assert_eq!(verified["status"], "passed", "{verified}");
        let evidence = &verified["evidence"];
        assert_eq!(
            evidence["selection_explanation"]["causal_consumption"],
            json!({"checked":["also-runner","runner-startup"],"historical":[],"required_tests":[EVIDENCE]})
        );
        assert_eq!(evidence["selected"], json!([EVIDENCE]));
        assert_eq!(evidence["operations"], json!([RUN]));
        assert_eq!(count(&calls, "source-evidence"), 1);
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        f.policy("causal_consumption", policy);
        let startup = ".chrono-harness/ci/bootstrap-shared.json";
        f.data["startup"][startup]["profiles"]["core"]["build"] = json!(false);
        let (failed, calls) = f.judge(&f.request, "");
        assert_eq!(failed["status"], "failed");
        assert!(
            failed["results"]
                .to_string()
                .contains("unit startup invocation/profile mismatch"),
            "{failed}"
        );
        assert_eq!(count(&calls, "source-plan-v1"), 0);
        assert_eq!(count(&calls, "execute-plan-v1"), 0);
        f.data["startup"][startup]["profiles"]["core"]["build"] = json!(true);
        for (tests, expected) in [
            (json!([]), "missing current unit check"),
            (
                json!([EVIDENCE, "test:gone", null]),
                "dangling check test test:gone",
            ),
            (
                json!([EVIDENCE, null, "test:gone"]),
                "expected nonempty string",
            ),
        ] {
            f.data["startup"][".chrono-harness/ci/check.json"]["policy"]["units"]["runner"]["tests"] =
                tests;
            let (failed, calls) = f.judge(&f.request, "");
            assert_eq!(failed["status"], "failed");
            assert!(failed["results"].to_string().contains(expected), "{failed}");
            assert_eq!(count(&calls, "source-plan-v1"), 0);
            assert_eq!(count(&calls, "execute-plan-v1"), 0);
        }
        f.finish();
    }

    #[test]
    fn unit_checks_stop_at_the_first_bad_declaration_before_prefix_conflicts() {
        let mut f = Fixture::new("units");
        for (id, path, expected) in [
            ("x bad", "outside", "invalid CI unit ID"),
            ("x", "outside", "must reside in .chrono-harness/state/"),
            ("x", UNIT, "CI unit report collision"),
            (
                "x",
                ".chrono-harness/state/separate",
                "CI report paths overlap",
            ),
        ] {
            f.policy(
                "units",
                json!({"a":{"tests":["test:a"],"report_path":UNIT},
                "b":{"tests":["test:b"],"report_path":format!("{UNIT}/nested")},
                (id):{"tests":["test:x"],"report_path":path}}),
            );
            let (failed, calls) = f.judge(&f.request, "");
            assert_eq!(failed["status"], "failed");
            assert!(
                failed["results"].to_string().contains(expected),
                "{calls:?} {failed}"
            );
            assert_eq!(count(&calls, "tree-entries"), 0);
            assert_eq!(count(&calls, "execute-plan-v1"), 0);
        }
        f.finish();
    }

    #[test]
    fn partition_and_order_refusals_precede_version_and_receipt_replay() {
        let f = Fixture::new("partition-order");
        let (unit, calls) = f.judge(&f.request, "");
        assert_eq!(unit["status"], "passed", "{calls:?} {unit}");
        let mut changed = unit.clone();
        changed["evidence"]["global_selected"] = json!([]);
        changed["evidence"]["plan"]["operations"] = json!([]);
        changed["evidence"]["plan"]["tools"]["compiler"]["version"]["exit_code"] = json!(9);
        for (expected, plan_checks) in [
            (
                "unit obligation partition differs from current global plan",
                0,
            ),
            (
                "unit execution plan differs from registered operations/order/bounds",
                1,
            ),
            ("unit tool version probe exited 9", 1),
        ] {
            let (denied, calls) = f.collect(&changed, "");
            assert_eq!(denied["status"], "failed", "{calls:?} {denied}");
            assert!(denied["results"].to_string().contains(expected), "{denied}");
            let failure = &denied["evidence"]["collection_failure"];
            assert_eq!(failure["reports"], json!([]));
            assert_eq!(failure["rejected_report"]["unit"], "ci");
            assert_eq!(failure["unverified_units"], json!(["ci"]));
            assert_eq!(count(&calls, "check-scoped-plan-v1"), plan_checks);
            assert_eq!(count(&calls, "scoped-operations-v1"), 1 + plan_checks);
            assert_eq!(count(&calls, "expand-record"), 0);
            assert_eq!(count(&calls, "check-plan-receipts-v1"), 0);
            if plan_checks == 0 {
                changed["evidence"]["global_selected"] =
                    unit["evidence"]["global_selected"].clone();
            } else {
                changed["evidence"]["plan"]["operations"] =
                    unit["evidence"]["plan"]["operations"].clone();
            }
        }

        // A failed original retains its first failed row without entering that pipeline.
        let (mut failed, _) = f.judge(&f.request, "blocked");
        failed["evidence"]["global_selected"] = json!([]);
        failed["evidence"]["plan"] = Value::Null;
        let (denied, calls) = f.collect(&failed, "");
        assert_eq!(denied["status"], "failed", "{calls:?} {denied}");
        assert_eq!(
            denied["evidence"]["reports"][0]["status"],
            "failed-original-retained"
        );
        assert_eq!(denied["results"][1]["exit_code"], 1);
        assert!(
            denied["results"][1]["cause"]
                .as_str()
                .unwrap()
                .starts_with("build | ")
        );
        for op in [
            "unit-tests",
            "check-scoped-plan-v1",
            "expand-record",
            "check-plan-receipts-v1",
        ] {
            assert_eq!(count(&calls, op), 0, "{calls:?}");
        }
        f.finish();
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
        assert_eq!(count(&calls, "retained-tool-v1"), 0);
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
    fn producer_identity_precedes_plan_replay_for_retained_reports() {
        let f = Fixture::new("producer-order");
        let (unit, _) = f.judge(&f.request, "");
        assert_eq!(unit["status"], "passed", "{unit}");
        let mut locator = f.save_report(&unit, &serde_json::to_vec(&unit).unwrap(), "");
        let path = f.root.join(UNIT);
        let mut report: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let producer = &mut report["judge"];
        producer["environment_representation"] = json!("sha256");
        producer["unit_environment_digest"] = json!(
            codec::digest(&json!([
                producer["environment_digest"],
                producer["environment"],
                null
            ]))
            .unwrap()
        );
        // The profile names tools/judge explicitly, so a candidate list
        // conflicts with the command even when the commitment still agrees.
        for (fault, expected) in [
            ("", ""),
            ("explicit", "unit judge command differs from profile"),
            ("argv", "unit judge command differs from profile"),
            ("stream", "unit original process bytes or identity mismatch"),
            ("label", "unit environment representation must be a string"),
        ] {
            let mut input = report.clone();
            let judge = &mut input["judge"];
            if fault == "explicit" {
                judge["program_candidates_sha256"] = Value::Null;
            }
            if matches!(fault, "argv" | "stream" | "label") {
                judge["argv"].as_array_mut().unwrap().push(json!("extra"));
            }
            if matches!(fault, "stream" | "label") {
                judge["stdout"] = json!("different");
            }
            if fault == "label" {
                judge["environment_representation"] = json!(false);
            }
            let bytes = serde_json::to_vec(&input).unwrap();
            fs::write(&path, &bytes).unwrap();
            locator["sha256"] = json!(hash(&bytes));
            let (result, calls) = f.aggregate(vec![locator.clone()], "");
            if fault.is_empty() {
                assert_eq!(result["status"], "passed", "{calls:?} {result}");
                assert_eq!(count(&calls, "check-plan-receipts-v1"), 1);
            } else {
                assert_eq!(result["status"], "failed", "{fault} {result}");
                assert!(
                    result["results"].to_string().contains(expected),
                    "{fault} {result}"
                );
                assert_eq!(count(&calls, "check-scoped-plan-v1"), 0);
                assert_eq!(count(&calls, "expand-record"), 0);
            }
        }
        f.finish();
    }

    #[test]
    fn collection_checks_environment_then_all_tools_in_key_order_before_receipts() {
        let mut f = Fixture::new("tool-order");
        let (mut unit, _) = f.judge(&f.request, "");
        assert_eq!(unit["status"], "passed", "{unit}");
        // build consumes compiler first. The second operation uses a
        // separately registered alias that sorts before compiler.
        let mut alias = f.data["documents"]["config"]["tools"][0].clone();
        alias["id"] = json!("analyzer");
        f.data["documents"]["config"]["tools"]
            .as_array_mut()
            .unwrap()
            .push(alias);
        f.data["documents"]["projects"]["projects"][0]["actions"]["check"]["tool"] =
            json!("analyzer");
        f.data["methods"]["check"][0]["tool"] = json!("analyzer");
        f.data["order"]["operations"][1]["method"]["tool"] = json!("analyzer");
        let plan = &mut unit["evidence"]["plan"];
        plan["operations"] = f.data["order"]["operations"].clone();
        plan["tools"]["analyzer"] = plan["tools"]["compiler"].clone();
        let (ok, calls) = f.collect(&unit, "");
        assert_eq!(ok["status"], "passed", "{calls:?} {ok}");
        assert_eq!(count(&calls, "expand-record"), 2);
        assert_eq!(count(&calls, "check-plan-receipts-v1"), 1);
        for (fault, expected) in [
            ("later", "unit tool version probe exited 9"),
            ("earlier", "unit tool version probe exited 7"),
            ("binding", "unit tool version/binding mismatch"),
            (
                "process",
                "unit original process bytes or identity mismatch",
            ),
            ("set", "unit tool set differs from plan"),
            (
                "inherited",
                "unit environment contains unregistered inherited input",
            ),
            (
                "literal",
                "unit environment differs from registered literal values",
            ),
        ] {
            let mut invalid = unit.clone();
            let plan = &mut invalid["evidence"]["plan"];
            plan["tools"]["compiler"]["version"]["exit_code"] = json!(9);
            let first = &mut plan["tools"]["analyzer"]["version"];
            if fault != "later" {
                first["exit_code"] = json!(7);
            }
            if matches!(fault, "binding" | "process") {
                first["argv"][1] = json!("--other");
            }
            if fault == "process" {
                first["stdout"] = json!("drift");
            }
            if matches!(fault, "set" | "inherited" | "literal") {
                plan["tools"].as_object_mut().unwrap().remove("compiler");
            }
            if matches!(fault, "inherited" | "literal") {
                plan["environment"]["EXTRA"] = json!("unexpected");
            }
            if fault == "literal" {
                plan["environment"]["A"] = json!("drift");
            }
            let (failed, calls) = f.collect(&invalid, "");
            assert_eq!(failed["status"], "failed", "{fault} {failed}");
            assert!(
                failed["results"].to_string().contains(expected),
                "{fault} {failed}"
            );
            assert_eq!(
                failed["evidence"]["collection_failure"]["rejected_report"]["unit"],
                "ci"
            );
            assert_eq!(count(&calls, "retained-tool-v1"), 0);
            assert_eq!(count(&calls, "expand-record"), 0);
            assert_eq!(count(&calls, "check-plan-receipts-v1"), 0);
        }
        f.finish();
    }

    #[test]
    fn retained_tool_identity_precedes_receipt_expansion() {
        let mut f = Fixture::new("features");
        f.data["documents"]["config"]["tools"][0]["version_requirements"] =
            json!([{"consumer":"build","feature":"format","minimum":"2.1.0"}]);
        let (unit, _) = f.judge(&f.request, "");
        assert_eq!(unit["status"], "passed", "{unit}");
        let (result, calls) = f.collect(&unit, "");
        assert_eq!(result["status"], "passed", "{calls:?} {result}");
        assert_eq!(count(&calls, "retained-tool-v1"), 1);
        assert_eq!(count(&calls, "expand-record"), 2);
        assert!(
            calls.iter().position(|x| x == "retained-tool-v1").unwrap()
                < calls.iter().position(|x| x == "expand-record").unwrap()
        );
        for (fault, expected, probes) in [
            ("wrong-tool", "unit tool replay digest mismatch", 1),
            ("extra", "unit tool replay digest mismatch", 1),
            ("wrong-type", "unit tool replay digest mismatch", 1),
            ("feature-error", "feature service refused", 1),
            ("version", "unit tool version probe exited 9: None", 0),
            ("array", "expected string array", 0),
            ("entry", "expected string", 0),
        ] {
            let mut input = unit.clone();
            if fault == "version" {
                input["evidence"]["plan"]["tools"]["compiler"]["version"]["exit_code"] = json!(9);
            }
            f.data["documents"]["config"]["tools"][0]["version_argv"] = match fault {
                "array" => json!(true),
                "entry" => json!(["--version", null]),
                _ => json!(["--version"]),
            };
            let (failed, calls) = f.collect(&input, fault);
            assert_eq!(failed["status"], "failed", "{fault} {calls:?} {failed}");
            assert!(
                failed["results"].to_string().contains(expected),
                "{fault} {failed}"
            );
            assert_eq!(count(&calls, "retained-tool-v1"), probes);
            assert_eq!(count(&calls, "expand-record"), 0);
            assert_eq!(count(&calls, "check-plan-receipts-v1"), 0);
        }
        f.finish();
    }

    #[test]
    fn cli_retains_only_overflow_and_collection_rechecks_original_git_bytes() {
        let mut f = Fixture::new("git-bytes");
        let directory = ".chrono-harness/state/preparation/";
        f.data["facts"]["processes"] = json!(["git".repeat(1024)]);
        f.request["observations"] = json!({"git_facts_directory":directory,"preparation":{"request":{},
            "result":{"schema":"prepared","request_sha256":"digest","source":"check","profile":"profile",
            "base":f.data["base"],"candidate":f.data["head"],"scope":f.request["scope"],
            "initial":false,"evidence":{},"originals":[]}}});
        let (inline, _) = f.cli("", 0);
        let limit = inline.stdout.len();
        f.request["observations"]["git_facts_output_limit_bytes"] = json!(limit);
        let (exact, calls) = f.cli("", 0);
        assert_eq!(count(&calls, "retain-original-text"), 0);
        assert_eq!(exact.stdout, inline.stdout);
        let full: Value = serde_json::from_slice(&exact.stdout).unwrap();
        assert_eq!(full["evidence"]["git_facts"], f.data["facts"]);
        f.request["observations"]["git_facts_output_limit_bytes"] = json!(limit - 1);
        let (written, calls) = f.cli("", 0);
        assert_eq!(count(&calls, "retain-original-text"), 1);
        assert!(written.stdout.len() < limit);
        let unit: Value = serde_json::from_slice(&written.stdout).unwrap();
        let raw = serde_json::to_vec(&f.data["facts"]).unwrap();
        let sha = hash(&raw);
        let path = format!("{directory}git-facts-{sha}.json");
        assert_eq!(
            unit["evidence"]["git_facts_original"],
            json!({"path":path,"sha256":sha})
        );
        assert!(unit["evidence"].get("git_facts").is_none());
        assert_eq!(fs::read(f.root.join(&path)).unwrap(), raw);
        assert_eq!(unit["results"], full["results"]);
        let (aggregate, calls) = f.collect_bytes(&unit, &written.stdout, "");
        assert_eq!(aggregate["status"], "passed", "{calls:?} {aggregate}");
        assert_eq!(aggregate["evidence"]["retained_originals"], json!([path]));
        assert_eq!(count(&calls, "validate-portable-binding"), 1);
        assert_eq!(count(&calls, "expand-record"), 2);
        let successful_resolves = count(&calls, "resolve-git");
        let mut conflict = unit.clone();
        conflict["evidence"]["git_facts"] = f.data["facts"].clone();
        let (rejected, calls) = f.collect(&conflict, "");
        assert!(
            rejected["results"]
                .to_string()
                .contains("conflicting or invalid retained Git facts"),
            "{rejected}"
        );
        assert_eq!(count(&calls, "resolve-git"), 0);
        assert_eq!(count(&calls, "expand-record"), 0);
        fs::OpenOptions::new()
            .append(true)
            .open(f.root.join(&path))
            .unwrap()
            .write_all(b" ")
            .unwrap();
        for (fault, cause) in [
            ("missing", "No such file"),
            ("", "unit Git facts original digest mismatch"),
        ] {
            let (failed, calls) = f.collect_bytes(&unit, &written.stdout, fault);
            assert_eq!(failed["status"], "failed");
            assert!(failed["results"].to_string().contains(cause), "{failed}");
            assert_eq!(count(&calls, "resolve-git") + 1, successful_resolves);
            assert_eq!(count(&calls, "expand-record"), 0);
        }
        for (fault, cause) in [
            ("write", "Git facts write refused"),
            ("misplaced", "retained Git facts identity mismatch"),
            ("hash", "retained Git facts identity mismatch"),
        ] {
            let (failed, calls) = f.cli(fault, 2);
            assert!(failed.stdout.is_empty());
            assert_eq!(failed.stderr, format!("E_REQUEST: {cause}\n").as_bytes());
            assert_eq!(count(&calls, "retain-original-text"), 1);
        }
        let (failed, calls) = f.cli("post", 1);
        let result: Value = serde_json::from_slice(&failed.stdout).unwrap();
        assert_eq!(result["status"], "failed");
        assert!(
            result["results"]
                .to_string()
                .contains("dirty tracked candidate inputs"),
            "{result}"
        );
        assert_eq!(count(&calls, "retain-original-text"), 1);
        let (retained, calls) = f.collect_bytes(&result, &failed.stdout, "");
        assert_eq!(
            retained["evidence"]["reports"][0]["status"], "failed-original-retained",
            "{retained}"
        );
        assert_eq!(count(&calls, "expand-record"), 0);
        f.finish();
    }

    #[test]
    fn verdict_original_keeps_real_stdout_and_restores_the_unit_before_replay() {
        for retained in [false, true] {
            let mut f = Fixture::new(if retained {
                "verdict-retained"
            } else {
                "verdict-inline"
            });
            if retained {
                f.policy("report_publication", json!("fixture-reference"));
                f.data["reference"] = json!(true);
                f.data["streams"] = json!(true);
            }
            f.data["facts"]["processes"] = json!(["git".repeat(1024)]);
            let dir = ".chrono-harness/state/preparation/";
            f.request["observations"] = json!({"git_facts_directory":dir,"git_facts_output_limit_bytes":768,
                "preparation":{"request":{},"result":{"schema":"prepared","request_sha256":"digest",
                "source":"check","profile":"profile","base":f.data["base"],"candidate":f.data["head"],
                "scope":f.request["scope"],"initial":false,"evidence":{},"originals":[]}}});
            let (old, _) = f.cli("", 0);
            assert!(old.stdout.len() > 768);
            f.request["observations"]["ci_response_original"] = json!("chrono-ci-response/v1");
            let (small, calls) = f.cli("", 0);
            assert_eq!(count(&calls, "retain-original-text"), 2);
            assert!(small.stdout.len() <= 768);
            let wire: Value = serde_json::from_slice(&small.stdout).unwrap();
            let reference = &wire["evidence"]["response_original"];
            let path = reference["path"].as_str().unwrap();
            let disk = f.root.join(path);
            let saved = fs::read(&disk).unwrap();
            let digest = hash(&saved);
            let original: Value = serde_json::from_slice(&saved).unwrap();
            assert_eq!(saved.last(), Some(&b'\n'));
            assert_eq!(
                *reference,
                json!({"path":format!("{dir}ci-response-{digest}.json"),"length":saved.len(),"sha256":digest})
            );
            assert_eq!(
                wire["results"],
                json!([{"id":"ci.response-original","cause":"See evidence.response_original.","status":"passed","exit_code":null}])
            );
            assert!(original["evidence"]["executed"].is_array());
            let git = original["evidence"]["git_facts_original"]["path"]
                .as_str()
                .unwrap();
            let (result, calls) = f.collect_bytes(&wire, &small.stdout, "");
            assert_eq!(result["status"], "passed", "{result}");
            assert_eq!(count(&calls, "expand-record"), 2);
            let kept = result["evidence"]["retained_originals"].as_array().unwrap();
            assert!(kept.contains(&json!(path)) && kept.contains(&json!(git)));
            for mutation in [
                "length",
                "path",
                "collision",
                "header",
                "changed",
                "missing",
            ] {
                let mut bad = wire.clone();
                match mutation {
                    "length" => {
                        bad["evidence"]["response_original"]["length"] = json!(saved.len() - 1)
                    }
                    "path" => bad["evidence"]["response_original"]["path"] = json!("other"),
                    "collision" => bad["evidence"]["git_facts"] = json!({}),
                    "header" => bad["results"][0]["cause"] = json!("changed"),
                    "changed" => {
                        let mut bytes = saved.clone();
                        bytes[4] ^= 1;
                        fs::write(&disk, bytes).unwrap();
                    }
                    _ => fs::remove_file(&disk).unwrap(),
                }
                let (result, calls) = f.collect(&bad, "");
                assert_eq!(result["status"], "failed", "{mutation}: {result}");
                assert_eq!(count(&calls, "expand-record"), 0);
                fs::write(&disk, &saved).unwrap();
            }
            let (result, _) = f.collect_bytes(&wire, &small.stdout, "");
            assert_eq!(result["status"], "passed");
            for mutation in ["recursive", "request", "no-lf", "status"] {
                let mut changed = original.clone();
                match mutation {
                    "recursive" => changed["evidence"]["response_original"] = reference.clone(),
                    "request" => changed["request_id"] = json!("other"),
                    "status" => changed["status"] = json!("failed"),
                    _ => (),
                }
                let mut body = serde_json::to_vec(&changed).unwrap();
                if mutation != "no-lf" {
                    body.push(b'\n');
                }
                let sha = hash(&body);
                let path = format!("{dir}ci-response-{sha}.json");
                fs::write(f.root.join(&path), &body).unwrap();
                let mut bad = wire.clone();
                bad["evidence"]["response_original"] =
                    json!({"path":path,"length":body.len(),"sha256":sha});
                let (result, calls) = f.collect(&bad, "");
                assert_eq!(result["status"], "failed", "{mutation}: {result}");
                assert_eq!(count(&calls, "expand-record"), 0);
            }
            f.request["observations"]["git_facts_output_limit_bytes"] = json!(100);
            let (too_small, calls) = f.cli("", 2);
            assert!(too_small.stdout.is_empty());
            assert_eq!(count(&calls, "retain-original-text"), 2);
            f.finish();
        }
    }

    #[test]
    fn retained_report_streams_and_git_bytes_use_one_read_budget() {
        let mut f = Fixture::new("stream-budget");
        f.policy("report_publication", json!("fixture-reference"));
        f.data["reference"] = json!(true);
        f.data["streams"] = json!(true);
        f.data["facts"]["processes"] = json!(["git".repeat(1024)]);
        f.request["observations"] = json!({"git_facts_directory":".chrono-harness/state/preparation/",
            "preparation":{"request":{},"result":{"schema":"prepared","request_sha256":"digest",
            "source":"check","profile":"profile","base":f.data["base"],"candidate":f.data["head"],
            "scope":f.request["scope"],"initial":false,"evidence":{},"originals":[]}}});
        let (inline, _) = f.cli("", 0);
        f.request["observations"]["git_facts_output_limit_bytes"] = json!(inline.stdout.len() - 1);
        let publish = |f: &Fixture| {
            let (written, calls) = f.cli("", 0);
            assert_eq!(count(&calls, "retain-original-text"), 1);
            let unit: Value = serde_json::from_slice(&written.stdout).unwrap();
            let path = unit["evidence"]["git_facts_original"]["path"]
                .as_str()
                .unwrap();
            let git = fs::read(f.root.join(path)).unwrap();
            let report = f.save_report(&unit, &written.stdout, "");
            let stored = fs::read(f.root.join(ORIGINAL)).unwrap();
            (
                report,
                path.to_string(),
                git.len(),
                stored.len() + written.stdout.len() + b"trace\n".len() + git.len(),
            )
        };
        let (_, _, _, budget) = publish(&f);
        for shortage in [0, 1] {
            f.policy(
                "collection_limits",
                json!({"report_bytes":budget-shortage,"manifest_bytes":1048576}),
            );
            let (report, path, git_bytes, actual) = publish(&f);
            assert_eq!(actual, budget);
            let (reply, calls) = f.aggregate(vec![report], "");
            let at = calls
                .iter()
                .position(|s| s == "restore-scoped-process")
                .unwrap();
            let streams: Vec<_> = calls[at..]
                .iter()
                .map(String::as_str)
                .filter(|s| matches!(*s, "stdout" | "stderr") || s.starts_with("remaining:"))
                .collect();
            assert_eq!(
                streams,
                [
                    "stdout",
                    "stderr",
                    &format!("remaining:{}", git_bytes - shortage)
                ]
            );
            if shortage == 0 {
                assert_eq!(reply["status"], "passed", "{reply} {calls:?}");
                assert_eq!(
                    reply["evidence"]["retained_originals"],
                    json!([ORIGINAL, path])
                );
                assert_eq!(count(&calls, "expand-record"), 2);
            } else {
                assert_eq!(reply["status"], "failed", "{reply} {calls:?}");
                let expected = format!(
                    "collection input exceeds report_bytes (original/stream budget): {path} ({git_bytes} > {} bytes)",
                    git_bytes - 1
                );
                assert!(reply["results"].to_string().contains(&expected), "{reply}");
                assert_eq!(count(&calls, "expand-record"), 0);
            }
        }
        f.finish();
    }

    #[test]
    fn local_plan_keeps_all_present_inherited_values_even_across_a_gap() {
        let mut f = Fixture::new("mixed-inheritance");
        f.policy(
            "tools",
            json!({"compiler":"./compiler","audit":"./inspect"}),
        );
        f.policy("registration_config", Value::Null);
        f.policy("environment", json!({"FIXED":"literal"}));
        f.policy("inherit_environment", json!(["A", "EMPTY", "MISSING", "Z"]));
        let (unit, calls) = f.judge(&f.request, "mixed-inheritance");
        assert_eq!(unit["status"], "passed", "{unit} {calls:?}");
        assert_eq!(
            unit["evidence"]["plan"]["environment"],
            json!({"A":"local","EMPTY":"","FIXED":"literal","Z":"last"})
        );
        assert_eq!(count(&calls, "ci-transition-v1"), 0);
        assert_eq!(count(&calls, "prepare-scoped-plan-v1"), 1);
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        let (aggregate, calls) = f.collect(&unit, "mixed-inheritance");
        assert_eq!(aggregate["status"], "passed", "{aggregate} {calls:?}");
        assert_eq!(count(&calls, "expand-record"), 2);
        f.finish();
    }

    #[test]
    fn transition_forwards_the_reused_tool_and_the_conversion_evidence() {
        let f = Fixture::new("reuse");
        let (unit, calls) = f.judge(&f.request, "reused-tool");
        assert_eq!(unit["status"], "passed", "{unit} {calls:?}");
        assert_eq!(
            unit["evidence"]["conversion"],
            json!({"source":"fixed","status":"retained"})
        );
        assert_eq!(count(&calls, "ci-transition-v1"), 1);
        assert_eq!(count(&calls, "prepare-scoped-plan-v1"), 1);
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        f.finish();
    }

    #[test]
    fn only_an_unregistered_endpoint_projects_local_programs_into_preparation() {
        let mut f = Fixture::new("local-projection");
        f.policy(
            "tools",
            json!({"compiler":"./compiler","audit":"./inspect"}),
        );
        let (failed, calls) = f.judge(&f.request, "missing-tool-source");
        assert_eq!(failed["status"], "failed", "{calls:?} {failed}");
        assert!(
            failed["results"]
                .to_string()
                .contains("missing effective registration config"),
            "{failed}"
        );
        assert_eq!(count(&calls, "registry-at"), 1);
        for op in [
            "filemap-at",
            "tree-entries",
            "prepare-scoped-plan-v1",
            "execute-plan-v1",
        ] {
            assert_eq!(count(&calls, op), 0, "{calls:?}");
        }
        f.policy("registration_config", Value::Null);
        f.policy("environment", json!({"A":"local"}));
        f.data["expected_declarations"] = json!([
            {"id":"audit","program":"./inspect","version_argv":["--version"]},
            {"id":"compiler","program":"./compiler","version_argv":["--version"]}
        ]);
        let (passed, calls) = f.judge(&f.request, "");
        assert_eq!(passed["status"], "passed", "{calls:?} {passed}");
        for op in ["registry-at", "check-documents-v1", "ci-transition-v1"] {
            assert_eq!(count(&calls, op), 0, "{calls:?}");
        }
        assert_eq!(count(&calls, "filemap-at"), 2);
        assert_eq!(count(&calls, "prepare-scoped-plan-v1"), 1);
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        f.policy("environment", json!({}));
        f.policy("inherit_environment", json!(["ABSENT", "A"]));
        let (inherited, calls) = f.judge(&f.request, "local-inherited");
        assert_eq!(inherited["status"], "passed", "{calls:?} {inherited}");
        assert_eq!(
            inherited["evidence"]["plan"]["environment"],
            json!({"A":"local"})
        );
        assert_eq!(count(&calls, "ci-transition-v1"), 0);
        assert_eq!(count(&calls, "prepare-scoped-plan-v1"), 1);
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        f.finish();
    }

    #[test]
    fn registered_tools_and_actions_reject_before_graph_or_execution() {
        let mut f = Fixture::new("snapshot-tools");
        f.policy("tools", json!({"ghost":"./local","ignored?":""}));
        let reject = |f: &Fixture, cause: &str, contracts: usize| {
            let (failed, calls) = f.judge(&f.request, "");
            assert_eq!(failed["status"], "failed", "{calls:?} {failed}");
            assert!(
                failed["results"].to_string().contains(cause),
                "{cause} {failed}"
            );
            assert_eq!(count(&calls, "compiler-output-v1"), contracts, "{calls:?}");
            for op in ["closure-v1", "source-plan-v1", "execute-plan-v1"] {
                assert_eq!(count(&calls, op), 0, "{calls:?}");
            }
        };
        let tools = f.data["documents"]["config"]["tools"].clone();
        f.data["documents"]["config"]["tools"]
            .as_array_mut()
            .unwrap()
            .extend([json!({"id":"compiler"}), json!({"id":"bad?"})]);
        reject(&f, "duplicate registered tool compiler", 0);
        f.data["documents"]["config"]["tools"] = tools;
        let contract = json!({"version":"1","commit":"candidate"});
        f.data["methods"]["check"][0]["output_contract"] = contract.clone();
        // The second action must still validate its compiler contract before
        // rejecting the name. A local tool cannot repair a registered endpoint.
        for (name, tool, argument, cause) in [
            ("bad?", "ghost", "\0", "invalid ID"),
            ("build", "ghost", "\0", "unknown tool ghost"),
            ("build", "compiler", "\0", "invalid action build"),
            ("build", "compiler", "ok", "duplicate operation build"),
        ] {
            f.data["documents"]["projects"]["projects"][0]["actions"]["check"] = json!({"operation":name,"tool":tool,"argv":["ok",argument],"output_contract":contract});
            if name == "bad?" {
                let (failed, calls) = f.judge(&f.request, "contract-error");
                assert_eq!(failed["status"], "failed", "{calls:?} {failed}");
                assert!(
                    failed["results"]
                        .to_string()
                        .contains("compiler contract refused"),
                    "{failed}"
                );
                assert_eq!(count(&calls, "compiler-output-v1"), 1);
                assert_eq!(count(&calls, "closure-v1"), 0);
            }
            reject(&f, cause, 1);
        }
        f.data["documents"]["projects"]["projects"][0]["actions"]["check"] = json!({"operation":"check","tool":"compiler","argv":["check"],"output_contract":contract});
        for (binding, cause) in [
            (json!([]), "invalid check binding test:app"),
            (
                json!(["build", "missing", "build"]),
                "invalid bound operation missing",
            ),
            (
                json!(["check", "build", "check", "missing"]),
                "invalid bound operation check",
            ),
        ] {
            f.data["documents"]["map"]["execution_plans"]["test:app"]["operations"] = binding;
            reject(&f, cause, 1);
        }
        f.finish();
    }

    #[test]
    fn registered_nodes_and_script_are_consumed_by_both_endpoint_graphs() {
        let mut f = Fixture::new("snapshot-nodes");
        f.data["documents"]["config"]["environment"]["inputs"] = json!([{"id":"fixture"}]);
        f.data["documents"]["projects"]["owners"] = json!(["app", "launcher"]);
        f.data["documents"]["projects"]["scripts"] = json!([{"id":"launcher","actions":{}}]);
        let a = json!({"from":"tool:compiler","kind":"runtime-input","to":"input:fixture"});
        let b = json!({"from":"input:fixture","kind":"runtime-input","to":"environment:A"});
        let c = json!({"from":"environment:A","kind":"compile","to":"script:launcher"});
        f.data["documents"]["map"]["project_edges"] = json!([a, b, c]);
        f.data["expected_graph"] = json!([c,
            {"from":"file:src.rs","kind":"test-execution","to":"test:app"},b,a]);
        let (passed, calls) = f.judge(&f.request, "");
        assert_eq!(passed["status"], "passed", "{calls:?} {passed}");
        assert_eq!(count(&calls, "closure-v1"), 1);
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        f.finish();
    }

    #[test]
    fn project_names_and_pair_refusals_stop_before_registration() {
        let mut f = Fixture::new("project-guard");
        let reject = |f: &Fixture, expected: &str, checks: usize| {
            let (failed, calls) = f.judge(&f.request, "pair-error");
            assert_eq!(failed["status"], "failed", "{calls:?} {failed}");
            assert!(
                failed["results"].to_string().contains(expected),
                "{expected} {failed}"
            );
            assert_eq!(count(&calls, "configuration-edges-v1"), 0);
            assert_eq!(count(&calls, "check-pairs-v1"), checks);
            for op in [
                "check-documents-v1",
                "check-invocation-v1",
                "ci-transition-v1",
                "source-plan-v1",
                "execute-plan-v1",
            ] {
                assert_eq!(count(&calls, op), 0, "{calls:?}");
            }
        };
        // No actions field. Declaration errors must be returned first.
        f.data["documents"]["projects"]["scripts"] = json!([{"id":"ghost"}]);
        reject(&f, "undeclared owner ghost", 0);
        f.data["documents"]["projects"]["scripts"] = json!([{"id":"app"}]);
        reject(&f, "duplicate project/script app", 0);
        f.data["documents"]["projects"]["scripts"] = json!([]);
        reject(&f, "project ownership refused", 1);
        // The same refusal cannot affect a v1 caller, which skips the service.
        f.data["documents"]["projects"]["schema_version"] = json!(1);
        let (passed, calls) = f.judge(&f.request, "pair-error");
        assert_eq!(passed["status"], "passed", "{calls:?} {passed}");
        assert_eq!(count(&calls, "check-pairs-v1"), 0);
        assert_eq!(count(&calls, "ci-transition-v1"), 1);
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        f.finish();
    }

    #[test]
    fn configuration_query_precedes_graph_errors_and_preserves_both_edge_sources() {
        let mut f = Fixture::new("config-edges");
        let declared = json!({"from":"file:profile","kind":"compile","to":"project:app"});
        let derived = json!({"from":"project:app","kind":"runtime-input","to":"file:src.rs"});
        f.data["documents"]["map"]["configuration_edges"] = json!([]);
        f.data["documents"]["map"]["project_edges"] = Value::Null;
        f.data["expanded_edges"] = json!([derived]);
        let reject = |f: &Fixture, fault: &str, cause: &str| {
            let (failed, calls) = f.judge(&f.request, fault);
            assert_eq!(failed["status"], "failed", "{calls:?} {failed}");
            assert!(
                failed["results"].to_string().contains(cause),
                "{cause} {failed}"
            );
            assert_eq!(count(&calls, "configuration-edges-v1"), 1);
            for op in ["closure-v1", "check-pairs-v1", "execute-plan-v1"] {
                assert_eq!(count(&calls, op), 0, "{calls:?}");
            }
        };
        reject(&f, "configuration-error", "edge expansion refused");
        reject(&f, "", "expected FILEMAP project_edges array");
        f.data["documents"]["map"]["project_edges"] = json!([derived]);
        reject(&f, "", "duplicate edge project:app -> file:src.rs");
        f.data["documents"]["map"]["project_edges"] = json!([declared]);
        let mut expected = f.data["documents"]["map"].clone();
        expected
            .as_object_mut()
            .unwrap()
            .remove("configuration_edges");
        expected["project_edges"] = json!([declared, derived]);
        f.data["expected_filemap"] = expected;
        f.data["expected_graph"] = json!([declared,
            {"from":"file:src.rs","kind":"test-execution","to":"test:app"},derived]);
        let (passed, calls) = f.judge(&f.request, "");
        assert_eq!(passed["status"], "passed", "{calls:?} {passed}");
        assert_eq!(count(&calls, "configuration-edges-v1"), 2);
        for op in [
            "closure-v1",
            "check-pairs-v1",
            "source-plan-v1",
            "execute-plan-v1",
        ] {
            assert_eq!(count(&calls, op), 1, "{calls:?}");
        }
        f.finish();
    }

    #[test]
    fn checkout_order_and_endpoint_inventory_stop_before_graph_queries() {
        let mut f = Fixture::new("inventory-order");
        f.policy("artifacts", json!([".chrono-harness/state/", "report"]));
        let reject = |f: &Fixture, expected: &str, trees: usize| {
            let (failed, calls) = f.judge(&f.request, "");
            assert_eq!(failed["status"], "failed", "{calls:?} {failed}");
            assert!(
                failed["results"].to_string().contains(expected),
                "{expected} {failed}"
            );
            assert_eq!(count(&calls, "tree-entries"), trees, "{calls:?}");
            assert_eq!(count(&calls, "closure-v1"), 0);
            assert_eq!(count(&calls, "execute-plan-v1"), 0);
        };
        f.data["untracked"] = json!(["report", ".chrono-harness/state/file", "z", "a"]);
        reject(&f, "untracked nonartifact input: z", 0);
        f.data["untracked"] = json!([".chrono-harness/state-other/file"]);
        reject(
            &f,
            "untracked nonartifact input: .chrono-harness/state-other/file",
            0,
        );
        f.data["untracked"] = json!(["report", ".chrono-harness/state/file"]);
        // The base may defer missing declarations but never a tracked artifact.
        f.data["extra_tracked"]["base"] = json!(["absent", "report"]);
        reject(&f, "tracked path overlaps artifact exemption: report", 1);
        f.data["extra_tracked"]["base"] = json!(["absent"]);
        f.data["extra_tracked"]["candidate"] = json!(["z", "report"]);
        reject(
            &f,
            &format!(
                "unregistered tracked path at {}: report",
                f.request["candidate"].as_str().unwrap()
            ),
            2,
        );
        f.data["extra_tracked"] = Value::Null;
        let (passed, calls) = f.judge(&f.request, "");
        assert_eq!(passed["status"], "passed", "{calls:?} {passed}");
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        f.finish();
    }

    #[test]
    fn owner_then_edges_then_requested_closure_control_execution() {
        let mut f = Fixture::new("owner-graph");
        let reject = |f: &Fixture, expected: &str| {
            let (failed, calls) = f.judge(&f.request, "missing-closure");
            assert_eq!(failed["status"], "failed", "{calls:?} {failed}");
            assert!(
                failed["results"].to_string().contains(expected),
                "{expected} {failed}"
            );
            assert_eq!(count(&calls, "execute-plan-v1"), 0);
            calls
        };
        let edge = |kind: &str, to: &str| json!([{"from":"file:src.rs","kind":kind,"to":to}]);
        f.data["documents"]["map"]["project_edges"] = edge("judge-trigger", "judgex:ci");
        f.data["documents"]["projects"]["owners"] = json!([]);
        assert_eq!(count(&reject(&f, "empty owner registry"), "closure-v1"), 0);
        f.data["documents"]["projects"]["owners"] = json!(["app"]);
        assert_eq!(
            count(
                &reject(&f, "judge-trigger target requires judge namespace"),
                "closure-v1"
            ),
            0
        );
        f.data["documents"]["map"]["project_edges"] = edge("compile", "test:app");
        assert_eq!(
            count(
                &reject(&f, "test target requires test-execution edge"),
                "closure-v1"
            ),
            0
        );
        f.data["documents"]["map"]["project_edges"] = edge("test-execution", "test:app");
        assert_eq!(
            count(
                &reject(&f, "duplicate edge file:src.rs -> test:app"),
                "closure-v1"
            ),
            0
        );
        f.data["documents"]["map"]["project_edges"] = edge("judge-trigger", "judge:ci");
        assert_eq!(
            count(&reject(&f, "missing full graph closure"), "full-graph"),
            1
        );
        f.policy("selection_evidence", json!("reachable-graph/v1"));
        let (passed, calls) = f.judge(&f.request, "missing-closure");
        assert_eq!(passed["status"], "passed", "{calls:?} {passed}");
        assert_eq!(count(&calls, "reachable-only"), 1);
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        let explanation = &passed["evidence"]["selection_explanation"];
        assert_eq!(explanation["representation"], "reachable-graph/v1");
        assert_eq!(
            explanation["closure"],
            json!({"schema":"chrono-ci-reachability/v1",
            "reached":["file:src.rs"],"selected_tests":["test:app"]})
        );
        f.finish();
    }

    #[test]
    fn file_buckets_precede_project_rows_and_share_one_endpoint_graph() {
        let mut f = Fixture::new("ordered-edge-groups");
        let reject = |f: &Fixture, cause: &str| {
            let (failed, calls) = f.judge(&f.request, "");
            assert_eq!(failed["status"], "failed", "{calls:?} {failed}");
            assert!(
                failed["results"].to_string().contains(cause),
                "{cause} {failed}"
            );
            assert_eq!(count(&calls, "tree-entries"), 1);
            for op in ["closure-v1", "source-plan-v1", "execute-plan-v1"] {
                assert_eq!(count(&calls, op), 0, "{calls:?}");
            }
        };
        // config precedes profile in the path index, but follows it in the document.
        let row = json!({"from":"ignored","kind":"compile","to":"project:app"});
        f.data["documents"]["map"]["files"][0]["edges"] = Value::Null;
        f.data["documents"]["map"]["files"][1]["edges"] = json!([row, row, {}]);
        f.data["documents"]["map"]["project_edges"] = json!([{}]);
        reject(&f, "duplicate edge file:config -> project:app");
        f.data["documents"]["map"]["files"][1]["edges"] =
            json!([row,{"kind":"judge-trigger","to":"judge:ci"}]);
        reject(&f, "missing/array field edges");
        f.data["documents"]["map"]["files"][0]["edges"] = json!([row]);
        reject(&f, "missing/string field from");
        let project = json!({"from":"project:app","kind":"runtime-input","to":"file:src.rs"});
        let config = json!({"from":"file:config","kind":"compile","to":"project:app"});
        f.data["documents"]["map"]["project_edges"] = json!([project, config, {}]);
        reject(&f, "duplicate edge file:config -> project:app");
        f.data["documents"]["map"]["project_edges"] = json!([project]);
        f.data["expected_graph"] = json!([config,
            {"from":"file:profile","kind":"compile","to":"project:app"},
            {"from":"file:src.rs","kind":"test-execution","to":"test:app"},project]);
        let (passed, calls) = f.judge(&f.request, "");
        assert_eq!(passed["status"], "passed", "{calls:?} {passed}");
        assert_eq!(count(&calls, "closure-v1"), 1);
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        f.finish();
    }

    #[test]
    fn tree_conflicts_then_links_then_required_inputs_gate_both_endpoints() {
        let mut f = Fixture::new("directory-gate");
        let reject = |f: &Fixture, cause: &str, links: usize| {
            let (failed, calls) = f.judge(&f.request, "");
            assert_eq!(failed["status"], "failed", "{calls:?} {failed}");
            assert!(
                failed["results"].to_string().contains(cause),
                "{cause} {failed}"
            );
            assert_eq!(count(&calls, "link-base"), links);
            assert_eq!(count(&calls, "link-candidate"), 0);
            for op in ["closure-v1", "source-plan-v1", "execute-plan-v1"] {
                assert_eq!(count(&calls, op), 0, "{calls:?}");
            }
        };
        f.policy("required_inputs", json!(["absent"]));
        let rows = f.data["documents"]["map"]["files"].as_array_mut().unwrap();
        rows[5]["symlink"] = json!("vendor");
        for path in ["vendor/a", "vendor/deep/b", "vendor0/sibling"] {
            rows.push(
                json!({"path":path,"owner":"app","surface":"product","cost":"unknown","edges":[]}),
            );
        }
        for side in ["base", "candidate"] {
            f.data["tree_modes"][side]["src.rs"] = json!("120000");
            f.data["tree_modes"][side]["vendor0/sibling"] = json!("160000");
            f.data["link_bytes"][side] = json!(b"vendor");
        }
        f.data["tree_modes"]["base"]["vendor/deep/b"] = json!("160000");
        f.data["extra_tracked"]["base"] = json!([".chrono-harness/state/report"]);
        f.data["documents"]["map"]["files"][1]["symlink"] = json!("bad");
        f.data["documents"]["map"]["files"][0]["owner"] = json!("other");
        reject(&f, "unknown file owner: profile", 0);
        f.data["documents"]["map"]["files"][0]["owner"] = json!("app");
        reject(&f, "tracked path overlaps artifact exemption", 0);
        f.data["extra_tracked"] = Value::Null;
        reject(
            &f,
            "declared symlink has incompatible mode 100644: config",
            0,
        );
        f.data["documents"]["map"]["files"][1]
            .as_object_mut()
            .unwrap()
            .remove("symlink");
        reject(
            &f,
            "symlink target is not a regular file or directory of regular files: src.rs",
            1,
        );
        f.data["tree_modes"]["base"]["vendor/deep/b"] = json!("100755");
        f.data["tree_modes"]["candidate"]["vendor/deep/b"] = json!("100755");
        f.data["tree_modes"]["candidate"]["projects"] = json!("100755");
        reject(&f, "required regular input absent: absent", 1);
        f.policy("required_inputs", json!(["vendor/a"]));
        let (passed, calls) = f.judge(&f.request, "");
        assert_eq!(passed["status"], "passed", "{calls:?} {passed}");
        for op in [
            "link-base",
            "link-candidate",
            "closure-v1",
            "execute-plan-v1",
        ] {
            assert_eq!(count(&calls, op), 1, "{calls:?}");
        }
        f.finish();
    }

    #[test]
    fn alias_walk_consumes_only_complete_parent_components() {
        let tree = std::collections::BTreeMap::from([
            ("资料/入口".into(), ("100755".into(), "a".repeat(40))),
            ("资料0/other".into(), ("160000".into(), "b".repeat(40))),
        ]);
        let resolve = |target| chrono_judge_ci::check_tree_alias(&tree, "one/two/link", target);
        assert_eq!(resolve("../../资料"), Ok(()));
        assert_eq!(resolve("../../资料/入口"), Ok(()));
        assert_eq!(
            resolve("../../../资料"),
            Err("symlink leaves repository: one/two/link".into())
        );
        for invalid in ["../资料", "../..", "../../", "../../资料/../资料"] {
            assert!(resolve(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn pinned_link_bytes_must_match_before_target_lookup_and_execution() {
        let mut f = Fixture::new("link-target");
        for side in ["base", "candidate"] {
            f.data["tree_modes"][side]["src.rs"] = json!("120000");
            f.data["link_bytes"][side] = json!(b"projects");
        }
        // Keep the existing two-mode DELTA and resolve a regular executable
        // on the candidate side and a regular non-executable on the base.
        f.data["tree_modes"]["candidate"]["projects"] = json!("100755");
        let declare = |f: &mut Fixture, target: &str| {
            let rows = f.data["documents"]["map"]["files"].as_array_mut().unwrap();
            let row = rows.iter_mut().find(|row| row["path"] == "src.rs").unwrap();
            row["symlink"] = json!(target);
        };
        let reject = |f: &Fixture, fault: &str, expected: &str, base: usize, candidate: usize| {
            let (failed, calls) = f.judge(&f.request, fault);
            assert_eq!(failed["status"], "failed", "{calls:?} {failed}");
            assert!(
                failed["results"].to_string().contains(expected),
                "{expected} {failed}"
            );
            assert_eq!(count(&calls, "link-base"), base);
            assert_eq!(count(&calls, "link-candidate"), candidate);
            for name in ["closure-v1", "source-plan-v1", "execute-plan-v1"] {
                assert_eq!(count(&calls, name), 0, "{calls:?}");
            }
        };
        reject(&f, "", "undeclared symlink: src.rs", 0, 0);
        declare(&mut f, "absent");
        reject(&f, "link-read", "link blob unavailable", 1, 0);
        f.data["link_bytes"]["base"] = json!([255]);
        reject(&f, "", "invalid utf-8", 1, 0);
        f.data["link_bytes"]["base"] = json!(b"projects");
        reject(&f, "", "symlink target mismatch: src.rs", 1, 0);
        f.data["link_bytes"]["base"] = json!(b"absent");
        reject(
            &f,
            "",
            "symlink target is not a regular file or directory of regular files: src.rs",
            1,
            0,
        );
        declare(&mut f, "projects");
        f.data["link_bytes"]["base"] = json!(b"projects");
        f.data["link_bytes"]["candidate"] = json!(b"projects\n");
        reject(&f, "", "symlink target mismatch: src.rs", 1, 1);
        f.data["link_bytes"]["candidate"] = json!(b"projects");
        let (passed, calls) = f.judge(&f.request, "");
        assert_eq!(passed["status"], "passed", "{calls:?} {passed}");
        assert_eq!(count(&calls, "link-base"), 1);
        assert_eq!(count(&calls, "link-candidate"), 1);
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        f.finish();
    }

    #[test]
    fn required_paths_keep_policy_order_then_filemap_and_projects_on_each_tree() {
        let mut f = Fixture::new("required-modes");
        let reject = |f: &Fixture, path: &str| {
            let (failed, calls) = f.judge(&f.request, "");
            assert_eq!(failed["status"], "failed", "{calls:?} {failed}");
            assert!(
                failed["results"]
                    .to_string()
                    .contains(&format!("required regular input absent: {path}")),
                "{failed}"
            );
            for name in ["closure-v1", "source-plan-v1", "execute-plan-v1"] {
                assert_eq!(count(&calls, name), 0, "{calls:?}");
            }
        };
        f.policy("required_inputs", json!(["z-missing", "a-missing"]));
        reject(&f, "z-missing");
        f.policy("required_inputs", json!(["profile", "src.rs"]));
        f.data["tree_modes"]["candidate"] =
            json!({"src.rs":"160000","map":"160000","projects":"160000"});
        reject(&f, "src.rs");
        f.data["tree_modes"]["candidate"]["src.rs"] = json!("100755");
        reject(&f, "map");
        f.data["tree_modes"]["candidate"]["map"] = json!("100644");
        reject(&f, "projects");
        f.data["tree_modes"]["candidate"]["projects"] = json!("100755");
        f.data["tree_modes"]["base"]["src.rs"] = json!("160000");
        reject(&f, "src.rs");
        f.data["tree_modes"]["base"]["src.rs"] = json!("100755");
        let (passed, calls) = f.judge(&f.request, "");
        assert_eq!(passed["status"], "passed", "{calls:?} {passed}");
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        f.finish();
    }

    #[test]
    fn file_row_rejects_ownership_before_surface_cost_and_duplicate_path() {
        let mut f = Fixture::new("row-priority");
        let extra = json!({"path":"src.rs","owner":false});
        f.data["documents"]["map"]["files"]
            .as_array_mut()
            .unwrap()
            .push(extra);
        for (field, value, expected) in [
            ("owner", Value::Null, "missing/string field owner"),
            ("owner", json!("unknown"), "unknown file owner: src.rs"),
            ("owner", json!("app"), "missing/string field surface"),
            ("surface", json!("other"), "unknown surface: src.rs"),
            ("surface", json!("product"), "missing/string field cost"),
            ("cost", json!("unknown"), "duplicate FILEMAP path src.rs"),
        ] {
            let row = f.data["documents"]["map"]["files"]
                .as_array_mut()
                .unwrap()
                .last_mut()
                .unwrap();
            row[field] = value;
            let (failed, calls) = f.judge(&f.request, "");
            assert_eq!(failed["status"], "failed", "{calls:?} {failed}");
            assert!(
                failed["results"].to_string().contains(expected),
                "{expected} {failed}"
            );
            for name in ["closure-v1", "source-plan-v1", "execute-plan-v1"] {
                assert_eq!(count(&calls, name), 0, "{calls:?}");
            }
        }
        f.data["documents"]["map"]["files"]
            .as_array_mut()
            .unwrap()
            .pop();
        let (passed, calls) = f.judge(&f.request, "");
        assert_eq!(passed["status"], "passed", "{passed}");
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        f.finish();
    }

    #[test]
    fn affected_startup_checks_schema_and_purpose_before_directory_then_unit() {
        let mut f = Fixture::new("startup-priority");
        f.adopt_startup();
        let shared = ".chrono-harness/ci/bootstrap-shared.json";
        let units = ".chrono-harness/ci/units.json";
        let original = f.data["startup"].clone();
        f.data["startup"][shared]["schema"] = json!("unsupported");
        // The same Projects refusal must be unreachable until consumption succeeds.
        let (first, calls) = f.judge(&f.request, "pair-error");
        assert_eq!(first["status"], "failed", "{calls:?} {first}");
        assert_eq!(
            first["results"][0]["cause"],
            "E_CONSUMPTION: runner-startup: unsupported startup/units schema"
        );
        for op in [
            "check-pairs-v1",
            "check-invocation-v1",
            "ci-transition-v1",
            "scoped-operations-v1",
            "source-plan-v1",
            "execute-plan-v1",
        ] {
            assert_eq!(count(&calls, op), 0, "{calls:?}");
        }
        f.data["startup"][shared]["directory"] = json!("wrong/");
        f.data["startup"][units]["job_gating"]["startup"]["consumers"]["unit_runner"]["output_use"] =
            json!("");
        f.data["startup"][units]["units"]["runner"] = Value::Null;
        for expected in [
            "unsupported startup/units schema",
            "expected nonempty string",
            "startup output directory mismatch",
            "dangling unit caller",
        ] {
            let (failed, calls) = f.judge(&f.request, "");
            assert_eq!(failed["status"], "failed", "{calls:?} {failed}");
            assert!(
                failed["results"]
                    .to_string()
                    .contains(&format!("E_CONSUMPTION: runner-startup: {expected}")),
                "{failed}"
            );
            assert_eq!(count(&calls, "source-plan-v1"), 0);
            assert_eq!(count(&calls, "execute-plan-v1"), 0);
            match expected {
                "unsupported startup/units schema" => {
                    f.data["startup"][shared]["schema"] = original[shared]["schema"].clone()
                }
                "expected nonempty string" => {
                    f.data["startup"][units]["job_gating"] = original[units]["job_gating"].clone()
                }
                "startup output directory mismatch" => {
                    f.data["startup"][shared]["directory"] = original[shared]["directory"].clone()
                }
                _ => f.data["startup"][units]["units"] = original[units]["units"].clone(),
            }
        }
        let (second, calls) = f.judge(&f.request, "pair-error");
        assert_eq!(second["status"], "failed", "{calls:?} {second}");
        assert!(
            second["results"]
                .to_string()
                .contains("project ownership refused")
        );
        assert_eq!(count(&calls, "check-pairs-v1"), 1);
        assert_eq!(count(&calls, "ci-transition-v1"), 0);
        assert_eq!(count(&calls, "source-plan-v1"), 0);
        let (passed, calls) = f.judge(&f.request, "");
        assert_eq!(passed["status"], "passed", "{passed}");
        assert_eq!(
            passed["evidence"]["required_units"],
            json!(["ci", "runner"])
        );
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        f.finish();
    }

    #[test]
    fn scoped_startup_reads_both_fixed_views_and_preserves_base_errors() {
        let mut f = Fixture::new("startup");
        let startup: Value = serde_json::from_str(include_str!("fixtures/startup.json")).unwrap();
        f.policy(
            "causal_consumption",
            startup[".chrono-harness/ci/check.json"]["policy"]["causal_consumption"].clone(),
        );
        f.data["startup"] = startup;
        let (result, calls) = f.judge(&f.request, "");
        assert_eq!(result["status"], "passed", "{calls:?} {result}");
        assert_eq!(
            result["evidence"]["selection_explanation"]["causal_consumption"],
            json!({"checked":[],"historical":["runner-startup"],"required_tests":[]})
        );
        assert_eq!(count(&calls, "scoped-startup-v1"), 2);
        assert_eq!(count(&calls, "scoped-execution-v1"), 0);
        let mut last = 0;
        for side in ["base", "candidate"] {
            for name in [
                format!("startup-{side}"),
                format!("{side}:.chrono-harness/ci/units.json"),
                format!("{side}:.chrono-harness/ci/bootstrap-core.json"),
                format!("{side}:effective"),
            ] {
                let index = calls.iter().position(|n| n == &name).unwrap();
                assert!(last < index, "{calls:?}");
                last = index;
            }
        }
        for (fault, expected) in [
            ("base-read", "historical profile unreadable"),
            ("no-effective", "missing effective config"),
            (
                "wrong-admission",
                "registration admitted a different effective configuration",
            ),
            (
                "affected",
                "E_CONSUMPTION: runner-startup: unregistered input .chrono-harness/ci/units.json",
            ),
        ] {
            let (failed, calls) = f.judge(&f.request, fault);
            assert_eq!(failed["status"], "failed", "{fault} {calls:?} {failed}");
            assert!(
                failed["results"].to_string().contains(expected),
                "{calls:?} {failed}"
            );
            assert_eq!(
                count(&calls, "startup-candidate"),
                usize::from(matches!(fault, "affected" | "wrong-admission"))
            );
            assert_eq!(count(&calls, "check-invocation-v1"), 0);
            assert_eq!(
                count(&calls, "check-documents-v1"),
                usize::from(fault == "wrong-admission")
            );
            assert_eq!(
                count(&calls, "base-tree-recheck"),
                usize::from(fault == "base-read")
            );
            assert_eq!(count(&calls, "source-plan-v1"), 0);
            assert_eq!(count(&calls, "execute-plan-v1"), 0);
        }
        f.finish();
    }

    #[test]
    fn cli_diagnostics_require_a_complete_ready_frame_and_matching_exit() {
        let f = Fixture::new("cli-events");
        fs::write(f.root.join(".chrono-harness/logging.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(HOST, f.root.join(".chrono-harness/bin/chrono-diagnostics"))
            .unwrap();
        for (fault, cause) in [
            ("truncated", "incomplete diagnostics ready reply"),
            ("bad-json", "EOF while parsing an object"),
            ("denied", "invalid diagnostics ready reply"),
            ("extra", "invalid diagnostics ready reply"),
        ] {
            let (out, calls) = f.cli(fault, 2);
            assert!(out.stdout.is_empty());
            assert!(
                String::from_utf8_lossy(&out.stderr)
                    .starts_with(&format!("chrono-diagnostics: {cause}")),
                "{out:?}"
            );
            assert_eq!(calls, ["cli-events-v1"]);
        }
        let (out, calls) = f.cli("denied-closed", 2);
        assert!(out.stdout.is_empty());
        assert_eq!(calls, ["cli-events-v1"]);
        for (fault, code, expected) in [
            ("", 0, "passed"),
            ("cli-carrier", 0, "passed"),
            ("post", 1, "failed"),
            ("cli-exit", 2, "passed"),
        ] {
            let (out, calls) = f.cli(fault, code);
            let response: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(response["status"], expected, "{response}");
            assert!(count(&calls, "cli-event") > 0);
            assert_eq!(
                count(&calls, "cli-carrier"),
                usize::from(fault == "cli-carrier")
            );
            assert_eq!(
                calls.last().unwrap(),
                if code == 1 {
                    "cli-exit-1"
                } else {
                    "cli-exit-0"
                }
            );
            if code == 2 {
                assert_eq!(
                    out.stderr,
                    b"chrono-diagnostics: diagnostics returned exit status: 7 for judge exit 0\n"
                );
            }
        }
        f.finish();
    }

    #[test]
    fn cli_trace_reports_native_stderr_acknowledgments_and_preserves_results() {
        let mut f = Fixture::new("trace-sink");
        f.policy("execution_diagnostics", json!("chrono-log-stderr/v1"));
        std::os::unix::fs::symlink(HOST, f.root.join(".chrono-harness/bin/chrono-diagnostics"))
            .unwrap();
        let input = serde_json::to_vec(&f.request).unwrap();
        let (open, calls) = f.launch(&[], &input, false, "trace-write");
        assert_eq!(open.status.code(), Some(0), "{open:?} {calls:?}");
        assert_eq!(open.stderr, b"trace record\n");
        assert_eq!(count(&calls, "write-ok"), 1);
        assert_eq!(count(&calls, "flush-ok"), 1);
        assert_eq!(count(&calls, "trace-finished"), 1);
        let passed: Value = serde_json::from_slice(&open.stdout).unwrap();
        assert_eq!(passed["status"], "passed");
        let (closed, calls) = f.launch(&[], &input, false, "trace-closed");
        assert_eq!(closed.status.code(), Some(1), "{closed:?} {calls:?}");
        assert_eq!(count(&calls, "write-refused"), 1);
        assert_eq!(count(&calls, "trace-finished"), 0);
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        let failed: Value = serde_json::from_slice(&closed.stdout).unwrap();
        assert_eq!(failed["status"], "failed");
        let errors = failed["evidence"]["diagnostic_errors"].as_array().unwrap();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0]["error"]["native_code"], 9);
        let (last, prior) = failed["results"].as_array().unwrap().split_last().unwrap();
        assert_eq!(last["id"], "ci.execution-diagnostics");
        assert_eq!(last["status"], "failed");
        assert_eq!(prior, passed["results"].as_array().unwrap());
        f.finish();
    }

    #[test]
    fn late_errors_preserve_business_results_and_all_three_sources_in_order() {
        let mut f = Fixture::new("late-errors");
        let (plain, calls) = f.judge(&f.request, "");
        assert_eq!(count(&calls, "trace-events-v1"), 0);
        assert_eq!(plain["status"], "passed");
        f.policy("execution_diagnostics", json!("chrono-log-stderr/v1"));
        std::os::unix::fs::symlink(HOST, f.root.join(".chrono-harness/bin/chrono-diagnostics"))
            .unwrap();
        let (failed, calls) = f.judge(&f.request, "late-errors");
        assert_eq!(count(&calls, "trace-events-v1"), 1);
        assert_eq!(count(&calls, "trace-finished"), 1);
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        assert_eq!(failed["status"], "failed", "{failed}");
        let (last, prior) = failed["results"].as_array().unwrap().split_last().unwrap();
        assert_eq!(prior, plain["results"].as_array().unwrap());
        assert_eq!(last["id"], "ci.execution-diagnostics");
        assert_eq!(last["status"], "failed");
        assert_eq!(
            failed["evidence"]["executed"],
            plain["evidence"]["executed"]
        );
        assert_eq!(plain["evidence"]["git_facts"], f.data["facts"]);
        assert!(failed["evidence"].get("git_facts").is_none());
        let errors = failed["evidence"]["diagnostic_errors"].as_array().unwrap();
        assert_eq!(errors.len(), 4, "{errors:?}");
        for (row, code) in errors.iter().zip([
            "E_LOG_PROTOCOL",
            "E_GIT_FACTS",
            "E_PROJECT_TRACE",
            "E_PROJECT_TRACE",
        ]) {
            assert_eq!(row["error"]["code"], code);
        }
        assert!(
            errors[0]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("late diagnostic error")
        );
        assert_eq!(
            errors[1]["error"]["message"],
            "chrono-harness git-facts-v1 exit status: 9"
        );
        assert_eq!(errors[2]["error"]["message"], "first project error");
        assert_eq!(
            errors[3]["error"]["message"],
            "unexpected project execution diagnostic: second project error"
        );
        f.finish();
    }

    #[test]
    fn trace_setup_blocks_execution_and_late_errors_preserve_executed_rows() {
        let mut f = Fixture::new("trace-events");
        f.policy("execution_diagnostics", json!("chrono-log-stderr/v1"));
        std::os::unix::fs::symlink(HOST, f.root.join(".chrono-harness/bin/chrono-diagnostics"))
            .unwrap();
        for fault in ["", "trace-ready", "trace-exit", "trace-stderr"] {
            let (result, calls) = f.judge(&f.request, fault);
            assert_eq!(count(&calls, "trace-events-v1"), 1, "{result}");
            let ready = fault != "trace-ready";
            assert_eq!(
                count(&calls, "execute-plan-v1"),
                usize::from(ready),
                "{calls:?} {result}"
            );
            assert_eq!(count(&calls, "trace-event") > 0, ready);
            assert_eq!(count(&calls, "trace-finished"), usize::from(ready));
            assert_eq!(
                result["evidence"]["executed"].as_array().unwrap().len(),
                if ready { 2 } else { 0 }
            );
            assert_eq!(
                result["status"],
                if fault.is_empty() { "passed" } else { "failed" },
                "{result}"
            );
            if !fault.is_empty() {
                let error = &result["evidence"]["diagnostic_errors"][0]["error"];
                assert_eq!(error["code"], "E_LOG_PROTOCOL");
                let message = error["message"].as_str().unwrap();
                match fault {
                    "trace-ready" => assert_eq!(message, "missing diagnostics ready reply"),
                    "trace-stderr" => assert!(message.contains("late diagnostic error")),
                    _ => assert!(
                        message.contains("diagnostics process") && message.contains("stderr")
                    ),
                }
            }
        }
        f.finish();
    }

    #[test]
    fn isolated_routes_and_projects_preserve_the_inherited_lease() {
        let f = Fixture::new("inherited-lease");
        let (reply, calls) = f.judge(&f.request, "inherited");
        assert_eq!(reply["status"], "passed", "{reply} {calls:?}");
        for name in ["prepare-scoped-plan-v1", "execute-plan-v1"] {
            assert_eq!(count(&calls, &format!("lease:{name}")), 1, "{calls:?}");
        }
        f.finish();
    }

    #[test]
    fn manifest_descriptors_reach_evidence_and_routes_only_after_a_complete_transfer() {
        let mut f = Fixture::new("manifest-descriptors");
        f.policy("report_publication", json!("fixture-reference"));
        f.data["reference"] = json!(true);
        let (unit, _) = f.judge(&f.request, "");
        assert_eq!(unit["status"], "passed");
        for (fault, cause) in [
            ("lease-marker", "invalid retained descriptor transfer"),
            ("lease-short", "incomplete retained descriptor transfer"),
        ] {
            let (rejected, calls) = f.collect(&unit, fault);
            assert_eq!(rejected["status"], "failed", "{rejected} {calls:?}");
            assert!(
                rejected["results"].to_string().contains(cause),
                "{rejected} {calls:?}"
            );
            assert_eq!(count(&calls, "lease-sent"), 1, "{calls:?}");
            let transfer = calls.iter().position(|x| x == "retain-read").unwrap();
            assert_eq!(
                count(&calls[transfer..], "scoped-reference-publication"),
                0,
                "{calls:?}"
            );
            assert_eq!(count(&calls, "check-scoped-plan-v1"), 0, "{calls:?}");
        }
        let (accepted, calls) = f.collect(&unit, "lease");
        assert_eq!(accepted["status"], "passed", "{accepted} {calls:?}");
        let transfer = calls.iter().position(|x| x == "retain-read").unwrap();
        assert_eq!(
            count(&calls[..transfer], "lease:scoped-reference-publication"),
            0
        );
        let after = &calls[transfer..];
        assert_eq!(count(after, "scoped-reference-publication"), 2, "{calls:?}");
        assert_eq!(
            count(after, "lease:scoped-reference-publication"),
            2,
            "{calls:?}"
        );
        assert_eq!(count(after, "lease:check-scoped-plan-v1"), 1, "{calls:?}");
        let (mixed, calls) = f.collect(&unit, "lease-both");
        assert_eq!(mixed["status"], "passed", "{mixed} {calls:?}");
        assert_eq!(count(&calls, "lease:check-scoped-plan-v1"), 1, "{calls:?}");
        f.finish();
    }

    #[test]
    fn preparation_rejection_precedes_ambiguous_response_and_process_restore() {
        let mut f = Fixture::new("restore-order");
        f.policy("report_publication", json!("fixture-reference"));
        f.data["reference"] = json!(true);
        f.request["observations"] = json!({"preparation":{"request":{},
            "result":{"schema":"prepared","request_sha256":"digest","source":"check","profile":"profile",
            "base":f.data["base"],"candidate":f.data["head"],"scope":f.request["scope"],
            "initial":false,"evidence":{},"originals":[]}}});
        let (output, _) = f.cli("", 0);
        let unit: Value = serde_json::from_slice(&output.stdout).unwrap();
        let mut conflict = unit.clone();
        conflict["evidence"]["git_facts"] = f.data["facts"].clone();
        conflict["evidence"]["git_facts_original"] =
            json!({"path":"unused","sha256":"a".repeat(64)});
        let conflict = serde_json::to_vec(&conflict).unwrap();
        for (fault, expected) in [
            ("stored-path", "original report path mismatch: ci"),
            ("stored-schema", "unit transport failed: ci"),
            ("stored-failure", "unit transport failed: ci"),
            ("binding-refused", "portable binding refused"),
            (
                "wrong-unit",
                "original preparation scope differs from collected unit",
            ),
            (
                "ambiguous",
                "retained-stream report cannot contain a separate response",
            ),
            ("process-refused", "stream recovery refused"),
            ("conflict", "conflicting or invalid retained Git facts"),
            ("", ""),
        ] {
            let wrong = matches!(fault, "wrong-unit" | "binding-refused");
            f.request["observations"]["preparation"]["result"]["scope"]["unit"] =
                if wrong { json!("other") } else { json!("ci") };
            let separate = wrong || fault == "ambiguous";
            let report = f.save_report(
                &unit,
                if expected.is_empty() {
                    &output.stdout
                } else {
                    &conflict
                },
                if separate { "ambiguous" } else { fault },
            );
            let (reply, calls) = f.aggregate(vec![report], fault);
            let stages: Vec<_> = calls
                .iter()
                .map(String::as_str)
                .filter(|s| {
                    matches!(
                        *s,
                        "validate-portable-binding" | "restore-scoped-process" | "expand-record"
                    )
                })
                .collect();
            if expected.is_empty() {
                assert_eq!(reply["status"], "passed", "{reply}");
                assert_eq!(
                    stages,
                    [
                        "validate-portable-binding",
                        "restore-scoped-process",
                        "expand-record",
                        "expand-record"
                    ]
                );
            } else {
                assert_eq!(reply["status"], "failed", "{reply}");
                assert!(reply["results"].to_string().contains(expected), "{reply}");
                if fault.starts_with("stored-") {
                    assert!(stages.is_empty(), "{stages:?}");
                } else if separate {
                    assert_eq!(stages, ["validate-portable-binding"]);
                } else {
                    assert_eq!(
                        stages,
                        ["validate-portable-binding", "restore-scoped-process"]
                    );
                }
            }
        }
        f.finish();
    }

    #[test]
    fn referenced_report_replays_stdout_only_after_checking_original_bytes() {
        let mut f = Fixture::new("reference");
        // The runner owns the meaning of the policy token.
        f.policy("report_publication", json!("fixture-reference"));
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
        assert_eq!(count(&calls, "resolve-original"), 1);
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
    fn project_reply_checks_selection_then_both_lists_before_ranking_gaps() {
        let mut f = Fixture::new("project-gaps");
        let reject = |f: &Fixture, fault: &str, expected: &str| {
            let (response, calls) = f.judge(&f.request, fault);
            assert_eq!(response["status"], "failed", "{fault} {response}");
            let cause = response["results"][0]["cause"].as_str().unwrap();
            assert!(cause.contains(expected), "{fault} {response}");
            assert_eq!(
                cause.contains("E_VERUS_COVERAGE"),
                expected.contains("E_VERUS_COVERAGE")
            );
            assert_eq!(count(&calls, "execute-plan-v1"), 1);
            for op in ["bind-operation-output", "compact-process"] {
                assert_eq!(count(&calls, op), 0, "{fault} {calls:?}");
            }
        };
        reject(
            &f,
            "reply-selection",
            "projects returned a different plan or test selection",
        );
        reject(&f, "reply-order", "unexpected operation or receipt build");
        reject(&f, "reply-blocked", "unexpected operation or receipt build");
        reject(&f, "terminal-bad", "receipt mismatch");
        reject(&f, "terminal-exit", "project failure after execution");
        let (result, calls) = f.judge(&f.request, "terminal-valid");
        assert_eq!(result["status"], "passed", "{result}");
        assert_eq!(count(&calls, "execute-plan-v1"), 1);
        reject(
            &f,
            "reply-ordinary",
            "E_RECEIPT_MISMATCH: no receipt for build",
        );
        reject(
            &f,
            "reply-empty",
            r#"missing project operations {"build", "check"}"#,
        );

        // A proof-bearing operation in the returned, bound plan takes
        // precedence even when the ordinary build receipt is absent first.
        let contract = json!({"version":"0.2026.12.06.d8ac11a","commit":"d8ac11accc6e2977d3f2b528d81cca437b47f18f"});
        f.data["documents"]["projects"]["projects"][0]["actions"]["check"]["output_contract"] =
            contract.clone();
        f.data["methods"]["check"][0]["output_contract"] = contract.clone();
        f.data["order"]["operations"][1]["method"]["output_contract"] = contract;
        reject(
            &f,
            "reply-both",
            "E_VERUS_COVERAGE: E_RECEIPT_MISMATCH: no receipt for check",
        );
        reject(
            &f,
            "reply-omitted",
            r#"E_VERUS_COVERAGE: E_PLAN_BINDING: missing project operations {"check"}"#,
        );
        f.finish();
    }

    fn assert_compact_cleanup(calls: &[String]) {
        let events: Vec<_> = calls
            .iter()
            .map(String::as_str)
            .filter(|line| line.starts_with("compact-") && *line != "compact-process")
            .collect();
        assert_eq!(
            events,
            ["compact-eof", "compact-tail-written", "compact-reaped"]
        );
    }

    #[test]
    fn publication_includes_blocked_receipts_and_preserves_provider_order() {
        let f = Fixture::new("blocked-receipts");
        for (fault, names) in [
            ("reply-none", vec![]),
            ("reply-tail", vec!["check"]),
            ("reply-late", vec!["build", "check"]),
        ] {
            let (response, calls) = f.judge(&f.request, fault);
            assert_eq!(response["status"], "failed", "{fault} {response}");
            let results = response["results"].as_array().unwrap();
            assert_eq!(results[1]["id"], "build");
            assert_eq!(results[1]["cause"], "build stopped");
            assert_eq!(results[2]["id"], "check");
            assert_eq!(results[2]["status"], "blocked");
            assert_eq!(results[2]["cause"], "waiting for build");
            assert_eq!(count(&calls, "compact-process"), names.len());
            let entries = response["evidence"]["executed"].as_array().unwrap();
            assert_eq!(entries.len(), names.len());
            for (entry, operation) in entries.iter().zip(names) {
                assert_eq!(entry["operation"], operation);
                assert_eq!(entry["receipt"]["operation"], operation);
            }
        }
        let (failed, calls) = f.judge(&f.request, "reply-late-fault");
        assert_eq!(failed["status"], "failed");
        assert_eq!(failed["results"][0]["cause"], "blocked compact refused");
        assert_eq!(count(&calls, "compact-process"), 2);
        assert_eq!(failed["evidence"]["executed"], json!([]));
        assert_compact_cleanup(&calls);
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
            if fault == "compact" {
                assert_eq!(result["results"][0]["cause"], expected);
                assert_eq!(count(&calls, "compact-process"), 1);
                assert_compact_cleanup(&calls);
            }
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
    fn changed_source_binding_stops_execution_and_preserves_prior_observations() {
        let mut f = Fixture::new("source-binding");
        f.data["facts"]["processes_extra"] = Value::Null;
        f.data["transition_facts"] = json!({"environment":{"inherited":{}},"processes_extra":null,
            "processes":["registered"]});
        f.data["source_facts"] = json!({"environment":{"inherited":{}},"processes":["unbound"]});
        let (reply, calls) = f.judge(&f.request, "");
        assert_eq!(reply["status"], "failed", "{calls:?} {reply}");
        assert!(
            reply["results"]
                .to_string()
                .contains("E_GIT_FACTS: external command observed a different Git binding"),
            "{reply}"
        );
        let mut expected = f.data["facts"].clone();
        expected["processes"] = json!(["reader", "registered"]);
        assert_eq!(reply["evidence"]["git_facts"], expected);
        assert_eq!(count(&calls, "source-plan-v1"), 1);
        assert_eq!(count(&calls, "execute-plan-v1"), 0);
        f.finish();
    }

    #[test]
    fn scoped_queries_stop_on_unit_lookup_checkout_or_reader_failure() {
        let f = Fixture::new("query-errors");
        for (op, fault, message, checkouts, observations) in [
            ("schedule", "required-refused", "unit lookup refused", 0, 2),
            ("collect", "required-refused", "unit lookup refused", 1, 2),
            (
                "collect",
                "post",
                "dirty tracked candidate inputs/index",
                2,
                2,
            ),
            (
                "schedule",
                "reader-exit",
                "chrono-harness git-facts-v1",
                0,
                3,
            ),
            (
                "collect",
                "reader-exit",
                "chrono-harness git-facts-v1",
                2,
                3,
            ),
        ] {
            let mut request = json!({"operation":op,"base":f.data["base"],"candidate":f.data["head"],
                "profile":"profile","initial":false});
            if op == "collect" {
                request["manifest"] = json!(MANIFEST);
            }
            let bytes = serde_json::to_vec(&json!({"entry":"query","request":request})).unwrap();
            let (output, calls) = f.launch(&["drive"], &bytes, false, fault);
            assert!(
                output.status.success() && output.stderr.is_empty(),
                "{calls:?} {output:?}"
            );
            let reply: Result<Value, String> = serde_json::from_slice(&output.stdout).unwrap();
            let error = reply.unwrap_err();
            if fault == "reader-exit" {
                assert!(
                    error.starts_with(message) && error.ends_with('9'),
                    "{error}"
                );
            } else {
                assert_eq!(error, message);
            }
            assert_eq!(count(&calls, "required-units"), 1, "{calls:?}");
            assert_eq!(count(&calls, "checkout-excluding"), checkouts, "{calls:?}");
            assert_eq!(count(&calls, "observation"), observations, "{calls:?}");
            assert_eq!(count(&calls, "execute-plan-v1"), 0);
        }
        f.finish();
    }

    #[test]
    fn full_provider_gates_precede_git_and_bound_the_actual_migration_report() {
        let f = Fixture::new("provider-gates");
        let request = json!({"operation":"full-collect","profile":"profile","context":"ctx",
            "base":f.data["base"],"candidate":f.data["head"],
            "scope":{"kind":"collect","manifest":MANIFEST}});
        let launch = |body: &Value, fault: &str, expected: &str| {
            let input = serde_json::to_vec(body).unwrap();
            let (out, calls) = f.launch(&["requirements-v1"], &input, false, fault);
            assert_eq!(out.status.code(), Some(2), "{out:?} {calls:?}");
            assert!(out.stdout.is_empty());
            assert_eq!(
                String::from_utf8_lossy(&out.stderr),
                format!("E_REQUIREMENTS: {expected}\n"),
                "{calls:?}"
            );
            assert_eq!(count(&calls, "source-plan-v1"), 0);
            assert_eq!(count(&calls, "execute-plan-v1"), 0);
            calls
        };
        let mut bad = request.clone();
        bad["profile"] = json!("../profile");
        bad["context"] = json!("../ctx");
        for key in ["profile", "ctx"] {
            let calls = launch(&bad, "", &format!("invalid relative path: \"../{key}\""));
            assert_eq!(count(&calls, "full-execution-units"), 0);
            assert_eq!(count(&calls, "git-facts-v1"), 0);
            bad["profile"] = json!("profile");
        }
        for (fault, error) in [
            (
                "no-registration",
                "full provider requires registered full units",
            ),
            ("no-report-limit", "full report bound"),
        ] {
            let calls = launch(&request, fault, error);
            assert_eq!(count(&calls, "full-execution-units"), 1);
            assert_eq!(count(&calls, "git-facts-v1"), 0);
            assert_eq!(count(&calls, "retain-read"), 0);
        }
        fs::write(f.root.join(UNIT), b"two").unwrap();
        for (fault, error, reads) in [
            (
                "missing-provider",
                "migration unit missing provider registration".to_string(),
                0,
            ),
            (
                "short-report-limit",
                format!("bounded collection input rejected: {UNIT}"),
                1,
            ),
        ] {
            let calls = launch(&request, fault, &error);
            assert_eq!(count(&calls, "git-facts-v1"), 1);
            assert_eq!(count(&calls, "retain-read"), reads);
        }
        f.finish();
    }

    #[test]
    fn collection_stops_on_the_first_rejected_obligation_plan_or_source() {
        let mut f = Fixture::new("collection-stages");
        f.data["expected_affected"] = json!(["file:src.rs"]);
        let request = json!({"operation":"full-collect","profile":"profile","context":"ctx",
            "base":f.data["base"],"candidate":f.data["head"],
            "scope":{"kind":"collect","manifest":MANIFEST}});
        fs::write(f.root.join(UNIT), b"only selected report").unwrap();
        let input = serde_json::to_vec(&request).unwrap();
        let stages = [
            "validate-request",
            "impact-views-v1",
            "retain-read",
            "impact-views-v1",
            "collection-tests-v1",
            "collected-selection-v1",
            "full-operations-v1",
            "source-plan-v1",
            "required-units",
        ];
        for (fault, through, message) in [
            (
                "collection-blocked",
                5,
                r#"blocked full obligations: [{"code":"X","level":"error","message":"blocked","delta_refs":[],"causes":[]}]"#,
            ),
            (
                "collected-selection-v1",
                6,
                "chrono-judge-routes collected-selection-v1 exited 17: collection refused",
            ),
            (
                "full-operations-v1",
                7,
                "chrono-judge-routes full-operations-v1 exited 17: collection refused",
            ),
            (
                "source-plan-v1",
                8,
                "chrono-judge-routes source-plan-v1 exited 17: schedule refused",
            ),
            ("collection-lookup", 9, "unit lookup refused"),
            ("", 9, ""),
        ] {
            let (out, calls) = f.launch(&["requirements-v1"], &input, false, fault);
            let actual: Vec<_> = calls
                .iter()
                .map(String::as_str)
                .filter(|name| stages.contains(name))
                .collect();
            assert_eq!(actual, &stages[..through], "{fault} {calls:?} {out:?}");
            assert_eq!(count(&calls, "execute-plan-v1"), 0);
            if message.is_empty() {
                assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
                let result: Value = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(result["filemap_git_facts"], json!({"filemap":true}));
                assert_eq!(result["global_selected"], json!(["test:app"]));
                assert_eq!(result["required_units"], json!(["ci"]));
            } else {
                assert_eq!(out.status.code(), Some(2), "{fault} {out:?}");
                assert!(out.stdout.is_empty(), "{fault} {out:?}");
                assert_eq!(
                    String::from_utf8_lossy(&out.stderr),
                    format!("E_REQUIREMENTS: {message}\n"),
                    "{fault}"
                );
            }
        }
        f.finish();
    }

    #[test]
    fn full_requirements_bind_all_keys_before_plans_and_plans_before_units() {
        let mut f = Fixture::new("full-plan-order");
        let request = json!({"operation":"full-schedule","base":f.data["base"],
            "candidate":f.data["head"],"profile":"profile"});
        let bytes = serde_json::to_vec(&request).unwrap();
        let plan = "E_PLAN_BINDING: routes selected different test plans";
        let declaration = f.data["order"]["selected"]["test:app"].clone();
        f.data["documents"]["map"]["execution_plans"]["test:app"]["operation_bounds"] = json!({});
        f.data["facts"]["environment"]["inherited"] = json!({"PATH":null,"EMPTY":""});
        let (out, calls) = f.launch(
            &["requirements-v1", "--full-evidence"],
            &bytes,
            false,
            "remove-path",
        );
        assert!(
            out.status.success() && out.stderr.is_empty(),
            "{out:?} {calls:?}"
        );
        let reply: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(reply["global_selected"], json!(["test:app"]));
        assert_eq!(reply["required_units"], json!(["ci"]));
        let stages = [
            "ci-transition-v1",
            "endpoint-tests",
            "global-selection",
            "full-execution-units",
            "full-operations-v1",
            "required-units",
            "source-plan-v1",
        ];
        assert_eq!(reply["changed_paths"], json!(["src.rs"]));
        assert_eq!(reply["filemap_git_facts"], json!({"filemap":true}));
        assert_eq!(
            reply["input_scope"],
            "git-and-declarations; final-effective-input-admission-required"
        );
        let visited: Vec<_> = calls
            .iter()
            .map(String::as_str)
            .filter(|s| stages.contains(s))
            .collect();
        assert_eq!(visited, stages);
        f.data["facts"]["environment"]["inherited"] = json!({});
        for (fault, through, error) in [
            (
                "ci-transition-v1",
                1,
                "chrono-judge-registration ci-transition-v1 exited 17: schedule refused",
            ),
            (
                "schedule-blocked",
                2,
                r#"blocked full scheduling obligations: [{"code":"X","level":"error","message":"blocked","delta_refs":[],"causes":[]}]"#,
            ),
            (
                "global-selection",
                3,
                "chrono-judge-routes global-selection exited 17: schedule refused",
            ),
            ("no-registration", 4, "full scheduling units missing"),
            (
                "source-plan-v1",
                7,
                "chrono-judge-routes source-plan-v1 exited 17: schedule refused",
            ),
            ("schedule-no-paths", 7, "missing FILEMAP scheduling paths"),
        ] {
            let (out, calls) = f.launch(&["requirements-v1"], &bytes, false, fault);
            assert_eq!(out.status.code(), Some(2), "{fault} {out:?} {calls:?}");
            assert!(out.stdout.is_empty());
            assert_eq!(
                String::from_utf8_lossy(&out.stderr),
                format!("E_REQUIREMENTS: {error}\n"),
                "{fault} {calls:?}"
            );
            let visited: Vec<_> = calls
                .iter()
                .map(String::as_str)
                .filter(|s| stages.contains(s))
                .collect();
            assert_eq!(visited, &stages[..through], "{fault} {calls:?}");
        }
        let reject = |f: &Fixture, input: &[u8], fault: &str, expected: &str, lookups: usize| {
            let (out, calls) = f.launch(&["requirements-v1"], input, false, fault);
            assert_eq!(out.status.code(), Some(2), "{out:?} {calls:?}");
            assert!(out.stdout.is_empty());
            assert_eq!(
                String::from_utf8_lossy(&out.stderr),
                format!("E_REQUIREMENTS: {expected}\n"),
                "{calls:?}"
            );
            assert_eq!(count(&calls, "full-operations-v1"), 1);
            assert_eq!(count(&calls, "required-units"), lookups);
            assert_eq!(count(&calls, "source-plan-v1"), 0);
        };
        reject(&f, &bytes, "required-refused", "unit lookup refused", 1);
        let mut collection = request.clone();
        collection["operation"] = json!("full-collect");
        collection["context"] = json!("ctx");
        collection["scope"] = json!({"kind":"collect","manifest":MANIFEST});
        fs::write(f.root.join(UNIT), b"migration input").unwrap();
        reject(
            &f,
            &serde_json::to_vec(&collection).unwrap(),
            "unexpected-assignment",
            "E_UNIT_ASSIGNMENT: routes returned different required units",
            0,
        );
        let mut invalid = declaration.clone();
        invalid.as_object_mut().unwrap().remove("operations");
        let mut different = declaration.clone();
        different["output_limit_bytes"] = json!(513);
        f.data["order"]["selected"]["test:b"] = declaration;
        f.data["documents"]["map"]["execution_plans"]["test:app"] = invalid.clone();
        reject(&f, &bytes, "", plan, 0);
        f.data["full_selection"] = json!(["test:app", "test:b"]);
        f.data["documents"]["map"]["execution_plans"]["test:b"] = different.clone();
        reject(&f, &bytes, "", "missing field `operations`", 0);
        f.data["documents"]["map"]["execution_plans"] =
            json!({"test:app":different,"test:b":invalid});
        reject(&f, &bytes, "", plan, 0);
        f.finish();
    }

    #[test]
    fn collection_checks_runner_before_validation_and_always_closes_git() {
        let f = Fixture::new("coordinate-close");
        let alias = f.root.join("linked-parent");
        std::os::unix::fs::symlink(".chrono-harness/bin", &alias).unwrap();
        let parent_error = format!("symlink path is not allowed: {}", alias.display());
        let unresolved = f.root.join("missing-runner");
        let missing_error = fs::canonicalize(&unresolved).unwrap_err().to_string();

        let scope = json!({"kind":"collect","manifest":MANIFEST});
        let mut observed = Vec::new();
        let mut expected = Vec::new();
        for input in [
            json!({"entry":"prepared","request":{"schema":"prepared","request_sha256":"digest",
                "source":"check","profile":"profile","base":f.data["base"],"candidate":f.data["head"],
                "scope":scope,"initial":false,"evidence":{},"originals":[],
                "context":{"path":"ctx","raw":[],"sha256":"a","semantic_digest":"b"}}}),
            json!({"entry":"query","request":{"operation":"full-collect","profile":"profile",
                "base":f.data["base"],"candidate":f.data["head"],"scope":scope,"context":"ctx"}}),
        ] {
            let mismatch = "E_EXECUTABLE_BINDING: registered collection runner differs";
            for (fault, reason) in [
                ("runner-missing", "registered runner path"),
                ("runner-linked-parent", parent_error.as_str()),
                ("runner-unresolved", missing_error.as_str()),
                ("runner-relative", "invalid relative path: \"../runner\""),
                ("runner-moved", mismatch),
                ("runner-changed", mismatch),
                ("runner-refused", "collection validation refused"),
                ("coordinates-only", "missing field `request_id`"),
                (
                    "coordinates-exit",
                    "chrono-harness git-facts-v1 exit status: 9",
                ),
                (
                    "coordinates-trailing",
                    "E_PROTOCOL: trailing Git facts reply",
                ),
            ] {
                let (output, calls) =
                    f.launch(&["drive"], input.to_string().as_bytes(), false, fault);
                assert_eq!(output.status.code(), Some(0), "{output:?} {calls:?}");
                assert!(output.stderr.is_empty(), "{output:?}");
                for op in ["git-facts-v1", "prepared-collection"] {
                    assert_eq!(count(&calls, op), 1, "{fault} {calls:?}");
                }
                assert_eq!(
                    count(&calls, "coordinates-eof"),
                    usize::from(fault.starts_with("coordinates-"))
                );
                assert_eq!(
                    count(&calls, "validate-request"),
                    usize::from(fault == "runner-refused"),
                    "{calls:?}"
                );
                for op in ["provide-originals", "source-plan-v1", "impact-views-v1"] {
                    assert_eq!(count(&calls, op), 0, "{fault} {calls:?}");
                }
                observed.push(serde_json::from_slice::<Value>(&output.stdout).unwrap());
                expected.push(json!({"Err":reason}));
            }
        }
        assert_eq!(observed, expected);
        f.finish();
    }

    #[test]
    fn requirements_cli_replies_match_and_bad_file_requests_stop_before_queries() {
        let f = Fixture::new("requirements-transfer");
        let args = ["requirements-v1", "--full-evidence"];
        let mut input =
            serde_json::to_vec(&json!({"operation":"full-schedule","base":f.data["base"],
            "candidate":f.data["head"],"profile":"profile"}))
            .unwrap();
        input.resize(512, b' ');
        let (plain, _) = f.launch(&args, &input, false, "");
        assert!(
            plain.status.success() && plain.stdout.len() > 128,
            "{plain:?}"
        );
        for (req, rep) in [(128, 128), (512, 128), (128, 1 << 20), (512, 1 << 20)] {
            let exchange =
                chrono_bulk::Exchange::new(args[0], &input, req, rep, 1 << 20, 1 << 20).unwrap();
            let wire = exchange.input(&input);
            assert_eq!(wire == input, req == 512);
            let (out, calls) = f.launch_with(&args, wire, false, "", Some(&exchange));
            assert!(
                out.status.success() && out.stderr.is_empty(),
                "{out:?} {calls:?}"
            );
            assert_eq!(
                out.stdout.starts_with(chrono_bulk::RECEIPT_PREFIX),
                rep == 128
            );
            assert_eq!(exchange.finish(out.stdout).unwrap(), plain.stdout);
            assert_eq!(count(&calls, "ci-transition-v1"), 1);
        }
        for size in [512, 1_048_577] {
            input.resize(size, b' ');
            let exchange =
                chrono_bulk::Exchange::new(args[0], &input, 128, 128, 2 << 20, 1 << 20).unwrap();
            let mut wire = exchange.input(&input).to_vec();
            if size == 512 {
                wire[30] ^= 1;
            }
            let (out, calls) = f.launch_with(&args, &wire, false, "", Some(&exchange));
            assert_eq!(out.status.code(), Some(2), "{out:?}");
            assert!(
                out.stdout.is_empty() && out.stderr.starts_with(b"E_REQUIREMENTS: "),
                "{out:?}"
            );
            assert_eq!(count(&calls, "git-facts-v1"), 0);
        }
        f.finish();
    }

    #[test]
    fn full_requirements_keep_selection_when_escaped_originals_cross_the_runner_bound() {
        let f = Fixture::new("large-originals");
        fs::write(f.root.join(UNIT), b"selected original").unwrap();
        for operation in ["full-schedule", "full-collect"] {
            let mut request = json!({"operation":operation,"profile":"profile",
                "base":f.data["base"],"candidate":f.data["head"]});
            if operation == "full-collect" {
                request["context"] = json!("ctx");
                request["scope"] = json!({"kind":"collect","manifest":MANIFEST});
            }
            let started = std::time::Instant::now();
            let (reply, calls) = f.run(
                json!({"entry":"query","request":request}),
                "large-originals",
            );
            let elapsed = started.elapsed();
            let measurements: Vec<_> = calls
                .iter()
                .filter(|s| {
                    s.starts_with("wire ") || s.starts_with("body ") || s.starts_with("reply ")
                })
                .collect();
            eprintln!("{operation} {elapsed:?} {measurements:?}");
            assert_eq!(reply["global_selected"], json!(["test:app"]));
            assert_eq!(reply["required_units"], json!(["ci"]));
            assert_eq!(count(&calls, "execute-plan-v1"), 0);
            assert_eq!(count(&calls, "source-plan-v1"), 1);
            let sizes = |prefix: &str| {
                calls
                    .iter()
                    .filter_map(|line| line.strip_prefix(prefix))
                    .map(|n| n.parse::<usize>().unwrap())
                    .collect::<Vec<_>>()
            };
            if operation == "full-collect" {
                assert_eq!(sizes("wire impact-views-v1 "), [80, 80]);
                assert!(
                    sizes("body impact-views-v1 ")
                        .iter()
                        .all(|&n| n > 67_108_864)
                );
                assert_eq!(count(&calls, "impact-views-v1"), 2);
                assert_eq!(count(&calls, "retain-read"), 1);
            } else {
                assert_eq!(
                    sizes("wire ci-transition-v1 "),
                    sizes("body ci-transition-v1 ")
                );
                assert_eq!(count(&calls, "ci-transition-v1"), 1);
            }
        }
        f.finish();
    }

    #[test]
    fn requirements_bind_both_endpoints_and_request_only_the_migration_original() {
        let mut f = Fixture::new("requirements");
        let binding = json!({"environment":{"inherited":{}},"processes_extra":null,
            "nested":{"processes":["private"]},"z":[3,4]});
        let facts = |processes: Value| {
            let mut value = binding.clone();
            value["processes"] = processes;
            value
        };
        f.data["facts"] = facts(json!(["reader"]));
        f.data["after_clean"] = facts(json!(["reader", "rechecked"]));
        f.data["transition_facts"] = facts(json!(["old", "new"]));
        f.data["needed_facts"] = facts(json!(["needed"]));
        f.data["ready_facts"] = facts(json!(["migrated"]));
        f.data["source_facts"] = facts(json!(["source", "routes"]));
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
                    let mut expected = f.request.clone();
                    expected["observations"] = json!({});
                    if operation == "collect" {
                        request["manifest"] = json!(MANIFEST);
                        expected["request_id"] = json!("collection-requirements");
                        expected["scope"] = scope.clone();
                    } else {
                        expected["protocol"] = json!("chrono-ci-judge/v1");
                        expected["request_id"] = json!("scheduling-requirements");
                        expected.as_object_mut().unwrap().remove("scope");
                    }
                    f.data["expected_query"] = expected;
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
            let config = if matches!(operation, "schedule" | "collect") {
                ".chrono-harness/config.json"
            } else {
                "profile"
            };
            f.data["expected_git"] = json!({"config":config, "git_facts":binding});
            let (reply,calls)=f.run(json!({"entry":entry,"request":request,"migration":{"schema":"chrono-full-collection/v1",
                "reports":[{"unit":"ci","path":UNIT,"sha256":hash(raw)}]}}),"");
            assert_eq!(
                reply["global_selected"],
                json!(["test:app"]),
                "{operation} {reply}"
            );
            assert_eq!(reply["required_units"], json!(["ci"]));
            let expected = match operation {
                "full-collect" | "prepared" => {
                    json!(["reader", "needed", "migrated", "source", "routes"])
                }
                "collect" => json!(["reader", "old", "new", "source", "routes", "rechecked"]),
                _ => json!(["reader", "old", "new", "source", "routes"]),
            };
            assert_eq!(reply["git_facts"], facts(expected), "{operation} {calls:?}");
            assert_eq!(count(&calls, "git-facts-v1"), 1);
            assert_eq!(count(&calls, "execute-plan-v1"), 0);
            assert_eq!(count(&calls, "source-plan-v1"), 1);
            if matches!(operation, "schedule" | "collect") {
                assert_eq!(count(&calls, "check-invocation-v1"), 1, "{calls:?}");
                assert_eq!(count(&calls, "required-units"), 1, "{calls:?}");
                assert_eq!(
                    reply["selection_explanation"]["closure"]["selected"],
                    json!(["test:app"])
                );
                assert_eq!(
                    reply.get("changed_paths").is_some(),
                    operation == "schedule"
                );
            }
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
                if operation == "full-collect" {
                    let (out, calls) = f.launch(
                        &["requirements-v1"],
                        &serde_json::to_vec(&request).unwrap(),
                        false,
                        "read-exit",
                    );
                    assert_eq!(count(&calls, "storage-eof-exit-9"), 1, "{calls:?}");
                    assert_eq!(out.status.code(), Some(2), "{out:?} {calls:?}");
                    assert!(out.stdout.is_empty());
                    assert_eq!(
                        String::from_utf8_lossy(&out.stderr),
                        format!("E_REQUIREMENTS: {LATE}\n")
                    );
                    assert_eq!(count(&calls, "impact-views-v1"), 1);
                    assert_eq!(count(&calls, "source-plan-v1"), 0);
                }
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
