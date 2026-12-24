#![allow(unexpected_cfgs)]
#[cfg(not(verus_keep_ghost))]
use chrono_judge_ci::consumption::{self, Endpoint};
#[cfg(not(verus_keep_ghost))]
use serde_json::{Value, json};
#[cfg(not(verus_keep_ghost))]
use std::collections::{BTreeMap, BTreeSet};

#[cfg(not(verus_keep_ghost))]
const UNITS: &str = ".chrono-harness/ci/units.json";
#[cfg(not(verus_keep_ghost))]
const STARTUP: &str = ".chrono-harness/ci/bootstrap-shared.json";
#[cfg(not(verus_keep_ghost))]
const CORE: &str = ".chrono-harness/ci/bootstrap-core.json";
#[cfg(not(verus_keep_ghost))]
const PREPARATION: &str = ".chrono-harness/ci/bootstrap-unit.json";
#[cfg(not(verus_keep_ghost))]
const CACHE: &str = ".chrono-harness/ci/bootstrap-cache.json";
#[cfg(not(verus_keep_ghost))]
const CHECK: &str = ".chrono-harness/ci/check.json";
#[cfg(not(verus_keep_ghost))]
const FM: &str = ".chrono-harness/FILEMAP.json";
#[cfg(not(verus_keep_ghost))]
const POLICY: &str = ".chrono-harness/git/macos-27.json";

#[cfg(not(verus_keep_ghost))]
fn host() -> Endpoint {
    let inputs: BTreeMap<String, Value> =
        serde_json::from_str(include_str!("fixtures/startup.json")).unwrap();
    let read = |path: &str| inputs[path].clone();
    Endpoint {
        adoption: read(CHECK)["policy"].get("causal_consumption").cloned(),
        filemap: read(FM),
        startup: Some(serde_json::from_value(read("startup_execution")).unwrap()),
        config: read(POLICY),
        config_paths: BTreeSet::from([POLICY.into()]),
        documents: [UNITS, STARTUP, CORE, CACHE, CHECK, PREPARATION]
            .into_iter()
            .map(|p| (p.into(), read(p)))
            .collect(),
        unavailable: BTreeMap::new(),
    }
}
#[cfg(not(verus_keep_ghost))]
fn paths(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|s| s.to_string()).collect()
}
#[cfg(not(verus_keep_ghost))]
fn method<'a>(s: &'a mut Endpoint, op: &str) -> &'a mut consumption::StartupMethod {
    &mut s
        .startup
        .as_mut()
        .unwrap()
        .methods
        .as_mut()
        .unwrap()
        .get_mut(op)
        .unwrap()[0]
}
#[cfg(not(verus_keep_ghost))]
fn retire_method(s: &mut Endpoint, op: &str, new_id: &str) {
    let methods = s.startup.as_mut().unwrap().methods.as_mut().unwrap();
    let previous = methods.remove(op).unwrap();
    assert!(methods.insert(new_id.to_owned(), previous).is_none());
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn registered_startup_chain_requires_declared_mock_evidence() {
    let s = host();
    let result = consumption::validate_delta(None, &s, &BTreeSet::new(), &BTreeSet::new()).unwrap();
    assert_eq!(result.checked, paths(&["runner-startup"]));
    assert_eq!(
        result.required_tests,
        paths(&["test:host-bootstrap-native-tests"])
    );
    let mut tools_only = host();
    tools_only.documents.get_mut(CORE).unwrap()["install"]
        .as_array_mut()
        .unwrap()
        .retain(|output| output["destination"] != ".chrono-harness/bin/verus.zip");
    tools_only.documents.get_mut(PREPARATION).unwrap()["operations"] = json!([]);
    tools_only.adoption.as_mut().unwrap()["shared_startup"][0]
        .as_object_mut()
        .unwrap()
        .remove("data_outputs");
    assert_eq!(
        consumption::validate_delta(None, &tools_only, &BTreeSet::new(), &BTreeSet::new())
            .unwrap()
            .required_tests,
        paths(&["test:host-bootstrap-native-tests"])
    );
    let mut legacy = host();
    legacy.adoption = None;
    assert!(
        consumption::validate_delta(
            Some(&legacy),
            &legacy,
            &paths(&["unrelated.md"]),
            &BTreeSet::new()
        )
        .unwrap()
        .checked
        .is_empty()
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn startup_commands_preserve_registered_arguments() {
    let old = host();
    for operation in [
        "host.bootstrap-shared-produce",
        "host.bootstrap-shared-install-unit_runner",
    ] {
        let mut candidate = host();
        method(&mut candidate, operation)
            .argv
            .insert(0, "-B".into());
        let error =
            consumption::validate_delta(Some(&old), &candidate, &paths(&[CORE]), &BTreeSet::new())
                .unwrap_err();
        assert!(
            error.contains("producer/caller invocation mismatch"),
            "{error}"
        );
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn startup_profiles_share_installation_state_and_stop_at_the_first_error() {
    let reject = |s: &Endpoint, expected: &str| {
        let error =
            consumption::validate_delta(None, s, &BTreeSet::new(), &BTreeSet::new()).unwrap_err();
        assert_eq!(error, format!("E_CONSUMPTION: runner-startup: {expected}"));
    };
    for field in ["source", "destination"] {
        let mut s = host();
        let earlier = s.documents[CACHE]["install"][0][field].clone();
        let rows = s.documents.get_mut(CORE).unwrap()["install"]
            .as_array_mut()
            .unwrap();
        rows.last_mut().unwrap()[field] = earlier;
        reject(&s, "ambiguous installed output");
    }
    let mut s = host();
    s.documents.get_mut(CORE).unwrap()["install"] = json!([]);
    s.documents.get_mut(PREPARATION).unwrap()["operations"] = json!([]);
    s.documents.get_mut(UNITS).unwrap()["units"]["runner"]["bootstrap"][2] = json!("other");
    reject(&s, "data output consumer is not a preparation operation");
    retire_method(&mut s, "host.verus-extract-shared", "unused");
    reject(&s, "missing/ambiguous operation host.verus-extract-shared");
    s.documents.get_mut(STARTUP).unwrap()["consumers"]["unit_runner"] = json!([]);
    reject(&s, "missing consumer profiles");
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn profile_schema_precedes_ordered_producers_then_nonempty_installation() {
    let mut s = host();
    let reject = |s: &Endpoint, expected: &str| {
        let error =
            consumption::validate_delta(None, s, &BTreeSet::new(), &BTreeSet::new()).unwrap_err();
        assert_eq!(error, format!("E_CONSUMPTION: runner-startup: {expected}"));
    };
    let core = s.documents[CORE].clone();
    let cache = s.documents[CACHE].clone();
    // The consumer names cache before core. A later bad schema cannot hide
    // the earlier missing install array.
    s.documents.get_mut(CORE).unwrap()["schema"] = Value::Null;
    s.documents.get_mut(CORE).unwrap()["operations"] = json!([]);
    s.documents.get_mut(CORE).unwrap()["install"] = json!([]);
    s.documents.get_mut(CACHE).unwrap()["install"] = Value::Null;
    reject(&s, "missing installed outputs");
    s.documents.insert(CACHE.to_owned(), cache);
    reject(&s, "unsupported bootstrap profile");
    s.documents.get_mut(CORE).unwrap()["schema"] = core["schema"].clone();
    for ops in [json!([]), json!(false)] {
        s.documents.get_mut(CORE).unwrap()["operations"] = ops;
        reject(&s, "missing producing operations");
    }
    s.documents.get_mut(CORE).unwrap()["operations"] =
        json!(["build.runner", "absent", "", "later"]);
    reject(&s, "missing/ambiguous operation absent");
    s.documents.get_mut(CORE).unwrap()["operations"][1] = json!("build.ci");
    reject(&s, "expected nonempty string");
    s.documents.get_mut(CORE).unwrap()["operations"] = core["operations"].clone();
    reject(&s, "missing installed outputs");
    s.documents.get_mut(CORE).unwrap()["install"] = json!([{}]);
    reject(&s, "expected nonempty string");
    s.documents.insert(CORE.to_owned(), core);
    assert_eq!(
        consumption::validate_delta(None, &s, &BTreeSet::new(), &BTreeSet::new())
            .unwrap()
            .required_tests,
        paths(&["test:host-bootstrap-native-tests"])
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn startup_profiles_and_evidence_are_bound_to_the_current_consumer() {
    let reject = |s: &Endpoint, expected: &str| {
        let error =
            consumption::validate_delta(None, s, &BTreeSet::new(), &BTreeSet::new()).unwrap_err();
        assert_eq!(error, format!("E_CONSUMPTION: runner-startup: {expected}"));
    };
    let mismatch = "unit startup invocation/profile mismatch";
    let mut s = host();
    s.documents.get_mut(STARTUP).unwrap()["consumers"]["unit_runner"] = json!(["cache"]);
    s.documents.get_mut(CACHE).unwrap()["schema"] = Value::Null;
    reject(&s, mismatch);
    for build in [json!(false), json!("true"), Value::Null] {
        let mut s = host();
        s.documents.get_mut(STARTUP).unwrap()["profiles"]["core"]["build"] = build;
        reject(&s, mismatch);
    }
    let mut s = host();
    s.config["canonical_check"]["profile"] = json!("unrelated");
    s.documents.get_mut(CHECK).unwrap()["policy"]["units"]["runner"]["tests"] = json!([]);
    reject(&s, "current check profile mismatch");
    let test = "test:host-bootstrap-native-tests";
    for owners in [
        vec![],
        vec!["project:other"],
        vec!["project:host-bootstrap-native-tests"; 2],
    ] {
        let mut s = host();
        s.startup.as_mut().unwrap().owners.as_mut().unwrap().insert(
            test.to_owned(),
            owners.into_iter().map(str::to_owned).collect(),
        );
        reject(
            &s,
            "missing/misbound required consumption evidence operation/plan/output declaration",
        );
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn installation_rejects_collisions_before_producers_and_data_before_missing_roles() {
    let check =
        |s: &Endpoint| consumption::validate_delta(None, s, &BTreeSet::new(), &BTreeSet::new());
    let reject = |s: &Endpoint, expected: &str| {
        assert_eq!(
            check(s).unwrap_err(),
            format!("E_CONSUMPTION: runner-startup: {expected}")
        );
    };
    for field in ["source", "destination"] {
        let mut s = host();
        let core = s.documents.get_mut(CORE).unwrap();
        core["operations"].as_array_mut().unwrap().remove(0);
        core["install"][4][field] = core["install"][0][field].clone();
        reject(&s, "ambiguous installed output");
    }
    let mut s = host();
    let data = &mut s.adoption.as_mut().unwrap()["shared_startup"][0]["data_outputs"];
    data[".chrono-harness/bin/extra.zip"] = data[".chrono-harness/bin/verus.zip"].clone();
    s.documents.get_mut(CORE).unwrap()["install"]
        .as_array_mut()
        .unwrap()
        .push(json!({"source":"source/extra.zip","destination":".chrono-harness/bin/extra.zip"}));
    // Declaration keys sort in the opposite order from the installation.
    assert_eq!(check(&s).unwrap().checked, paths(&["runner-startup"]));
    let rows = s.documents.get_mut(CORE).unwrap()["install"]
        .as_array_mut()
        .unwrap();
    rows.pop();
    rows.remove(2);
    reject(&s, "declared data output is not installed");
    for (missing, expected) in [
        (
            &[2, 1][..],
            "missing installed current tool .chrono-harness/bin/chrono-ci",
        ),
        (
            &[1][..],
            "missing installed current tool .chrono-harness/bin/chrono-judge-ci",
        ),
        (&[3][..], "missing installed canonical participation tool"),
    ] {
        let mut s = host();
        let rows = s.documents.get_mut(CORE).unwrap()["install"]
            .as_array_mut()
            .unwrap();
        for &index in missing {
            rows.remove(index);
        }
        reject(&s, expected);
    }
    let mut s = host();
    s.documents.get_mut(CORE).unwrap()["install"]
        .as_array_mut()
        .unwrap()
        .remove(1);
    s.documents.get_mut(CHECK).unwrap()["judge"]["program"] = Value::Null;
    reject(&s, "expected nonempty string");
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn data_output_path_and_binding_errors_follow_key_order_before_evidence() {
    let mut s = host();
    let reject = |s: &Endpoint, expected: &str| {
        let error =
            consumption::validate_delta(None, s, &BTreeSet::new(), &BTreeSet::new()).unwrap_err();
        assert_eq!(error, expected);
    };
    let adoption = s.adoption.as_mut().unwrap();
    let chain = &mut adoption["shared_startup"][0];
    chain["evidence"]["test"] = json!("test:");
    chain["data_outputs"] = json!({
        "z/..":{"producer":"","consumer":""},
        "b":{"producer":"produce","consumer":""},
        "a":{"producer":"","consumer":"consume"}
    });
    let binding = "E_CONSUMPTION_SCHEMA: data output requires producer and preparation consumer";
    reject(&s, binding);
    let outputs = |s: &mut Endpoint, path: &str, key: &str| {
        s.adoption.as_mut().unwrap()["shared_startup"][0]["data_outputs"][path][key] = json!("ok");
    };
    outputs(&mut s, "a", "producer");
    reject(&s, binding);
    outputs(&mut s, "b", "consumer");
    reject(&s, r#"invalid relative path: "z/..""#);
    s.adoption.as_mut().unwrap()["shared_startup"][0]["data_outputs"]
        .as_object_mut()
        .unwrap()
        .remove("z/..");
    reject(&s, "E_CONSUMPTION_SCHEMA: evidence test identity");
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn startup_data_requires_installed_output_and_selected_producer_and_consumer() {
    for defect in [
        "uninstalled",
        "producer",
        "consumer",
        "unregistered-consumer",
        "no-preparation",
        "undeclared",
    ] {
        let old = host();
        let mut s = host();
        let chain = &mut s.adoption.as_mut().unwrap()["shared_startup"][0];
        match defect {
            "uninstalled" => {
                let output = chain["data_outputs"][".chrono-harness/bin/verus.zip"].clone();
                chain["data_outputs"][".chrono-harness/bin/absent.zip"] = output;
            }
            "producer" => {
                chain["data_outputs"][".chrono-harness/bin/verus.zip"]["producer"] =
                    json!("host.verus-download")
            }
            "consumer" => {
                chain["data_outputs"][".chrono-harness/bin/verus.zip"]["consumer"] =
                    json!("host.verus-download")
            }
            "unregistered-consumer" => {
                chain["data_outputs"][".chrono-harness/bin/verus.zip"]["consumer"] =
                    json!("absent.operation")
            }
            "no-preparation" => {
                chain.as_object_mut().unwrap().remove("preparation");
            }
            "undeclared" => {
                chain.as_object_mut().unwrap().remove("data_outputs");
            }
            _ => unreachable!(),
        }
        let error = consumption::validate_delta(Some(&old), &s, &paths(&[CHECK]), &BTreeSet::new())
            .unwrap_err();
        let expected = match defect {
            "uninstalled" => "not installed",
            "undeclared" => "declared producer claim",
            "producer" => "declared producer operation",
            "consumer" => "preparation operation",
            "unregistered-consumer" => "operation",
            "no-preparation" => "preparation consumer",
            _ => unreachable!(),
        };
        assert!(error.contains(expected), "{defect}: {error}");
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn affected_chain_rejects_missing_dangling_and_misbound_truths() {
    for defect in [
        "need",
        "use",
        "caller",
        "producer",
        "unit",
        "profiles",
        "output",
        "missing-output",
        "source",
        "duplicate-output",
        "check",
        "verify",
        "evidence-method",
        "evidence-plan",
        "evidence-output",
        "missing-doc",
        "unregistered-doc",
    ] {
        let old = host();
        let mut s = host();
        match defect {
            "need" => {
                s.documents.get_mut(UNITS).unwrap()["job_gating"]["startup"]["consumers"]["unit_runner"].as_object_mut().unwrap().remove("need");
            }
            "use" => {
                s.documents.get_mut(UNITS).unwrap()["job_gating"]["startup"]["consumers"]["unit_runner"]
                    ["output_use"] = json!("")
            }
            "caller" => {
                method(&mut s, "host.bootstrap-shared-install-unit_runner").argv[4] =
                    "unit_ci".into()
            }
            "producer" => retire_method(&mut s, "host.bootstrap-shared-produce", "retired.produce"),
            "unit" => {
                s.documents.get_mut(UNITS).unwrap()["units"]
                    .as_object_mut()
                    .unwrap()
                    .remove("runner");
            }
            "profiles" => {
                s.documents.get_mut(STARTUP).unwrap()["consumers"]["unit_runner"] = json!([])
            }
            "output" => {
                s.documents.get_mut(CORE).unwrap()["install"][0]["destination"] =
                    json!("unrelated/tool")
            }
            "missing-output" => {
                s.documents.get_mut(CORE).unwrap()["install"]
                    .as_array_mut()
                    .unwrap()
                    .remove(1);
            }
            "source" => {
                s.documents.get_mut(CORE).unwrap()["install"][0]["source"] = json!("unrelated/tool")
            }
            "duplicate-output" => {
                let row = s.documents[CORE]["install"][0].clone();
                s.documents.get_mut(CORE).unwrap()["install"]
                    .as_array_mut()
                    .unwrap()
                    .push(row);
            }
            "check" => s.config["canonical_check"]["argv"] = json!(["some-other-runner", "check"]),
            "verify" => {
                method(&mut s, "host.bootstrap-shared-verify-core").argv[4] =
                    "absent-profile".into()
            }
            "evidence-method" => retire_method(
                &mut s,
                "test.host-bootstrap-native-tests",
                "retired.evidence",
            ),
            "evidence-plan" => {
                *s.startup
                    .as_mut()
                    .unwrap()
                    .plans
                    .as_mut()
                    .unwrap()
                    .get_mut("test:host-bootstrap-native-tests")
                    .unwrap() = vec!["build.host-bootstrap-native".into()]
            }
            "evidence-output" => {
                s.filemap["execution_scheduling"]["claims"]["test.host-bootstrap-native-tests"]
                    .as_object_mut()
                    .unwrap()
                    .remove("outputs");
            }
            "missing-doc" => {
                s.documents.remove(CORE);
            }
            "unregistered-doc" => s.filemap["files"]
                .as_array_mut()
                .unwrap()
                .retain(|f| f["path"] != CORE),
            _ => unreachable!(),
        }
        let error = consumption::validate_delta(Some(&old), &s, &paths(&[CORE]), &BTreeSet::new())
            .unwrap_err();
        assert!(error.starts_with("E_CONSUMPTION:"), "{defect}: {error}");
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn preparation_requires_registered_invocation_and_early_verification() {
    for defect in [
        "invocation",
        "missing",
        "ordinary-operation",
        "duplicate",
        "schema",
        "entrypoint",
        "document",
        "tool",
        "projects",
    ] {
        let old = host();
        let mut new = host();
        match defect {
            "invocation" => {
                new.documents.get_mut(UNITS).unwrap()["units"]["runner"]["bootstrap"][2] =
                    json!("other")
            }
            "missing" => new.documents.get_mut(PREPARATION).unwrap()["prerequisites"] = json!([]),
            "ordinary-operation" => {
                new.documents.get_mut(PREPARATION).unwrap()["prerequisites"] = json!([]);
                new.documents.get_mut(PREPARATION).unwrap()["operations"] =
                    json!(["host.bootstrap-shared-verify-core"]);
            }
            "duplicate" => {
                new.documents.get_mut(PREPARATION).unwrap()["prerequisites"] = json!([
                    "host.bootstrap-shared-verify-core",
                    "host.bootstrap-shared-verify-core"
                ])
            }
            "schema" => new.documents.get_mut(PREPARATION).unwrap()["schema"] = json!("other"),
            "tool" => new.documents.get_mut(PREPARATION).unwrap()["tools"]["bash"] = json!("other"),
            "projects" => new.documents.get_mut(PREPARATION).unwrap()["projects"] = json!("other"),
            "entrypoint" => {
                new.documents.get_mut(PREPARATION).unwrap()["entrypoint"]["script"] = json!("other")
            }
            "document" => {
                new.documents.remove(PREPARATION);
            }
            _ => unreachable!(),
        }
        assert!(
            consumption::validate_delta(Some(&old), &new, &paths(&[PREPARATION]), &BTreeSet::new())
                .unwrap_err()
                .starts_with("E_CONSUMPTION:"),
            "{defect}"
        );
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn startup_registration_precedes_cached_documents_and_preserved_read_errors() {
    let check =
        |s: &Endpoint| consumption::validate_delta(None, s, &BTreeSet::new(), &BTreeSet::new());
    let mut s = host();
    let files = s.filemap["files"].as_array_mut().unwrap();
    let index = files.iter().position(|f| f["path"] == UNITS).unwrap();
    let row = files.remove(index);
    files.push(json!({"path":null}));
    let unregistered = format!("E_CONSUMPTION: runner-startup: unregistered input {UNITS}");
    assert_eq!(check(&s).unwrap_err(), unregistered);
    let doc = s.documents.remove(UNITS).unwrap();
    s.unavailable
        .insert(UNITS.to_owned(), "original read failed".into());
    assert_eq!(check(&s).unwrap_err(), unregistered);
    s.filemap["files"].as_array_mut().unwrap().push(row);
    assert_eq!(
        check(&s).unwrap_err(),
        format!("E_CONSUMPTION: runner-startup: missing input {UNITS}: original read failed")
    );
    s.documents.insert(UNITS.to_owned(), doc);
    assert_eq!(
        check(&s).unwrap().required_tests,
        paths(&["test:host-bootstrap-native-tests"])
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn node_only_inputs_and_endpoint_specific_owners_reach_startup_evidence() {
    let mut old = host();
    let mut new = host();
    // No direct path change. Each node has to select the chain by itself.
    method(&mut old, "build.runner").owner = "project:old-runner".into();
    method(&mut new, "build.runner").owner = "project:new-runner".into();
    let evidence = "test:host-bootstrap-native-tests";
    let run = |node: &str| {
        consumption::validate_delta(Some(&old), &new, &BTreeSet::new(), &paths(&[node])).unwrap()
    };
    for name in [POLICY, UNITS, STARTUP, PREPARATION, CHECK, CORE, CACHE] {
        let selected = run(&format!("file:{name}"));
        assert_eq!(selected.checked, paths(&["runner-startup"]), "{name}");
        assert_eq!(selected.required_tests, paths(&[evidence]));
        let other = run(&format!("file:{name}.unrelated"));
        assert_eq!(other.historical, paths(&["runner-startup"]));
        assert!(other.required_tests.is_empty());
    }
    for node in ["project:old-runner", "project:new-runner", evidence] {
        assert_eq!(run(node).required_tests, paths(&[evidence]), "{node}");
    }
    assert!(run("project:runner").checked.is_empty());
    // No duplicate reference from a profile or preparation document on the
    // historical side. Both ends of the historical data binding still matter.
    old.documents.remove(CORE);
    old.documents.remove(PREPARATION);
    for (operation, owner) in [
        ("host.bootstrap-verus", "script:old-producer"),
        ("host.verus-extract-shared", "script:old-consumer"),
    ] {
        method(&mut old, operation).owner = owner.into();
        let selected =
            consumption::validate_delta(Some(&old), &new, &BTreeSet::new(), &paths(&[owner]))
                .unwrap();
        assert_eq!(selected.required_tests, paths(&[evidence]), "{owner}");
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn historical_profile_operations_visit_all_owners_and_only_this_consumer() {
    let mut old = host();
    let new = host();
    let selected = ".chrono-harness/ci/old.json";
    let ignored = ".chrono-harness/ci/other.json";
    let startup = old.documents.get_mut(STARTUP).unwrap();
    startup["consumers"]["unit_runner"] = json!([false, "absent", "old"]);
    startup["consumers"]["unit_other"] = json!(["other"]);
    startup["profiles"]["old"] = json!({"config":selected});
    startup["profiles"]["other"] = json!({"config":ignored});
    old.documents.insert(
        selected.into(),
        json!({"operations":[null,"absent","a.first","z.last"]}),
    );
    old.documents
        .insert(ignored.into(), json!({"operations":["unused"]}));
    let mut row = method(&mut old, "build.runner").clone();
    let methods = old.startup.as_mut().unwrap().methods.as_mut().unwrap();
    row.owner = "project:first".into();
    methods.insert("a.first".into(), vec![row.clone()]);
    row.owner = "project:unused".into();
    methods.insert("unused".into(), vec![row.clone()]);
    row.owner = "project:last".into();
    let mut other = row.clone();
    other.owner = "project:earlier".into();
    methods.insert("z.last".into(), vec![other, row]);
    let run = |node: &str| {
        consumption::validate_delta(Some(&old), &new, &BTreeSet::new(), &paths(&[node])).unwrap()
    };
    for node in [
        "project:first",
        "project:earlier",
        "project:last",
        &format!("file:{selected}"),
    ] {
        assert_eq!(
            run(node).required_tests,
            paths(&["test:host-bootstrap-native-tests"]),
            "{node}"
        );
    }
    for node in ["project:unused", &format!("file:{ignored}")] {
        assert_eq!(run(node).historical, paths(&["runner-startup"]), "{node}");
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn startup_declarations_precede_path_hits_and_bad_check_paths_precede_preparation() {
    let mut old = host();
    let mut new = host();
    let run = |old: &Endpoint, new: &Endpoint| {
        consumption::validate_delta(Some(old), new, &paths(&[CORE]), &BTreeSet::new()).unwrap_err()
    };
    new.documents.remove(PREPARATION);
    old.startup.as_mut().unwrap().methods = Err("base methods".into());
    assert_eq!(run(&old, &new), "base methods");
    old.startup = None;
    assert_eq!(run(&old, &new), "missing startup execution declarations");
    let old = host();
    for invalid in [json!(""), json!(12), Value::Null] {
        new.documents.get_mut(UNITS).unwrap()["collection"]["check_config"] = invalid;
        assert_eq!(
            run(&old, &new),
            "E_CONSUMPTION: runner-startup: expected nonempty string"
        );
    }
    new.startup = None;
    assert_eq!(
        run(&old, &new),
        "E_CONSUMPTION: runner-startup: missing startup execution declarations"
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn ordered_startup_chains_share_one_required_test_and_stop_on_the_first_error() {
    let mut old = host();
    let mut new = host();
    let mut a = new.adoption.as_ref().unwrap()["shared_startup"][0].clone();
    let unchanged = a.clone();
    a["id"] = json!("alpha");
    let mut z = a.clone();
    z["id"] = json!("zeta");
    let run = |old: &Endpoint, new: &Endpoint| {
        consumption::validate_delta(Some(old), new, &BTreeSet::new(), &BTreeSet::new())
    };
    new.adoption.as_mut().unwrap()["shared_startup"] = json!([z, unchanged, a]);
    let result = run(&old, &new).unwrap();
    assert_eq!(result.checked, paths(&["alpha", "zeta"]));
    assert_eq!(result.historical, paths(&["runner-startup"]));
    assert_eq!(
        result.required_tests,
        paths(&["test:host-bootstrap-native-tests"])
    );
    z["caller"] = json!("absent.zeta");
    new.adoption.as_mut().unwrap()["shared_startup"] = json!([z, a]);
    assert_eq!(
        run(&old, &new).unwrap_err(),
        "E_CONSUMPTION_RETIRED: runner-startup: adopted chain removed; retirement is not certified"
    );
    a["caller"] = json!("absent.alpha");
    new.adoption.as_mut().unwrap()["shared_startup"] = json!([z, a]);
    assert_eq!(
        run(&old, &new).unwrap_err(),
        "E_CONSUMPTION: alpha: missing/ambiguous operation absent.alpha"
    );
    // The unchanged middle row now fails during lookup, after a successful
    // alpha and before zeta's malformed caller. Preserve the endpoint's error.
    old.startup.as_mut().unwrap().methods = Err("base methods unavailable".into());
    a["caller"] = unchanged["caller"].clone();
    new.adoption.as_mut().unwrap()["shared_startup"] = json!([z, unchanged, a]);
    assert_eq!(run(&old, &new).unwrap_err(), "base methods unavailable");
    // The two contracts are decoded before lookups, base first.
    old.adoption.as_mut().unwrap()["shared_startup"][0]["consumer"] = json!("");
    new.adoption.as_mut().unwrap()["schema"] = json!("unsupported");
    assert_eq!(
        run(&old, &new).unwrap_err(),
        "E_CONSUMPTION_SCHEMA: empty identity"
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn both_endpoints_select_removed_inputs_and_old_owners_without_global_rejudgment() {
    let mut old = host();
    let mut new = host();
    // A historical malformed need remains scoped until its chain is affected.
    new.documents.get_mut(UNITS).unwrap()["job_gating"]["startup"]["consumers"]["unit_runner"]["need"] =
        json!("");
    let unaffected = consumption::validate_delta(
        Some(&old),
        &new,
        &paths(&["unrelated.md"]),
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(unaffected.historical, paths(&["runner-startup"]));
    assert!(
        consumption::validate_delta(
            Some(&old),
            &new,
            &BTreeSet::new(),
            &paths(&["project:runner"])
        )
        .is_err()
    );
    // Removed old profile input must select even after the new declaration no longer references it.
    let old_core = ".chrono-harness/ci/old-core.json";
    old.documents
        .insert(old_core.into(), old.documents[CORE].clone());
    let mut registration = old.filemap["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == CORE)
        .unwrap()
        .clone();
    registration["path"] = json!(old_core);
    old.filemap["files"]
        .as_array_mut()
        .unwrap()
        .push(registration);
    old.documents.get_mut(STARTUP).unwrap()["profiles"]["core"]["config"] = json!(old_core);
    assert!(
        consumption::validate_delta(Some(&old), &new, &paths(&[old_core]), &BTreeSet::new())
            .is_err()
    );
    // Old operation owners select a defect even after the candidate moves that action.
    retire_method(&mut new, "build.runner", "retired.runner");
    assert!(
        consumption::validate_delta(
            Some(&old),
            &new,
            &BTreeSet::new(),
            &paths(&["project:runner"])
        )
        .is_err()
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn retired_contract_and_unknown_versions_fail_while_legacy_consumers_keep_meaning() {
    let old = host();
    let mut new = host();
    new.adoption = None;
    assert!(
        consumption::validate_delta(Some(&old), &new, &BTreeSet::new(), &BTreeSet::new())
            .unwrap_err()
            .contains("E_CONSUMPTION_RETIRED")
    );
    for value in [
        json!(null),
        json!({"schema":"chrono-internal-causal-consumption/v2","shared_startup":[]}),
        json!({"schema":"chrono-internal-causal-consumption/v1","shared_startup":[]}),
    ] {
        new.adoption = Some(value);
        assert!(consumption::contract(new.adoption.as_ref()).is_err());
    }
    for defect in [
        "unknown-field",
        "duplicate-chain",
        "empty-identity",
        "bad-path",
        "missing-evidence",
    ] {
        let mut adoption = host().adoption.unwrap();
        match defect {
            "unknown-field" => adoption["unrecognized"] = json!(true),
            "duplicate-chain" => {
                let row = adoption["shared_startup"][0].clone();
                adoption["shared_startup"].as_array_mut().unwrap().push(row);
            }
            "empty-identity" => adoption["shared_startup"][0]["caller"] = json!(""),
            "bad-path" => adoption["shared_startup"][0]["units"] = json!("../outside"),
            "missing-evidence" => {
                adoption["shared_startup"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("evidence");
            }
            _ => unreachable!(),
        }
        assert!(consumption::contract(Some(&adoption)).is_err(), "{defect}");
    }
    let mut new = host();
    new.documents.get_mut(UNITS).unwrap()["job_gating"]["startup"]["consumers"]["unit_ci"]["need"] =
        json!("");
    consumption::validate_delta(Some(&old), &new, &paths(&[UNITS]), &BTreeSet::new()).unwrap();
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn installed_sources_require_one_producing_operation_not_one_matching_path() {
    let mut s = host();
    let source = s.documents[CORE]["install"][0]["source"]
        .as_str()
        .unwrap()
        .to_owned();
    let claims = &mut s.filemap["execution_scheduling"]["claims"];
    claims["build.runner"]["outputs"] = json!([source, "crates/runner", "crates/runners/"]);
    let check =
        |s: &Endpoint| consumption::validate_delta(None, s, &BTreeSet::new(), &BTreeSet::new());
    let missing = format!("output {source} lacks one declared producer claim");
    assert!(check(&s).unwrap_err().ends_with(&missing));
    s.filemap["execution_scheduling"]["claims"]["build.runner"]["outputs"] =
        json!(["crates/runner/", "crates/runner/target/"]);
    assert_eq!(check(&s).unwrap().checked, paths(&["runner-startup"]));
    s.filemap["execution_scheduling"]["claims"]["build.ci"]["outputs"] =
        json!(["crates/ci/target/", "crates/runner/target/debug/"]);
    assert!(check(&s).unwrap_err().ends_with(&missing));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn startup_claims_and_runner_binding_precede_fallback_and_argument_decode() {
    let reject = |s: &Endpoint| {
        consumption::validate_delta(None, s, &BTreeSet::new(), &BTreeSet::new()).unwrap_err()
    };
    let mut s = host();
    let output = &mut s.documents.get_mut(CORE).unwrap()["install"][0];
    output["destination"] = json!("other/tool");
    let source = output["source"].take();
    output["source"] = json!("absent/build");
    assert!(reject(&s).ends_with("output absent/build lacks one declared producer claim"));
    s.documents.get_mut(CORE).unwrap()["install"][0]["source"] = source;
    assert!(reject(&s).ends_with("output other/tool is not a current registered tool"));

    let mut s = host();
    let runner = s.config["runner"]["path"].clone();
    s.config["canonical_check"]["argv"] = json!(false);
    s.documents.get_mut(UNITS).unwrap()["collection"]["runner"] = json!("other/runner");
    assert!(reject(&s).ends_with("installed runner/current canonical check mismatch"));
    s.documents.get_mut(UNITS).unwrap()["collection"]["runner"] = runner.clone();
    assert!(reject(&s).contains("argv:"));
    s.config["canonical_check"]["argv"] = json!([runner, "check", "extra"]);
    assert!(reject(&s).ends_with("installed runner/current canonical check mismatch"));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn only_confirmed_missing_base_profiles_allow_scoped_adoption() {
    struct Missing(Result<bool, &'static str>);
    impl consumption::ScopedDocuments for Missing {
        fn read_json(&self, commit: &str, path: &str) -> Result<Value, String> {
            assert_eq!(path, CHECK);
            Err(format!("read {commit}"))
        }
        fn contains(&self, commit: &str, path: &str) -> Result<bool, String> {
            assert_eq!((commit, path), ("base", CHECK));
            self.0.map_err(str::to_owned)
        }
        fn configuration(&self, _: &str, _: &str) -> Result<(String, Value), String> {
            panic!("unadopted profile must not read configuration")
        }
    }
    let run = |present| {
        let filemap = json!({});
        consumption::check_scoped(
            &Missing(present),
            Some("base"),
            "candidate",
            |_| Some((&filemap, None)),
            None,
            CHECK,
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap_err()
    };
    assert_eq!(run(Ok(false)), "read candidate");
    assert_eq!(run(Ok(true)), "read base");
    assert_eq!(run(Err("tree unavailable")), "tree unavailable");
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn chain_identities_precede_host_paths_preparation_and_duplicate_detection() {
    let mut s = host();
    let original = s.adoption.as_ref().unwrap()["shared_startup"][0].clone();
    let mut check = |row: &Value, cause: &str| {
        s.adoption.as_mut().unwrap()["shared_startup"] = json!([original, row]);
        assert_eq!(
            consumption::validate_delta(None, &s, &BTreeSet::new(), &BTreeSet::new()).unwrap_err(),
            cause
        );
    };
    let mut row = original.clone();
    row["units"] = json!("../units");
    row["startup"] = json!("startup.json");
    row["preparation"]["config"] = json!("other/config");
    for key in [
        "/id",
        "/consumer",
        "/producer",
        "/caller",
        "/evidence/operation",
    ] {
        let mut invalid = row.clone();
        *invalid.pointer_mut(key).unwrap() = json!("");
        check(&invalid, "E_CONSUMPTION_SCHEMA: empty identity");
    }
    check(&row, "invalid relative path: \"../units\"");
    row["units"] = json!(UNITS);
    check(&row, "E_CONSUMPTION_SCHEMA: host path required");
    row["startup"] = json!(STARTUP);
    for key in ["operation", "verifier"] {
        let mut invalid = row.clone();
        invalid["preparation"][key] = json!("");
        check(
            &invalid,
            "E_CONSUMPTION_SCHEMA: empty preparation operation",
        );
    }
    check(&row, "E_CONSUMPTION_SCHEMA: host preparation path required");
    row["preparation"]["config"] = json!(PREPARATION);
    check(&row, "E_CONSUMPTION_SCHEMA: duplicate chain");
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn invocation_requires_one_method_and_tool_but_participation_uses_the_first_match() {
    let check =
        |s: &Endpoint| consumption::validate_delta(None, s, &BTreeSet::new(), &BTreeSet::new());
    for id in [
        "host.bootstrap-shared-produce",
        "host.bootstrap-shared-install-unit_runner",
        "host.verus-extract-shared",
        "host.bootstrap-unit",
        "host.bootstrap-shared-verify-core",
        "build.runner",
        "test.host-bootstrap-native-tests",
    ] {
        let mut s = host();
        let rows = s
            .startup
            .as_mut()
            .unwrap()
            .methods
            .as_mut()
            .unwrap()
            .get_mut(id)
            .unwrap();
        let original = rows[0].clone();
        rows.push(original);
        let expected = format!("E_CONSUMPTION: runner-startup: missing/ambiguous operation {id}");
        assert_eq!(check(&s).unwrap_err(), expected);
        s.startup
            .as_mut()
            .unwrap()
            .methods
            .as_mut()
            .unwrap()
            .get_mut(id)
            .unwrap()
            .clear();
        assert_eq!(check(&s).unwrap_err(), expected);
    }
    let mut s = host();
    let extra = json!({"id":"bash","program":"/bin/bash"});
    s.config["tools"].as_array_mut().unwrap().push(extra);
    assert_eq!(
        check(&s).unwrap_err(),
        "E_CONSUMPTION: runner-startup: missing/ambiguous caller tool bash"
    );
    s.config["tools"].as_array_mut().unwrap().pop();
    s.documents.get_mut(PREPARATION).unwrap()["entrypoint"]["tool"] = json!("prepare");
    let prepare = json!({"id":"prepare","program":"/bin/bash"});
    for entry in [json!({"id":null}), prepare.clone(), prepare] {
        s.config["tools"].as_array_mut().unwrap().push(entry);
    }
    assert_eq!(
        check(&s).unwrap_err(),
        "E_CONSUMPTION: runner-startup: missing/ambiguous preparation tool"
    );
    s.config["tools"].as_array_mut().unwrap().pop();
    let unused = json!({"id":"chrono-worktree","program":"uninstalled"});
    s.config["tools"]
        .as_array_mut()
        .unwrap()
        .push(unused.clone());
    assert_eq!(
        check(&s).unwrap().required_tests,
        paths(&["test:host-bootstrap-native-tests"])
    );
    s.config["tools"].as_array_mut().unwrap().insert(0, unused);
    assert_eq!(
        check(&s).unwrap_err(),
        "E_CONSUMPTION: runner-startup: missing installed canonical participation tool"
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn scoped_contract_precedes_configuration_and_keeps_first_read_errors() {
    use std::cell::RefCell;

    struct Source {
        endpoint: Endpoint,
        calls: RefCell<Vec<String>>,
    }
    impl consumption::ScopedDocuments for Source {
        fn read_json(&self, commit: &str, path: &str) -> Result<Value, String> {
            assert_eq!(commit, "candidate");
            self.calls.borrow_mut().push(path.into());
            self.endpoint
                .documents
                .get(path)
                .cloned()
                .ok_or_else(|| format!("read {path}"))
        }
        fn contains(&self, _: &str, _: &str) -> Result<bool, String> {
            panic!("no base tree on initial adoption")
        }
        fn configuration(&self, commit: &str, path: &str) -> Result<(String, Value), String> {
            assert_eq!(commit, "candidate");
            self.calls.borrow_mut().push(format!("resolve {path}"));
            if path != POLICY {
                return Err(format!("configuration {path} unavailable"));
            }
            Ok((path.to_owned(), self.endpoint.config.clone()))
        }
    }
    let mut source = Source {
        endpoint: host(),
        calls: RefCell::new(Vec::new()),
    };
    let check = |s: &Source, config| {
        s.calls.borrow_mut().clear();
        consumption::check_scoped(
            s,
            None,
            "candidate",
            |_| Some((&s.endpoint.filemap, s.endpoint.startup.as_ref())),
            config,
            CHECK,
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
    };
    let original = source.endpoint.documents[CHECK].clone();
    let no_declarations = |s: &Source| {
        consumption::check_scoped(
            s,
            None,
            "candidate",
            |_| None,
            None,
            CHECK,
            &BTreeSet::new(),
            &BTreeSet::new(),
        )
        .unwrap_err()
    };
    let check_doc = source.endpoint.documents.get_mut(CHECK).unwrap();
    check_doc["schema"] = json!("bad");
    check_doc["policy"]["causal_consumption"] = Value::Null;
    assert_eq!(
        no_declarations(&source),
        "E_CONSUMPTION_SCHEMA: scoped v3 profile required"
    );
    source.endpoint.documents.get_mut(CHECK).unwrap()["schema"] = original["schema"].clone();
    assert_eq!(
        no_declarations(&source),
        "missing scoped declarations at candidate"
    );
    source
        .endpoint
        .documents
        .insert(CHECK.into(), json!({"policy":{}}));
    assert!(check(&source, Some("unused")).unwrap().checked.is_empty());
    assert_eq!(*source.calls.borrow(), [CHECK]);

    let mut invalid = original.clone();
    let chain = &original["policy"]["causal_consumption"]["shared_startup"][0];
    let mut duplicate = chain.clone();
    duplicate["evidence"]["test"] = json!("test:");
    let mut later = chain.clone();
    later["producer"] = json!("");
    for (row, expected) in [
        (&duplicate, "E_CONSUMPTION_SCHEMA: evidence test identity"),
        (chain, "E_CONSUMPTION_SCHEMA: duplicate chain"),
    ] {
        invalid["policy"]["causal_consumption"]["shared_startup"] = json!([chain, row, later]);
        source
            .endpoint
            .documents
            .insert(CHECK.into(), invalid.clone());
        assert_eq!(check(&source, None).unwrap_err(), expected);
        assert_eq!(*source.calls.borrow(), [CHECK]);
    }
    source.endpoint.documents.insert(CHECK.into(), original);
    assert_eq!(
        check(&source, None).unwrap_err(),
        "E_CONSUMPTION: registration_config required for adopted contract"
    );
    assert_eq!(*source.calls.borrow(), [CHECK]);
    assert_eq!(
        check(&source, Some("bad")).unwrap_err(),
        "configuration bad unavailable"
    );
    assert_eq!(*source.calls.borrow(), [CHECK, "resolve bad"]);

    // The expanded set contains both initial paths again. Neither a cached
    // success nor an unavailable document must cause a second read.
    let units = source.endpoint.documents.remove(UNITS).unwrap();
    assert_eq!(
        check(&source, Some(POLICY)).unwrap_err(),
        format!("E_CONSUMPTION: runner-startup: missing input {UNITS}: read {UNITS}")
    );
    for path in [STARTUP, UNITS, CORE] {
        assert_eq!(
            source.calls.borrow().iter().filter(|s| *s == path).count(),
            1
        );
    }
    source.endpoint.documents.insert(UNITS.into(), units);
    let result = check(&source, Some(POLICY)).unwrap();
    assert_eq!(
        result.required_tests,
        paths(&["test:host-bootstrap-native-tests"])
    );
    let calls = source.calls.borrow();
    assert_eq!(calls[0], CHECK);
    assert_eq!(calls[1], format!("resolve {POLICY}"));
    assert_eq!(&calls[2..4], [STARTUP, UNITS]);
    for path in [STARTUP, UNITS, CORE, CACHE, PREPARATION] {
        assert_eq!(calls.iter().filter(|s| *s == path).count(), 1);
    }
    drop(calls);

    // A second chain shares the startup and profiles but refers to its own
    // unit document. Only expansion of that row reveals the other check.
    let other_units = ".chrono-harness/ci/units-z.json";
    let other_check = ".chrono-harness/ci/check-z.json";
    let mut units = source.endpoint.documents[UNITS].clone();
    units["collection"]["check_config"] = json!(other_check);
    source
        .endpoint
        .documents
        .insert(other_units.to_owned(), units);
    for path in [other_units, other_check] {
        source.endpoint.filemap["files"]
            .as_array_mut()
            .unwrap()
            .push(json!({"path":path}));
    }
    let rows = source.endpoint.documents.get_mut(CHECK).unwrap()["policy"]["causal_consumption"]
        ["shared_startup"].as_array_mut().unwrap();
    let mut later = rows[0].clone();
    later["id"] = json!("zeta");
    later["units"] = json!(other_units);
    rows.push(later);
    assert_eq!(
        check(&source, Some(POLICY)).unwrap_err(),
        format!("E_CONSUMPTION: zeta: missing input {other_check}: read {other_check}")
    );
    let calls = source.calls.borrow();
    assert_eq!(&calls[2..5], [STARTUP, other_units, UNITS]);
    let expected = paths(&[POLICY, CHECK, CORE, CACHE, PREPARATION, other_check]);
    assert_eq!(&calls[5..], expected.into_iter().collect::<Vec<_>>());
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn directory_validation_preserves_json_equality_and_caller_precedence() {
    let mut s = host();
    let check =
        |s: &Endpoint| consumption::validate_delta(None, s, &BTreeSet::new(), &BTreeSet::new());
    // The existing contract compares JSON values. It does not require strings.
    for value in [Value::Null, json!({"path":"out"}), json!("目录/")] {
        s.documents.get_mut(UNITS).unwrap()["job_gating"]["startup"]["directory"] = value.clone();
        s.documents.get_mut(STARTUP).unwrap()["directory"] = value;
        assert!(check(&s).is_ok());
    }
    let shared = &mut s.documents.get_mut(UNITS).unwrap()["job_gating"]["startup"];
    shared["consumers"]["external"] = shared["consumers"]["unit_runner"].clone();
    s.adoption.as_mut().unwrap()["shared_startup"][0]["consumer"] = json!("external");
    for (actual, expected) in [
        (Value::Null, "startup output directory mismatch"),
        (json!("目录"), "startup output directory mismatch"),
        (json!("目录/"), "internal unit caller required"),
    ] {
        s.documents.get_mut(STARTUP).unwrap()["directory"] = actual;
        assert_eq!(
            check(&s).unwrap_err(),
            format!("E_CONSUMPTION: runner-startup: {expected}")
        );
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn scoped_adapter_reads_only_the_requested_endpoints_and_preserves_failures() {
    struct Documents {
        base: BTreeMap<String, Value>,
        candidate: BTreeMap<String, Value>,
    }
    impl consumption::ScopedDocuments for Documents {
        fn read_json(&self, commit: &str, path: &str) -> Result<Value, String> {
            let entries = match commit {
                "base" => &self.base,
                "candidate" => &self.candidate,
                other => return Err(format!("unexpected commit {other}")),
            };
            entries
                .get(path)
                .cloned()
                .ok_or_else(|| format!("missing {path}"))
        }
        fn contains(&self, commit: &str, path: &str) -> Result<bool, String> {
            Ok(self.read_json(commit, path).is_ok())
        }
        fn configuration(&self, commit: &str, path: &str) -> Result<(String, Value), String> {
            Ok((
                format!(".chrono-harness/effective-{commit}.json"),
                self.read_json(commit, path)?,
            ))
        }
    }
    let mut base: BTreeMap<String, Value> =
        serde_json::from_str(include_str!("fixtures/startup.json")).unwrap();
    // Keep the requested profile distinct from the chain's own check path.
    let profile = ".chrono-harness/other-profile.json";
    base.insert(profile.to_owned(), base[CHECK].clone());
    let mut candidate = base.clone();
    candidate.get_mut(CORE).unwrap()["install"][0]["source"] = json!("wrong/producer");
    let startup = serde_json::from_value(base["startup_execution"].clone()).unwrap();
    let effective = candidate[FM].clone();
    candidate.insert(FM.to_owned(), json!({"files":[]}));
    candidate.insert(
        ".chrono-harness/filemap.project.json".to_owned(),
        json!({"files":effective["files"]}),
    );
    let docs = Documents { base, candidate };
    let check = |oid: &str, changed: &BTreeSet<String>| {
        consumption::check_scoped(
            &docs,
            Some("base"),
            oid,
            |commit| match commit {
                "base" => Some((&docs.base[FM], Some(&startup))),
                "candidate" => Some((&effective, Some(&startup))),
                _ => None,
            },
            Some(POLICY),
            profile,
            changed,
            &BTreeSet::new(),
        )
    };
    assert!(
        check("base", &paths(&[CORE]))
            .unwrap()
            .required_tests
            .contains("test:host-bootstrap-native-tests")
    );
    let error = check("candidate", &paths(&[CORE])).unwrap_err();
    for path in [
        POLICY,
        profile,
        ".chrono-harness/effective-base.json",
        ".chrono-harness/effective-candidate.json",
    ] {
        assert_eq!(
            check("candidate", &paths(&[path])).unwrap_err(),
            error,
            "{path}"
        );
    }
    assert!(
        error.contains("wrong/producer") && error.contains("declared producer claim"),
        "{error}"
    );
    assert!(
        check("candidate", &paths(&["unrelated.md"]))
            .unwrap()
            .checked
            .is_empty()
    );
}

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
verus! {
pub fn consumption_selects_exactly_the_requested_endpoint() {
    use super::policy::scoped_declarations;
    proof {
        reveal_strlit("old");
        reveal_strlit("current");
        reveal_strlit("else");
        assert("old"@.len() != "current"@.len());
        assert("else"@.len() != "current"@.len());
        assert("else"@.len() != "old"@.len());
    }
    let old = 1u8;
    let current = 2u8;
    let previous = Some(("old", &old));
    let first = scoped_declarations("old", "current", &current, previous);
    assert(first == Some(&old));
    let second = scoped_declarations("current", "current", &current, previous);
    assert(second == Some(&current));
    let absent = scoped_declarations("else", "current", &current, previous);
    assert(absent.is_none());
}
}
