#[cfg(not(verus_keep_ghost))]
use chrono_judge_ci::requirements::query;
#[cfg(not(verus_keep_ghost))]
use chrono_judge_ci::{codec, full_oid, verified_collection};
#[cfg(not(verus_keep_ghost))]
use std::path::Path;

#[cfg(not(verus_keep_ghost))]
fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(not(verus_keep_ghost))]
fn unpack(value: &serde_json::Value) -> serde_json::Value {
    use base64::{Engine, engine::general_purpose::STANDARD};
    assert_eq!(value["schema"], "chrono-ci-evidence-zstd/v1");
    let data = STANDARD.decode(value["base64"].as_str().unwrap()).unwrap();
    let raw = zstd::bulk::decompress(&data, 16 * 1024 * 1024).unwrap();
    assert_eq!(value["bytes"], raw.len());
    assert_eq!(value["sha256"], digest(&raw));
    serde_json::from_slice(&raw).unwrap()
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn compact_requirements_preserve_decisions_at_the_stdout_boundary() {
    use chrono_judge_ci::originals::compact_requirements;
    use serde_json::json;
    let mut reply = json!({
        "required_units":["test"],"global_selected":["test:one"],"changed_paths":["source"],
        "selection_explanation":{"seed_causes":""},
        "git_facts":{"processes":["observed".repeat(512)]},
        "filemap_git_facts":{"processes":["captured".repeat(512)]}
    });
    let limit = 8 * 1024 * 1024;
    let padding = limit - 1 - reply.to_string().len();
    reply["selection_explanation"]["seed_causes"] = json!("x".repeat(padding));
    let mut small = reply.clone();
    compact_requirements(&mut small).unwrap();
    assert_eq!(small, reply);
    reply["selection_explanation"]["seed_causes"] = json!("x".repeat(padding + 1));
    let mut large = reply.clone();
    compact_requirements(&mut large).unwrap();
    assert!(large.to_string().len() < limit);
    let summaries = large
        .as_object_mut()
        .unwrap()
        .remove("evidence_digests")
        .unwrap();
    for key in ["selection_explanation", "git_facts", "filemap_git_facts"] {
        let raw = reply
            .as_object_mut()
            .unwrap()
            .remove(key)
            .unwrap()
            .to_string();
        assert_eq!(
            summaries[key],
            json!({"bytes":raw.len(),"sha256":digest(raw.as_bytes())})
        );
    }
    assert_eq!(large, reply);

    // Missing earlier fields must not stop the final replacement or erase
    // digests already present in a reply.
    let mut sparse = json!({
        "changed_paths":["p".repeat(limit)],
        "evidence_digests":{"previous":42},
        "filemap_git_facts":null
    });
    compact_requirements(&mut sparse).unwrap();
    assert_eq!(sparse["changed_paths"][0].as_str().unwrap().len(), limit);
    assert!(sparse.get("filemap_git_facts").is_none());
    assert_eq!(
        sparse["evidence_digests"],
        json!({
            "previous":42, "filemap_git_facts":{"bytes":4,"sha256":digest(b"null")}
        })
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn stdout_limit_preserves_the_verdict_and_only_accepts_a_smaller_envelope() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use chrono_judge_ci::{originals::encode_response, wire::Request};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    let mut request: Request = serde_json::from_value(json!({
        "protocol":"chrono-ci-judge/v1","request_id":"run","host_root":"/host",
        "config_path":"profile","config_sha256":"sha","base":null,
        "candidate":"candidate","initial":true
    }))
    .unwrap();
    let encode = |req: &Request, evidence: Value| {
        let response = serde_json::from_value(json!({
            "protocol":"chrono-ci-judge/v1","request_id":"run","status":"failed",
            "results":[],"evidence":evidence
        }))
        .unwrap();
        encode_response(req, response, |_, _, _| panic!("unexpected write"))
    };
    let inline = json!({"git_facts":null,"selection_explanation":"a".repeat(1022)});
    let original = encode(&request, inline.clone()).unwrap();
    request.observations = json!({"git_facts_output_limit_bytes":original.len()});
    assert_eq!(encode(&request, inline.clone()).unwrap(), original);
    for invalid in [Value::Null, json!("4"), json!(-1)] {
        request.observations["git_facts_output_limit_bytes"] = invalid;
        assert_eq!(
            encode(&request, inline.clone()).unwrap_err(),
            "invalid judge stdout limit"
        );
    }
    request.observations["git_facts_output_limit_bytes"] = json!(1);
    assert_eq!(
        encode(&request, inline).unwrap_err(),
        "missing retained Git facts directory"
    );

    // Serialized JSON strings include both quotes. Even if the budget is
    // unattainable, only a smaller complete envelope may replace the field.
    let noise: Vec<u8> = (0..24u8).flat_map(|i| Sha256::digest([i])).collect();
    for (text, smaller) in [
        ("a".repeat(1021), false),
        ("a".repeat(1022), true),
        (STANDARD.encode(noise), false),
    ] {
        let bytes = encode(&request, json!({"selection_explanation":text})).unwrap();
        assert!(bytes.ends_with(b"\n"));
        let reply: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(reply["status"], "failed");
        let field = &reply["evidence"]["selection_explanation"];
        if smaller {
            assert!(field.to_string().len() < 1024);
            assert_eq!(unpack(field), text);
        } else {
            assert_eq!(field, &json!(text));
        }
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn large_unit_and_collector_explanations_remain_recoverable_after_git_retention() {
    use chrono_judge_ci::{
        originals::{Original, encode_response},
        wire::Request,
    };
    use serde_json::{Value, json};
    let directory = ".chrono-harness/state/preparation/";
    for scope in [
        json!({"unit":"setup","kind":"unit"}),
        json!({"manifest":"manifest","kind":"collect"}),
    ] {
        let mut request:Request=serde_json::from_value(json!({
            "protocol":"chrono-ci-judge/v1","request_id":"run","host_root":"/host","config_path":"profile",
            "config_sha256":"sha","base":"previous","candidate":"candidate","initial":false,"scope":scope,
            "observations":{"git_facts_directory":directory,"git_facts_output_limit_bytes":1024,
                "preparation":{"request":{}}}
        })).unwrap();
        let facts = json!({"processes":["git".repeat(1000)]});
        let explanation = json!({"seed_causes":["a/long/path".repeat(5000)]});
        let response = json!({
            "protocol":"chrono-ci-judge/v1","request_id":"run","status":"failed",
            "results":[{"id":"coverage","status":"failed","cause":"missing","exit_code":null}],
            "evidence":{"git_facts":facts,"selection_explanation":explanation}
        });
        let bytes = encode_response(
            &request,
            serde_json::from_value(response.clone()).unwrap(),
            |_, dir, text| {
                assert_eq!(text, facts.to_string());
                let sha256 = digest(text.as_bytes());
                Ok(Original {
                    path: format!("{dir}git-facts-{sha256}.json"),
                    sha256,
                })
            },
        )
        .unwrap();
        assert!(bytes.len() <= 1024);
        let wire: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(wire["results"], response["results"]);
        assert_eq!(wire["status"], response["status"]);
        assert!(wire["evidence"]["git_facts_original"]["sha256"].is_string());
        assert_eq!(
            unpack(&wire["evidence"]["selection_explanation"]),
            explanation
        );
        // The original body overflows, but replacing Git facts alone brings
        // the response exactly to the limit, including its final newline.
        let mut expected = wire;
        expected["evidence"]["selection_explanation"] = explanation;
        let limit = expected.to_string().len() + 1;
        request.observations["git_facts_output_limit_bytes"] = json!(limit);
        let bytes = encode_response(
            &request,
            serde_json::from_value(response).unwrap(),
            |host, dir, text| {
                assert_eq!(host, Path::new("/host"));
                assert_eq!(dir, directory);
                let sha256 = digest(text.as_bytes());
                Ok(Original {
                    path: format!("{dir}git-facts-{sha256}.json"),
                    sha256,
                })
            },
        )
        .unwrap();
        assert_eq!(bytes.len(), limit);
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), expected);
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn aggregate_impact_queries_have_separate_bounded_replies_in_both_schedulers() {
    use chrono_judge_ci::{impact_query::Query, observed::observed_frame};
    use serde_json::{Value, json};

    let policy = serde_json::from_value(json!({
        "filemap":"files", "projects":"projects", "artifacts":[], "required_inputs":[],
        "operation_timeout_seconds":13, "operation_output_limit_bytes":2097152
    }))
    .unwrap();
    let config = json!({"protocol":{"timeout_seconds":13,"stdout_limit_bytes":4096}});
    let root = Path::new(".");
    for (query, ordinary) in [
        (Query::scoped(root, &policy).unwrap(), 2097152),
        (Query::full(root, &config).unwrap(), 4096),
    ] {
        for (op, limit) in [
            ("filemap-tree-view-v1", 64 * 1024 * 1024),
            ("closure-v1", 64 * 1024 * 1024),
            ("source-plan-v1", 64 * 1024 * 1024),
            ("filemap-view-v1", ordinary),
        ] {
            query
                .read_with::<Value>("registration", op, &json!({}), |spec, _| {
                    assert_eq!(spec.output_limit_bytes, limit);
                    assert_eq!(spec.timeout_seconds, 13);
                    assert!(observed_frame(b'O', 1, limit - 1, 0, limit).is_ok());
                    assert!(observed_frame(b'O', 1, limit, 0, limit).is_err());
                    Ok((0, b"{}".to_vec(), Vec::new()))
                })
                .unwrap();
        }
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn full_collection_requires_context_then_base_before_any_originals() {
    use chrono_judge_ci::{full_collection_requirements_with_inputs, originals::PreparedCheck};
    use serde_json::json;
    let mut input = json!({
        "schema":"prepared", "request_sha256":"digest", "source":"check", "profile":"profile",
        "candidate":"candidate", "initial":false, "evidence":{}, "originals":[]
    });
    let reject = |value| {
        let prepared: PreparedCheck = serde_json::from_value(value).unwrap();
        full_collection_requirements_with_inputs(Path::new("."), "profile", &prepared, &|_| {
            panic!("missing coordinates must precede migration")
        })
        .unwrap_err()
    };
    assert_eq!(reject(input.clone()), "full collection context missing");
    input["context"] = json!({"path":"ctx", "raw":[], "sha256":"a", "semantic_digest":"b"});
    assert_eq!(reject(input), "full base missing");
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn scoped_query_rejects_an_outside_profile_before_reading_it() {
    let request =
        br#"{"operation":"schedule","profile":"../outside","candidate":"abc","initial":true}"#;
    assert!(
        query(Path::new("."), request)
            .unwrap_err()
            .contains("invalid relative path")
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn scheduling_rejects_profile_errors_in_input_order_before_querying_git() {
    use serde_json::json;
    use std::fs;
    let root = std::env::temp_dir().join(format!("ci-profile-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let path = root.join("profile");
    let request =
        br#"{"operation":"schedule","profile":"profile","candidate":"abc","initial":true}"#;
    let reject = |config: &serde_json::Value, expected: &str| {
        fs::write(&path, serde_json::to_vec(config).unwrap()).unwrap();
        assert_eq!(query(&root, request).unwrap_err(), expected);
    };
    let mut config = json!({
        "schema":"chrono-ci-check/v3",
        "judge":{"program":"judge","timeout_seconds":1,"output_limit_bytes":256},
        "report_path":".chrono-harness/state/out",
        "policy":{
            "filemap":"files","projects":"projects","artifacts":[".chrono-harness/state/"],
            "required_inputs":[], "operation_timeout_seconds":1,"operation_output_limit_bytes":64,
            "collection_limits":{"manifest_bytes":0,"report_bytes":0}
        }
    });
    let mut bad = config.clone();
    let mut valid = config.clone();
    valid["schema"] = json!("chrono-ci-check/v1");
    valid["policy"]
        .as_object_mut()
        .unwrap()
        .remove("collection_limits");
    reject(&valid, "expected full nonzero lowercase OID: abc");
    let mut input: chrono_judge_ci::wire::Request = serde_json::from_value(json!({
        "protocol":"chrono-ci-judge/v1", "request_id":"inventory", "host_root":root,
        "config_path":"profile", "config_sha256":"wrong", "candidate":"abc", "initial":true
    }))
    .unwrap();
    let stale = chrono_judge_ci::judge(&input);
    assert_eq!(
        stale.results[0].cause,
        "config does not match candidate/request"
    );
    input.config_sha256 = digest(&fs::read(&path).unwrap());
    let rejected = chrono_judge_ci::judge(&input);
    assert_eq!(rejected.request_id, "inventory");
    assert_eq!(
        rejected.status,
        verified_collection::result_types::Status::Failed
    );
    assert_eq!(rejected.results.len(), 1);
    assert_eq!(rejected.results[0].id, "ci.inventory");
    assert_eq!(
        rejected.results[0].cause,
        "expected full nonzero lowercase OID: abc"
    );
    assert_eq!(rejected.evidence["candidate"], "abc");
    assert_eq!(rejected.evidence["executed"], json!([]));
    assert_eq!(rejected.evidence["parity"], "unestablished");
    bad["policy"]["selection_evidence"] = json!(null);
    bad["policy"]["operation_timeout_seconds"] = json!(0);
    reject(&bad, "unsupported selection_evidence representation");
    bad["policy"]["selection_evidence"] = json!("reachable-graph/v1");
    reject(&bad, "invalid operation bounds");
    bad["policy"]["inherit_environment"] = json!(["BAD=KEY"]);
    reject(
        &bad,
        "invalid or overlapping inherited operation environment key",
    );
    bad["policy"]["registration_config"] = json!("registered");
    reject(
        &bad,
        "registered environments select inherited inputs in registration_config",
    );
    bad = config.clone();
    bad["schema"] = json!("chrono-ci-check/v2");
    reject(&bad, "v2 requires facts_config");
    bad["policy"]["facts_config"] = json!("../outside");
    reject(&bad, "invalid relative path: \"../outside\"");
    bad["policy"]["facts_config"] = json!("outside");
    reject(&bad, "facts_config must reside in .chrono-harness/");
    bad["policy"]["facts_config"] = json!(".chrono-harness/facts");
    reject(&bad, "CI units require chrono-ci-check/v3");
    bad = config.clone();
    bad["policy"]["required_inputs"] = json!(["../left", "../right"]);
    bad["policy"]["artifacts"] = json!([]);
    reject(&bad, "artifact declarations required");
    bad["policy"]["artifacts"] = json!(["目录/", "../escape/"]);
    reject(&bad, "invalid relative path: \"../escape\"");
    bad["policy"]["artifacts"] = json!([".chrono-harness/state/out"]);
    reject(&bad, "report must reside in declared artifact directory");
    bad["policy"]["artifacts"] = json!([".chrono-harness/state/"]);
    reject(&bad, "invalid relative path: \"../left\"");

    // Later invalid keys, adoption and bounds cannot mask the first local
    // program failure. A registered endpoint ignores the local table.
    bad["policy"]["required_inputs"] = json!([]);
    bad["policy"]["tools"] = json!({"first":"ok","next":"","z?":""});
    bad["policy"]["adoption_base"] = json!("abc");
    bad["policy"]["operation_timeout_seconds"] = json!(0);
    bad["policy"]["inherit_environment"] = json!(["A", "CHRONO_PROCESS_FDS"]);
    reject(
        &bad,
        "invalid or overlapping inherited operation environment key",
    );
    bad["policy"]["inherit_environment"] = json!(["A", "B"]);
    bad["policy"]["environment"] = json!({"B":"literal"});
    reject(
        &bad,
        "invalid or overlapping inherited operation environment key",
    );
    bad["policy"]["inherit_environment"] = json!([]);
    reject(&bad, "empty tool program");
    bad["policy"]["tools"]["next"] = json!("second");
    reject(&bad, "invalid ID \"z?\"");
    bad["policy"]["registration_config"] = json!("registered");
    reject(&bad, "expected full nonzero lowercase OID: abc");
    bad["policy"]["adoption_base"] = json!("a".repeat(40));
    reject(&bad, "invalid operation bounds");

    reject(&config, "invalid collection limit manifest_bytes: 0");
    config["policy"]["collection_limits"]["manifest_bytes"] = json!(1);
    reject(&config, "invalid collection limit report_bytes: 0");
    config["policy"]["collection_limits"]["report_bytes"] = json!(1);
    reject(&config, "v3 requires explicit units");
    config["policy"]["units"] = json!({});
    reject(&config, "v3 requires explicit shared_operations");
    config["policy"]["shared_operations"] = json!({});
    reject(&config, "CI units must be nonempty");
    let unit = json!({"tests":["test:one"],"report_path":".chrono-harness/state/out-old"});
    config["policy"]["units"] = json!({"a":unit,"b":unit});
    let invalid = "CI unit report collision, undeclared artifact or empty test assignment";
    reject(&config, invalid);
    config["policy"]["units"]["b"]["report_path"] = json!(".chrono-harness/state/out");
    reject(&config, invalid);
    config["policy"]["units"]["b"]["report_path"] = json!(".chrono-harness/state/out/report");
    reject(&config, "CI report paths overlap");
    config["policy"]["units"]["b"]["tests"] = json!([]);
    reject(&config, invalid);
    config["policy"]["units"]["b"]["report_path"] = json!("outside");
    reject(
        &config,
        "unit reports and collection manifests must reside in .chrono-harness/state/",
    );
    config["policy"]["units"]["!"] = json!({"tests":[],"report_path":"../x"});
    reject(&config, "invalid CI unit ID: \"!\"");
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("missing", &path).unwrap();
    assert_eq!(
        query(&root, request).unwrap_err(),
        format!("symlink path is not allowed: {}", path.display())
    );
    fs::remove_file(&path).unwrap();
    fs::remove_dir(&root).unwrap();
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn program_resolution_and_identity_use_the_first_regular_file() {
    use std::fs;
    use verified_collection::file_counts::{
        file_identity, first_file, program_search, resolve_program,
    };
    let root = std::env::temp_dir().join(format!("ci-program-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    for dir in ["a", "b", "c"] {
        fs::create_dir(root.join(dir)).unwrap();
    }
    fs::create_dir(root.join("a/tool")).unwrap();
    let data = vec![42; 65537];
    fs::write(root.join("b/tool"), &data).unwrap();
    fs::write(root.join("c/tool"), b"later").unwrap();
    let path = resolve_program(&root, "tool", Some("missing:a:b:c")).unwrap();
    assert_eq!(path, root.join("b/tool"));
    assert_eq!(
        file_identity(&path).unwrap(),
        (digest(&data), data.len() as u64)
    );
    assert_eq!(
        resolve_program(&root, "c/tool", Some("b")).unwrap(),
        root.join("c/tool")
    );
    assert_eq!(
        resolve_program(&root, "tool", Some("a")).unwrap_err(),
        "executable not found: tool"
    );
    assert!(
        file_identity(&root)
            .unwrap_err()
            .starts_with("not a regular input file: ")
    );
    assert!(
        file_identity(&root.join("absent"))
            .unwrap_err()
            .contains("absent")
    );
    assert_eq!(
        first_file(3, |i| {
            assert!(i < 2);
            i == 1
        }),
        Some(1)
    );
    assert_eq!(program_search(true, Some("ignored"), || panic!()), Ok(None));
    assert_eq!(
        program_search(false, Some("supplied"), || panic!()),
        Ok(Some("supplied"))
    );
    assert_eq!(
        program_search(false, None, || Some("host")),
        Ok(Some("host"))
    );
    assert_eq!(
        program_search::<&str, _>(false, None, || None),
        Err("PATH is missing")
    );
    fs::remove_file(root.join("b/tool")).unwrap();
    fs::remove_file(root.join("c/tool")).unwrap();
    for dir in ["a/tool", "a", "b", "c"] {
        fs::remove_dir(root.join(dir)).unwrap();
    }
    fs::remove_dir(&root).unwrap();
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn full_schedule_requires_a_base_and_rejects_scoped_fields() {
    for request in [
        br#"{"operation":"full-schedule","profile":"p","candidate":"c"}"#.as_slice(),
        br#"{"operation":"full-schedule","profile":"p","candidate":"c","base":"b","initial":true}"#,
    ] {
        let error = query(Path::new("."), request).unwrap_err();
        assert!(
            error.contains("missing field") || error.contains("unknown field"),
            "{error}"
        );
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn collection_only_accepts_a_manifest_under_the_declared_state_root() {
    let request = br#"{"operation":"collect","profile":"profile.json","manifest":"README.md","candidate":"x","initial":true}"#;
    assert!(
        query(Path::new("."), request)
            .unwrap_err()
            .contains("must reside")
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn unit_query_rejects_profile_and_unit_drift_before_reading_the_original() {
    use serde_json::json;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let report = ".chrono-harness/state/a/check.json";
    let digest = "5399ca3f602934d92f370ad3a154782e0bc126daa02ce7dabc6426cdd2c60438";
    let request = |profile_sha256: &str, unit: &str, path: &str| {
        let input = json!({"operation":"unit-originals", "profile":"unit-profile.json",
            "profile_sha256":profile_sha256, "unit":unit,
            "report":{"path":path,"sha256":"deliberately-wrong"},
            "transport":{"source_directory":".chrono-harness/state/a/","directory":".chrono-harness/state/download/"}});
        query(&root, &serde_json::to_vec(&input).unwrap()).unwrap_err()
    };
    assert_eq!(
        request("changed", "unit-a", report),
        "collection check profile changed"
    );
    assert_eq!(
        request("changed", "other", "wrong"),
        "collection check profile changed"
    );
    assert_eq!(
        request(digest, "other", report),
        "unit report differs from profile registration"
    );
    assert_eq!(
        request(digest, "unit-a", "wrong"),
        "unit report differs from profile registration"
    );
}

#[cfg(not(verus_keep_ghost))]
#[allow(dead_code)]
#[path = "../../judge-ci/src/scheduling_git.rs"]
mod scheduling_git;

#[cfg(not(verus_keep_ghost))]
#[test]
fn scoped_reader_binds_each_frame_to_the_requested_endpoint_and_root() {
    use scheduling_git::{Connection, Reader};
    use serde_json::{Value, json};
    use std::{
        cell::RefCell, io::BufReader, os::unix::process::ExitStatusExt, process::ExitStatus,
    };
    let root = Path::new("host");
    let mut sent = Vec::new();
    let replies = [
        Value::Null,
        json!("base-tree"),
        json!({"values":{"cfg":{"id":"head"}},"effective_path":"cfg"}),
        json!({"values":{"files":{"rows":[1]}}}),
        json!([0, 255]),
        json!({}),
        json!({"input":{"kind":"blob","mode":"100644","oid":"blob"}}),
        json!(["base-id"]),
        json!({"clean":true}),
        json!({"processes":["read"]}),
    ]
    .map(|v| format!("{}\n", json!({"Ok":v})))
    .concat();
    let mut waited = false;
    let reader = Reader {
        root: root.into(),
        base: Some("base-id".into()),
        candidate: "head-id".into(),
        connection: Some(RefCell::new(Connection {
            child: &mut waited,
            wait: |flag| {
                **flag = true;
                Ok(ExitStatus::from_raw(0))
            },
            input: Some(&mut sent),
            output: BufReader::new(replies.as_bytes()),
        })),
    };
    assert_eq!(
        reader
            .verify_config(Path::new("other"), "head-id")
            .unwrap_err(),
        "E_GIT_FACTS: unexpected root"
    );
    for error in [
        reader.verify_oid(root, "other").unwrap_err(),
        reader.parents(root, "other").unwrap_err(),
        reader.blob(root, "other", "f").unwrap_err(),
    ] {
        assert_eq!(error, "E_GIT_FACTS: unexpected commit");
    }
    reader.verify_config(root, "head-id").unwrap();
    assert_eq!(reader.verify_oid(root, "base-id").unwrap(), "base-tree");
    assert_eq!(
        reader
            .registry_snapshot(root, "head-id", "cfg")
            .unwrap()
            .values["cfg"]["id"],
        "head"
    );
    assert_eq!(
        reader.filemap_sources(root, "base-id", "custom").unwrap()["files"]["rows"],
        json!([1])
    );
    assert_eq!(reader.blob(root, "head-id", "input").unwrap(), [0, 255]);
    assert!(reader.tree(root, "base-id").unwrap().is_empty());
    let tree = scheduling_git::inventory(reader.tree(root, "head-id").unwrap()).unwrap();
    assert_eq!(tree["input"], ("100644".to_string(), "blob".to_string()));
    assert_eq!(reader.parents(root, "head-id").unwrap(), ["base-id"]);
    assert_eq!(
        reader.checkout::<Value>(root, &["state/".into()]).unwrap(),
        json!({"clean":true})
    );
    assert_eq!(reader.finish().unwrap(), json!({"processes":["read"]}));
    assert!(waited);
    let frames: Vec<Value> = String::from_utf8(sent)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(
        json!(frames),
        json!([
            {"op":"verify-config","candidate":"head-id"},
            {"op":"verify-tree","endpoint":"base"},
            {"op":"registry-at","endpoint":"candidate","config":"cfg"},
            {"op":"filemap-at","endpoint":"base","path":"custom"},
            {"op":"blob-bytes","commit":"head-id","path":"input"},
            {"op":"tree-entries","endpoint":"base","retain_output_modes":false},
            {"op":"tree-entries","endpoint":"candidate","retain_output_modes":true},
            {"op":"parents","commit":"head-id"},
            {"op":"checkout-excluding","artifacts":["state/"]},
            {"op":"observation"}
        ])
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn failed_tree_read_closes_input_before_drop_waits_for_the_child() {
    use scheduling_git::{Connection, Reader};
    use std::{
        cell::{Cell, RefCell},
        io::{self, BufReader, Write},
    };

    struct Pipe<'a>(&'a Cell<bool>, &'a mut Vec<u8>);
    impl Write for Pipe<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.1.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Drop for Pipe<'_> {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    let closed = Cell::new(false);
    let waits = Cell::new(0);
    let mut sent = Vec::new();
    let root = Path::new("host");
    let error = {
        let reader = Reader {
            root: root.into(),
            base: Some("same".into()),
            candidate: "same".into(),
            connection: Some(RefCell::new(Connection {
                child: (&closed, &waits),
                wait: |(closed, waits)| {
                    assert!(closed.get());
                    waits.set(waits.get() + 1);
                    Err(io::Error::other("wait failed"))
                },
                input: Some(Pipe(&closed, &mut sent)),
                output: BufReader::new(&b"{\"Err\":\"tree unavailable\"}\n"[..]),
            })),
        };
        assert_eq!(
            reader.tree(root, "other").err().unwrap(),
            "E_GIT_FACTS: unexpected commit"
        );
        let error = reader.tree(root, "same").err().unwrap();
        assert!(!closed.get());
        assert_eq!(waits.get(), 0);
        error
    };
    assert_eq!(error, "tree unavailable");
    assert_eq!(waits.get(), 1);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&sent).unwrap(),
        serde_json::json!({"op":"tree-entries","endpoint":"candidate","retain_output_modes":true})
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn reader_finish_prioritizes_wait_and_trailing_bytes_over_observation_errors() {
    use scheduling_git::{Connection, Reader, collected_inputs, reader_program};
    use std::{
        cell::RefCell, io::BufReader, os::unix::process::ExitStatusExt, process::ExitStatus,
    };
    let empty: Reader = Reader::default();
    assert_eq!(
        empty.verify_oid(Path::new("elsewhere"), "").unwrap_err(),
        "E_GIT_FACTS: unexpected root"
    );
    assert_eq!(
        empty.verify_oid(Path::new(""), "").unwrap_err(),
        "Git facts session not open"
    );
    assert!(empty.finish().unwrap().is_null());
    let run = |body: &[u8], code: i32| {
        let reader = Reader {
            root: "host".into(),
            base: None,
            candidate: "head".into(),
            connection: Some(RefCell::new(Connection {
                child: code,
                wait: |n| {
                    if *n < 0 {
                        Err(std::io::Error::other("wait"))
                    } else {
                        Ok(ExitStatus::from_raw(*n << 8))
                    }
                },
                input: Some(Vec::new()),
                output: BufReader::new(body),
            })),
        };
        reader.finish().unwrap_err()
    };
    let extra = b"{\"Err\":\"observation\"}\nextra";
    assert_eq!(run(extra, -1), "wait");
    assert!(run(extra, 7).contains("exit status: 7"));
    assert_eq!(run(extra, 0), "E_PROTOCOL: trailing Git facts reply");
    assert_eq!(run(b"{\"Err\":\"observation\"}\n", 0), "observation");
    assert_eq!(
        run(b"{\"Ok\":null}", 0),
        "E_PROTOCOL: incomplete Git facts response"
    );
    assert_eq!(
        collected_inputs::<u8, _>(Err("read"), Err("wait")),
        Err("wait")
    );
    assert_eq!(
        collected_inputs::<u8, _>(Err("read"), Ok(Some("exit"))),
        Err("read")
    );
    assert_eq!(collected_inputs(Ok(1), Ok(Some("exit"))), Err("exit"));
    assert_eq!(collected_inputs(Ok(1), Ok(None::<&str>)), Ok(1));
    assert_eq!(
        reader_program(true, || Err::<u8, _>("canonical"), || panic!()),
        Err("canonical")
    );
    assert_eq!(reader_program(false, || panic!(), || 3), Ok::<_, &str>(3));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn scheduler_stops_before_observation_when_either_endpoint_or_recheck_fails() {
    use serde_json::{Value, json};
    let replies = [
        json!({"bound":false}),
        Value::Null,
        json!("old"),
        json!("new"),
        json!({"effective_path":"cfg","values":{"cfg":{}}}),
        json!({"effective_path":"cfg","values":{"cfg":{}}}),
        Value::Null,
        Value::Null,
    ];
    for index in 0..=replies.len() {
        let mut sent = Vec::new();
        let wire = replies
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let row = if i == index {
                    json!({"Err":"stop"})
                } else {
                    json!({"Ok":v})
                };
                format!("{row}\n")
            })
            .collect::<String>();
        let result =
            scheduling_git::collect(&mut sent, wire.as_bytes(), "profile", "before", "after");
        if index < replies.len() {
            assert_eq!(result.err().unwrap(), "stop");
            assert_eq!(sent.iter().filter(|&&b| b == b'\n').count(), index + 1);
        } else {
            assert!(result.unwrap().observation.is_null());
        }
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn scheduling_reads_fixed_snapshots_and_preserves_the_first_git_error() {
    use serde_json::{Value, json};
    let response = |value: Value| format!("{}\n", json!({"Ok":value}));
    let before = response(json!({"effective_path":"before","values":{"before":{"v":1}}}));
    let after = response(json!({"effective_path":"after","values":{"after":{"v":2}}}));
    let setup = [
        response(json!({"bound":true})),
        response(Value::Null),
        response(json!("tree-a")),
        response(json!("tree-b")),
    ]
    .concat();
    let observation = json!({"processes":[{"argv":["git","show"]}]});
    let frames = [
        setup.clone(),
        before.clone(),
        after,
        response(Value::Null),
        response(observation.clone()),
    ]
    .concat();
    let mut sent = Vec::new();
    let pair = scheduling_git::collect(&mut sent, frames.as_bytes(), "policy", "a", "b").unwrap();
    assert_eq!(pair.previous.values["before"]["v"], 1);
    assert_eq!(pair.candidate.effective_path, "after");
    assert_eq!(pair.candidate.values["after"]["v"], 2);
    assert_eq!(pair.observation, observation);
    let operations = String::from_utf8(sent)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        json!(operations),
        json!([
            {"mode":"config","config":"policy","base":"a","candidate":"b"},
            {"op":"verify-config","candidate":"b"},{"op":"verify-tree","endpoint":"base"},
            {"op":"verify-tree","endpoint":"candidate"},{"op":"registry-snapshot","endpoint":"base"},
            {"op":"registry-snapshot","endpoint":"candidate"},{"op":"verify-config","candidate":"b"},{"op":"observation"}
        ])
    );
    let mut sent = Vec::new();
    let refused = format!("{setup}{before}{{\"Err\":\"missing registry\"}}\n");
    let error = scheduling_git::collect(&mut sent, refused.as_bytes(), "policy", "a", "b")
        .err()
        .unwrap();
    assert_eq!(error, "missing registry");
    assert_eq!(String::from_utf8(sent).unwrap().lines().count(), 6);
    for bad in [
        frames.trim_end().to_owned(),
        format!("{frames}extra"),
        frames.replace(&response(observation), &response(Value::Null)),
    ] {
        assert!(scheduling_git::collect(Vec::new(), bad.as_bytes(), "policy", "a", "b").is_err());
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn full_route_selection_projects_each_original_registry_against_its_own_tree() {
    use serde_json::{Value, json};
    let path = "map.json";
    let proof = "proof/Solution.lean";
    let declaration = json!({"selector":{"path":proof}});
    let snapshot = json!({"effective_path":"cfg","values":{
        "cfg":{"registries":{"filemap":path,"projects":"projects.json"}},
        (path):{"files":[],"reserved_files":[declaration]},"projects.json":{},
        "filemap.paper.json":{"files":[]}
    }});
    let replies = [
        json!({"bound":true}),
        Value::Null,
        json!("before"),
        json!("after"),
        snapshot.clone(),
        snapshot.clone(),
        json!({}),
        json!({(proof):{"mode":"100644","kind":"blob","oid":"0123456789abcdef0123456789abcdef01234567"}}),
        Value::Null,
        json!({"processes":[]}),
    ];
    let wire = replies.map(|r| format!("{}\n", json!({"Ok":r}))).concat();
    let mut sent = Vec::new();
    let inputs = scheduling_git::collect(&mut sent, wire.as_bytes(), "cfg", "a", "b").unwrap();
    let tree_queries: Vec<Value> = std::str::from_utf8(&sent)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|q| q["op"] == "tree-entries")
        .collect();
    assert_eq!(
        tree_queries,
        vec![
            json!({"op":"tree-entries","endpoint":"base","retain_output_modes":false}),
            json!({"op":"tree-entries","endpoint":"candidate","retain_output_modes":true}),
        ]
    );
    for (endpoint, tree, tracked) in [
        (inputs.previous, inputs.previous_tree, false),
        (inputs.candidate, inputs.candidate_tree, true),
    ] {
        assert_eq!(
            endpoint.values[path]["reserved_files"],
            json!([declaration])
        );
        let docs = scheduling_git::route_documents(endpoint, tree.as_ref(), |op, query| {
            assert_eq!(op, "filemap-tree-view-v1");
            assert_eq!(
                query["tree"],
                if tracked {
                    json!({(proof):"100644"})
                } else {
                    json!({})
                }
            );
            assert_eq!(query["documents"], snapshot["values"]);
            let (files, origins) = if tracked {
                (
                    json!([{"path":proof}]),
                    json!({(proof):{"path":path,"pointer":"/reserved_files/0"}}),
                )
            } else {
                (json!([]), json!({}))
            };
            Ok(serde_json::from_value(
                json!({"filemap":{"files":files},"projects":{},"file_origins":origins}),
            )
            .unwrap())
        })
        .unwrap();
        assert!(docs[path].get("reserved_files").is_none());
        assert_eq!(
            docs[path]["files"],
            if tracked {
                json!([{"path":proof}])
            } else {
                json!([])
            }
        );
        assert_eq!(
            docs["filemap.paper.json"],
            snapshot["values"]["filemap.paper.json"]
        );
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn inventory_resolves_only_the_selected_judge_table_and_declared_check_operations() {
    use scheduling_git::{Snapshot, registered_check_nodes};
    use serde_json::json;
    let mut snapshot: Snapshot = serde_json::from_value(json!({
        "effective_path": "mac.json", "values": {
            "mac.json": {"registries":{"judges":"mac-judges.json"}, "canonical_check":{
                "operation":"validate.delta","inputs":{"local":{"operation":"prepare.local"},"ci":{"operation":"prepare.ci"}}}},
            "mac-judges.json":{"judges":[{"id":"registration"}]},
            "other-judges.json":{"judges":[{"id":"other-platform"}]},
            "FILEMAP.json":{"project_edges":[{"from":"tool:lookup","to":"judge:unregistered"}]}
        }
    })).unwrap();
    assert_eq!(
        registered_check_nodes(&snapshot).unwrap(),
        [
            "judge:registration",
            "operation:validate.delta",
            "operation:prepare.local",
            "operation:prepare.ci",
        ]
    );
    snapshot.values.remove("mac-judges.json");
    assert_eq!(
        registered_check_nodes(&snapshot).unwrap_err(),
        "missing registered judge document: mac-judges.json"
    );
    snapshot.values.insert(
        "mac-judges.json".into(),
        json!({"judges":[{"id":"b"},{"id":"a"},{"id":"b"}]}),
    );
    snapshot.values.get_mut("mac.json").unwrap()["canonical_check"]["inputs"]["local"]["operation"] =
        json!(false);
    assert_eq!(
        registered_check_nodes(&snapshot).unwrap(),
        [
            "judge:b",
            "judge:a",
            "judge:b",
            "operation:validate.delta",
            "operation:prepare.ci"
        ]
    );
    for (table, expected) in [
        (
            json!({"judges":[{"id":"b"},{}]}),
            "registered judge ID missing",
        ),
        (json!({"judges":null}), "judge bindings missing"),
    ] {
        snapshot.values.insert("mac-judges.json".into(), table);
        assert_eq!(registered_check_nodes(&snapshot).unwrap_err(), expected);
    }
    snapshot.values.insert("mac.json".into(), json!({}));
    assert_eq!(
        registered_check_nodes(&snapshot).unwrap_err(),
        "missing judge registry path"
    );
    snapshot.values.remove("mac.json");
    assert_eq!(
        registered_check_nodes(&snapshot).unwrap_err(),
        "missing effective registration config"
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn route_projection_preserves_lookup_errors_and_only_appends_generated_rows() {
    use scheduling_git::{Snapshot, route_documents};
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    let tree = BTreeMap::from([
        ("b".into(), ("100644".into(), "one".into())),
        ("z".into(), ("100755".into(), "two".into())),
        ("link".into(), ("120000".into(), "link".into())),
    ]);
    let source = json!({"effective_path":"cfg", "values":{
        "cfg":{"registries":{"filemap":"map","projects":"projects"}},
        "map":{"reserved_files":[{}],"files":[{"path":"declared"}]},
        "filemap.shard.json":{"files":[{"path":"shard"}]}
    }});
    let snapshot = |doc: &Value| serde_json::from_value::<Snapshot>(doc.clone()).unwrap();
    let mut missing = source.clone();
    missing["values"]["cfg"]["registries"] = json!({});
    let unchanged = route_documents(snapshot(&missing), None, |_, _| panic!("no tree")).unwrap();
    assert_eq!(unchanged, snapshot(&missing).values);
    for (refs, expected) in [
        (json!({}), "missing registered FILEMAP path"),
        (json!({"filemap":"map"}), "missing registered projects path"),
    ] {
        missing["values"]["cfg"]["registries"] = refs;
        let error = route_documents(snapshot(&missing), Some(&tree), |_, _| {
            panic!("invalid paths")
        })
        .unwrap_err();
        assert_eq!(error, expected);
    }
    let mut plain = source.clone();
    plain["values"]["map"] = json!({"files":[]});
    let result = route_documents(snapshot(&plain), Some(&tree), |op, input| {
        assert_eq!(op, "filemap-view-v1");
        assert!(input.get("tree").is_none());
        Ok(serde_json::from_value(json!({"filemap":{},"projects":{}})).unwrap())
    });
    assert_eq!(
        result.unwrap_err(),
        "missing projected FILEMAP reservations"
    );

    let view = json!({
        "filemap":{"files":[{"path":"z"},{"path":"declared"},{"path":"shard"},{},
            {"path":"b"},{"path":"z","repeat":true}]},
        "projects":{},
        "file_origins":{
            "b":{"path":"map","pointer":"/reserved_files/0"},
            "z":{"path":"map","pointer":"/reserved_files/0"},
            "shard":{"path":"filemap.shard.json","pointer":"/files/0"},
            "declared":{"path":"map","pointer":"/reserved_files_extra/0"}
        }
    });
    let project = |doc: &Value, v: &Value| {
        route_documents(snapshot(doc), Some(&tree), |op, input| {
            assert_eq!(op, "filemap-tree-view-v1");
            assert_eq!(input["path"], "map");
            assert_eq!(input["projects_path"], "projects");
            assert_eq!(
                input["tree"],
                json!({"b":"100644","z":"100755","link":"120000"})
            );
            assert_eq!(input["documents"], doc["values"]);
            Ok(serde_json::from_value(v.clone()).unwrap())
        })
    };
    let result = project(&source, &view).unwrap();
    assert_eq!(
        result["map"],
        json!({"files":[{"path":"declared"},{"path":"z"},{"path":"b"},{"path":"z","repeat":true}]})
    );
    assert_eq!(
        result["filemap.shard.json"],
        source["values"]["filemap.shard.json"]
    );

    let mut bad = view.clone();
    bad["filemap"] = json!({"reserved_files":[]});
    bad["file_origins"] = Value::Null;
    assert_eq!(
        project(&source, &bad).unwrap_err(),
        "E_FILEMAP_RESERVATION: tree view did not consume reserved_files"
    );
    bad["filemap"] = json!({});
    assert_eq!(
        project(&source, &bad).unwrap_err(),
        "E_FILEMAP_RESERVATION: missing file origins"
    );
    bad["file_origins"] = view["file_origins"].clone();
    let mut no_files = source.clone();
    no_files["values"]["map"]["files"] = Value::Null;
    assert_eq!(
        project(&no_files, &bad).unwrap_err(),
        "E_FILEMAP_RESERVATION: missing root files"
    );
    assert_eq!(
        project(&source, &bad).unwrap_err(),
        "E_FILEMAP_RESERVATION: missing projected files"
    );
    bad["file_origins"]["z"]["path"] = json!("other");
    for pointer in [
        "/reserved_files/1",
        "/reserved_files/0/x",
        "/reserved_files/",
    ] {
        bad["file_origins"]["b"]["pointer"] = json!(pointer);
        assert_eq!(
            project(&no_files, &bad).unwrap_err(),
            "E_FILEMAP_RESERVATION: invalid reservation origin for b"
        );
    }
    bad["file_origins"]["b"]["pointer"] = json!("/reserved_files/0");
    assert_eq!(
        project(&source, &bad).unwrap_err(),
        "E_FILEMAP_RESERVATION: invalid reservation origin for z"
    );
    for name in ["link", "absent"] {
        let mut rejected = view.clone();
        rejected["file_origins"][name] = json!({"path":"map","pointer":"/reserved_files/0"});
        assert_eq!(
            project(&source, &rejected).unwrap_err(),
            format!("E_FILEMAP_RESERVATION: invalid reservation origin for {name}")
        );
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn reservation_conflicts_scan_base_then_candidate_in_path_order() {
    use scheduling_git::{FilemapReservations, InventoryTree, project_filemap};
    use serde_json::json;
    use std::collections::BTreeMap;

    let base = InventoryTree::from([
        ("m".into(), ("100644".into(), "old".into())),
        ("z".into(), ("100644".into(), "last".into())),
    ]);
    let mut candidate = base.clone();
    candidate.insert("a".into(), ("100644".into(), "new".into()));
    candidate.get_mut("m").unwrap().1 = "changed".into();
    candidate.remove("z");
    let reserve = |tree: &InventoryTree, selector: &str| {
        let docs = BTreeMap::from([(
            "map".into(),
            json!({"files":[],"reserved_files":[selector]}),
        )]);
        project_filemap("map", "pr", None, &docs, tree, |_, _| {
            let origins = tree
                .keys()
                .map(|name| {
                    (
                        name.clone(),
                        json!({"path":"map","pointer":"/reserved_files/0"}),
                    )
                })
                .collect::<BTreeMap<_, _>>();
            Ok(serde_json::from_value(
                json!({"filemap":{"files":[]},"file_origins":origins,"projects":{}}),
            )
            .unwrap())
        })
        .unwrap()
        .1
        .unwrap()
    };
    let old = reserve(&base, "first");
    let check = |t: &InventoryTree| {
        let new = reserve(t, "second");
        FilemapReservations::check_delta(Some(&old), Some(&new), &base, t)
    };
    let expect = |name| {
        format!(
            "E_FILEMAP_RESERVATION: changed reserved path {name} requires unchanged base declarations"
        )
    };
    assert_eq!(check(&candidate).unwrap_err(), expect("m"));
    candidate.insert("m".into(), base["m"].clone());
    assert_eq!(check(&candidate).unwrap_err(), expect("z"));
    candidate.insert("z".into(), base["z"].clone());
    assert_eq!(check(&candidate).unwrap_err(), expect("a"));
    check(&base).unwrap();
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn scoped_filemap_selects_direct_or_registered_sources_at_its_own_endpoint() {
    use scheduling_git::{Snapshot, scoped_filemap};
    use serde_json::json;
    use std::collections::BTreeMap;

    let path = "custom/index.json";
    let part = "custom/filemap.project.json";
    let root = json!({"files":[]});
    let row = json!({"path":"site/index.html"});
    let projected = json!({"files":[row]});
    let snapshot: Snapshot = serde_json::from_value(json!({
        "effective_path":"host.json","values":{
            "host.json":{"registries":{"filemap":path}},
            (path):root, (part):{"files":[row]}
        }
    }))
    .unwrap();
    assert_eq!(
        scoped_filemap(
            path,
            Some(&snapshot),
            || panic!("reread cached sources"),
            |documents| {
                assert_eq!(documents, &snapshot.values);
                Ok(projected.clone())
            }
        )
        .unwrap(),
        projected
    );

    let custom = "site/FILEMAP.json";
    let direct = BTreeMap::from([
        (custom.to_owned(), root.clone()),
        ("site/filemap.extra.json".to_owned(), json!({"files":[row]})),
    ]);
    assert_eq!(
        scoped_filemap(
            custom,
            Some(&snapshot),
            || Ok(direct.clone()),
            |documents| {
                assert_eq!(documents, &direct);
                Ok(projected.clone())
            }
        )
        .unwrap(),
        projected
    );

    let single = BTreeMap::from([(path.to_owned(), root.clone())]);
    assert_eq!(
        scoped_filemap(
            path,
            None,
            || Ok(single.clone()),
            |documents| {
                assert_eq!(documents, &single);
                Ok(documents[path].clone())
            }
        )
        .unwrap(),
        root
    );
    assert_eq!(
        scoped_filemap(
            path,
            None,
            || Err("missing fixed-commit source".into()),
            |_| -> Result<serde_json::Value, String> {
                panic!("incomplete sources must not be projected")
            }
        )
        .unwrap_err(),
        "missing fixed-commit source"
    );
    assert_eq!(
        scoped_filemap(
            path,
            None,
            || Ok(single),
            |_| Err::<serde_json::Value, _>("duplicate registration".into())
        )
        .unwrap_err(),
        "duplicate registration"
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn scoped_filemap_uses_the_existing_operation_without_root_reservations() {
    use scheduling_git::project_filemap;
    use serde_json::json;
    use std::collections::BTreeMap;

    let path = "host/FILEMAP.json";
    let filemap = json!({"schema_version":2,"files":[]});
    let documents = BTreeMap::from([(path.to_owned(), filemap.clone())]);
    let tree = BTreeMap::from([("docs/readme".into(), ("100644".into(), "blob".into()))]);
    let (view, reservations) = project_filemap(path, "projects.json", Some("check.json"), &documents, &tree, |op, input| {
        assert_eq!(op, "filemap-view-v1");
        assert_eq!(input, &json!({"path":path,"projects_path":"projects.json","config_path":"check.json","documents":documents}));
        Ok(serde_json::from_value(json!({"filemap":filemap,"projects":{"scripts":["book"]},"config":{"policy":{"units":{"book":{"tests":["test:book"]}}}}})).unwrap())
    })
    .unwrap();
    assert_eq!(view.filemap, filemap);
    assert_eq!(view.projects["scripts"], json!(["book"]));
    assert_eq!(
        view.config.unwrap()["policy"]["units"]["book"]["tests"],
        json!(["test:book"])
    );
    assert!(reservations.is_none());
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn scoped_reservation_views_bind_fixed_modes_and_protect_proof_deltas() {
    use scheduling_git::{FilemapReservations, InventoryTree, Snapshot, project_filemap};
    use serde_json::{Value, json};
    use std::collections::BTreeMap;

    let path = "host/FILEMAP.json";
    let shard = "host/filemap.docs.json";
    let proof = "pilot/Modules/Inner/Solution.lean";
    let empty = BTreeMap::from([
        ("docs/link".into(), ("120000".into(), "link".into())),
        (
            "vendor/subproject".into(),
            ("160000".into(), "commit".into()),
        ),
    ]);
    let mut populated = empty.clone();
    populated.insert(proof.into(), ("100755".into(), "proof".into()));
    let literal = json!({"path":path});
    let docs = json!({"path":"docs/guide.md"});
    let generated = json!({"path":proof,"owner":"pilot","surface":"product","cost":"small",
        "edges":[{"kind":"test-execution","to":"test:proof"}]});
    let declaration = json!({"selector":{"directory":"pilot/Modules","suffix":".lean"},
        "owner":"pilot","surface":"product","cost":"small","edges":generated["edges"]});
    let project = |tree: &InventoryTree, declaration: &Value, materialized: bool| {
        let mut registration: Snapshot = serde_json::from_value(json!({
            "effective_path":"host/config.json","values":{
                "host/config.json":{"registries":{"filemap":path}},
                (path):{"schema_version":2,"files":[literal],"reserved_files":[declaration]},
                (shard):{"files":[docs]}
            }
        }))
        .unwrap();
        let mut files = vec![literal.clone(), docs.clone()];
        let mut origins = json!({
            (path):{"path":path,"pointer":"/files/0"},
            "docs/guide.md":{"path":shard,"pointer":"/files/0"}
        });
        if materialized {
            files.push(generated.clone());
            origins[proof] = json!({"path":path,"pointer":"/reserved_files/0"});
        }
        let (map, reservations) = project_filemap(path, "projects.json", Some("check.json"), &registration.values, tree, |op, input| {
            assert_eq!(op, "filemap-tree-view-v1");
            assert_eq!(input["path"], path);
            assert_eq!(input["documents"], json!(registration.values));
            let mut modes = json!({"docs/link":"120000","vendor/subproject":"160000"});
            if materialized {
                modes[proof] = json!(tree[proof].0);
            }
            assert_eq!(input["tree"], modes);
            Ok(serde_json::from_value(
                json!({"filemap":{"schema_version":2,"files":files},"projects":{"scripts":[]},"file_origins":origins}),
            )
            .unwrap())
        })
        .unwrap();
        assert_eq!(map.filemap["files"], json!(files));
        let reservations = reservations.unwrap();
        reservations.project_registration(path, &mut registration);
        let root_files = if materialized {
            json!([literal, generated])
        } else {
            json!([literal])
        };
        assert_eq!(
            registration.values[path],
            json!({"schema_version":2,"files":root_files})
        );
        assert_eq!(registration.values[shard], json!({"files":[docs]}));
        reservations
    };
    let before = project(&empty, &declaration, false);
    let after = project(&populated, &declaration, true);
    let check = FilemapReservations::check_delta;
    check(None, Some(&before), &empty, &empty).unwrap();
    check(Some(&before), Some(&after), &empty, &populated).unwrap();
    check(Some(&after), Some(&before), &populated, &empty).unwrap();
    for res in [
        check(None, Some(&after), &empty, &populated),
        check(Some(&after), None, &populated, &empty),
    ] {
        assert!(res.unwrap_err().contains(proof));
    }
    let mut edited = populated.clone();
    edited.get_mut(proof).unwrap().0 = "100644".into();
    let mut changed_declaration = declaration.clone();
    changed_declaration["cost"] = json!("other");
    let edited_view = project(&edited, &changed_declaration, true);
    assert!(check(Some(&after), Some(&edited_view), &populated, &edited).is_err());
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn scoped_reservation_projection_propagates_the_registration_rejection() {
    use scheduling_git::project_filemap;
    use serde_json::json;
    use std::collections::BTreeMap;

    let path = "FILEMAP.json";
    let documents = BTreeMap::from([(path.to_owned(), json!({"reserved_files":[]}))]);
    for modes in ["120000", "160000"] {
        let tree = BTreeMap::from([("Solution.lean".into(), (modes.into(), "oid".into()))]);
        let result = project_filemap(
            path,
            "projects.json",
            Some("check.json"),
            &documents,
            &tree,
            |op, input| {
                assert_eq!(op, "filemap-tree-view-v1");
                assert_eq!(input["tree"]["Solution.lean"], modes);
                Err("registration rejected a reserved nonregular entry".into())
            },
        );
        assert_eq!(
            result.unwrap_err(),
            "registration rejected a reserved nonregular entry"
        );
    }
}

#[cfg(not(verus_keep_ghost))]
use chrono_judge_ci::originals;
#[cfg(not(verus_keep_ghost))]
#[path = "../../judge-ci/src/runtime_session/originals.rs"]
mod collector_reader;

#[cfg(not(verus_keep_ghost))]
#[allow(dead_code)]
#[path = "../../judge-ci/src/route_wire.rs"]
mod route_wire;

#[cfg(not(verus_keep_ghost))]
#[test]
fn timeout_wire_preserves_exact_large_values_in_plans_and_observations() {
    use route_wire::{Plan, Tool};
    use serde_json::{Value, json};
    let mut plan = json!({"operations":["check"],"output_limit_bytes":1});
    let mut tool = json!({"program":"check","path":"/check","basename":"check","sha256":"sha",
        "version":{"argv":[],"cwd":".","environment":{},"environment_digest":"",
        "stdin_sha256":"","stdout_bytes":[],"stderr_bytes":[],"stdout_sha256":"",
        "stderr_sha256":"","failure":null,"exit_code":0,"stdout":"","stderr":"",
        "executable":"/check","sha256":"sha"}});
    let observation =
        |row: &Value| serde_json::from_value::<Tool>(row.clone()).and_then(serde_json::to_value);
    for seconds in [(1u64 << 53) - 1, 1 << 53, (1 << 53) + 1, u64::MAX] {
        let expected = if seconds < 1 << 53 {
            json!(seconds)
        } else {
            json!(seconds.to_string())
        };
        for value in [json!(seconds), expected.clone()] {
            plan["timeout_seconds"] = value.clone();
            let decoded: Plan = serde_json::from_value(plan.clone()).unwrap();
            assert_eq!(decoded.timeout_seconds, seconds);
            assert_eq!(
                serde_json::to_value(decoded).unwrap()["timeout_seconds"],
                expected
            );
            tool["version"]["timeout_seconds"] = value;
            assert_eq!(
                observation(&tool).unwrap()["version"]["timeout_seconds"],
                expected
            );
        }
    }
    for bad in [
        "7",
        "09007199254740992",
        "+9007199254740992",
        "18446744073709551616",
    ] {
        plan["timeout_seconds"] = json!(bad);
        assert!(serde_json::from_value::<Plan>(plan.clone()).is_err());
        tool["version"]["timeout_seconds"] = json!(bad);
        assert!(observation(&tool).is_err());
    }
    tool["version"]["timeout_seconds"] = Value::Null;
    assert!(
        observation(&tool).unwrap()["version"]
            .get("timeout_seconds")
            .is_none()
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn original_stream_rejects_misplaced_frames_and_stops_after_a_late_refusal() {
    use serde_json::{Value, json};
    let op = json!({"operation":"restore-scoped-process"});
    let read = json!({"read_original":{"path":"a","sha256":"A"}});
    let second = json!({"read_original":{"path":"b","sha256":"B"}});
    let yes = json!({"send_original":true});
    for (input, expected) in [
        (
            format!("{yes}\n"),
            "E_PROTOCOL: unexpected original transfer",
        ),
        ("{\"Err\":\"stop\"}\n".into(), "stop"),
    ] {
        let mut output = vec![];
        let err = collector_reader::transfer::<Value>(
            &mut input.as_bytes(),
            &mut output,
            &op,
            &mut |_| panic!("no read requested"),
        )
        .unwrap_err();
        assert_eq!(err, expected);
        assert_eq!(output, format!("{op}\n").as_bytes());
    }
    for (reply, expected) in [
        (json!({"Err":"budget"}), "budget"),
        (
            read.clone(),
            "E_PROTOCOL: invalid original length acknowledgement",
        ),
    ] {
        let input = format!("{read}\n{yes}\n{second}\n{reply}\n");
        let mut output = vec![];
        let mut calls = vec![];
        let err = collector_reader::transfer::<Value>(
            &mut input.as_bytes(),
            &mut output,
            &op,
            &mut |item| {
                calls.push(item.path.clone());
                Ok(if item.path == "a" {
                    vec![0xff, 0]
                } else {
                    b"refused".to_vec()
                })
            },
        )
        .unwrap_err();
        assert_eq!(calls, ["a", "b"]);
        assert_eq!(err, expected);
        let header = format!("{op}\n{{\"Ok\":2}}\n");
        assert_eq!(
            output,
            [header.as_bytes(), &[0xff, 0], b"{\"Ok\":7}\n"].concat()
        );
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn collector_sends_raw_original_only_after_size_admission() {
    use serde_json::{Value, json};
    let operation = json!({"operation":"restore-scoped-process","limit":3});
    let path = ".chrono-harness/state/out";
    let read = json!({"read_original":{"path":path,"sha256":"retained"}});
    let bytes = [0, 0xff, b'\n'];
    let input = format!("{read}\n{{\"send_original\":true}}\n{{\"Ok\":\"restored\"}}\n");
    let mut output = Vec::new();
    let mut supply = |original: &originals::Original| {
        assert_eq!(original.path, path);
        assert_eq!(original.sha256, "retained");
        Ok(bytes.to_vec())
    };
    let result: String =
        collector_reader::transfer(&mut input.as_bytes(), &mut output, &operation, &mut supply)
            .unwrap();
    assert_eq!(result, "restored");
    let header = format!("{operation}\n{{\"Ok\":3}}\n");
    assert_eq!(output, [header.as_bytes(), &bytes].concat());
    for (reply, message) in [
        (r#"{"Err":"over budget"}"#, "over budget"),
        (
            r#"{"Ok":"early success"}"#,
            "invalid original length acknowledgement",
        ),
        (
            r#"{"send_original":false}"#,
            "invalid original length acknowledgement",
        ),
        ("", "incomplete runner response"),
    ] {
        let input = format!(
            "{read}\n{reply}{}",
            if reply.is_empty() { "" } else { "\n" }
        );
        let mut output = Vec::new();
        let error = collector_reader::transfer::<Value>(
            &mut input.as_bytes(),
            &mut output,
            &operation,
            &mut supply,
        )
        .unwrap_err();
        assert!(error.contains(message), "{error}");
        assert_eq!(output, header.as_bytes());
    }
    let input = format!("{read}\n{{\"Err\":\"reader error\"}}\n");
    let mut output = Vec::new();
    let error = collector_reader::transfer::<Value>(
        &mut input.as_bytes(),
        &mut output,
        &operation,
        &mut |_| Err("reader error".into()),
    )
    .unwrap_err();
    assert_eq!(error, "reader error");
    assert_eq!(
        output,
        format!("{operation}\n{{\"Err\":\"reader error\"}}\n").as_bytes()
    );
}

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(not(verus_keep_ghost))]
#[test]
fn registered_source_endpoints_keep_each_document_and_stop_on_the_first_error() {
    use chrono_judge_ci::{PlanningEndpoint, SourceEndpoint};
    use serde_json::json;
    use std::{cell::RefCell, path::Path};

    let document = |id: &str| -> PlanningEndpoint {
        serde_json::from_value(json!({
            "config":{"profile":id}, "filemap":{"files":[id]}, "projects":{"owner":id}
        }))
        .unwrap()
    };
    let old = document("old");
    let new = document("new");
    for failure in [None, Some("old"), Some("new")] {
        let calls = RefCell::new(Vec::new());
        let result = SourceEndpoint::registered(
            Path::new("checkout"),
            ("base", &old),
            ("head", &new),
            |root, service, request| {
                assert_eq!(root, Path::new("checkout"));
                assert_eq!(service, "judge-evidence-v1");
                let id = request["config"]["profile"].as_str().unwrap();
                assert_eq!(
                    request,
                    json!({"operation":"artifact-directories","config":{"profile":id}})
                );
                calls.borrow_mut().push(id.to_owned());
                if failure == Some(id) {
                    Err(format!("refused {id}"))
                } else {
                    Ok(vec![format!("out/{id}")])
                }
            },
        );
        let expected = if failure == Some("old") {
            vec!["old"]
        } else {
            vec!["old", "new"]
        };
        assert_eq!(calls.into_inner(), expected);
        if let Some(id) = failure {
            assert_eq!(result.err().unwrap(), format!("refused {id}"));
        } else {
            assert_eq!(
                serde_json::to_value(result.unwrap()).unwrap(),
                json!([
                    {"commit":"base","filemap":{"files":["old"]},"projects":{"owner":"old"},"artifacts":["out/old"]},
                    {"commit":"head","filemap":{"files":["new"]},"projects":{"owner":"new"},"artifacts":["out/new"]}
                ])
            );
        }
    }
}

#[cfg(not(verus_keep_ghost))]
mod scoped_chain {
    use chrono_judge_ci::{GitEvidence, Inventory, ScopedCommands, inventory, wire::Request};
    use serde_json::{Value, json};
    use std::{cell::RefCell, fs, os::unix::process::ExitStatusExt, process::ExitStatus};

    const MAP: &str = ".chrono-harness/FILEMAP.json";
    const SHARD: &str = ".chrono-harness/filemap.app.json";
    const CONFIG: &str = ".chrono-harness/config.json";
    const FILE: &str = "src/app.rs";
    const PROJECTS: &str = "projects";
    const PROFILE: &str = "profile";
    const CANONICAL: &str = "canonical.json";
    const TEST: &str = "test:check";

    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    enum Case {
        Repair,
        RepairReplay,
        EditedFile,
        EditedShard,
        MovedRow,
        DuplicateEdge,
        DuplicateTool,
        BadAction,
        ChangedTools,
        MovedReport,
        ToolsAndEnvironment,
        TwoBoundTools,
        ActionArgs,
        Collection,
        AdoptAssignments,
        CandidateAssignment,
        EmptyTail,
        DuplicateTail,
        MultipleActions,
        MovedAction,
        Rebound,
        Edges,
        MissingTarget,
        NewSchema,
        Environment,
        Inherited,
        MissingBaseIdentity,
        WrongRetirement,
        Blocked,
        ScheduleError,
        BadInvocation,
        OrderDrift,
        SourceError,
        First,
        FirstProfile,
        FirstCached,
        FirstUntracked,
        FirstInvalid,
        FirstRemoved,
        FirstRemovedAndMissing,
        FirstProjects,
        FirstBadProjects,
        HistoricEdges,
        HistoricBrokenProject,
        HistoricBrokenScript,
        HistoricProjectsOnly,
        WrongAdoption,
    }

    // Use original Git frames and command inputs. Only the process replies are supplied here.
    fn run(case: Case) -> Result<Inventory, String> {
        use Case::*;
        let first = matches!(
            case,
            First
                | FirstProfile
                | FirstCached
                | FirstUntracked
                | FirstInvalid
                | FirstRemoved
                | FirstRemovedAndMissing
                | FirstProjects
                | FirstBadProjects
        );
        let read_canonical = matches!(case, FirstProfile | FirstInvalid);
        let transition = matches!(
            case,
            ChangedTools
                | MovedReport
                | ToolsAndEnvironment
                | TwoBoundTools
                | Blocked
                | ScheduleError
                | WrongRetirement
                | CandidateAssignment
        );
        let execute = case != ChangedTools;
        // Collection verifies the checkout but does not admit a new invocation entry.
        let admit_entry = execute && case != Collection;
        let action = matches!(
            case,
            ActionArgs | Collection | MultipleActions | MovedAction | NewSchema
        );
        let repair = matches!(
            case,
            Repair
                | RepairReplay
                | EditedFile
                | EditedShard
                | MovedRow
                | DuplicateEdge
                | DuplicateTool
                | BadAction
                | BadInvocation
                | OrderDrift
                | SourceError
        );
        let local = case == Inherited;
        let projects_blob = matches!(case, FirstProjects | FirstBadProjects);
        let historical = matches!(
            case,
            HistoricEdges
                | HistoricBrokenProject
                | HistoricBrokenScript
                | HistoricProjectsOnly
                | WrongAdoption
                | AdoptAssignments
        );
        let invalid_base =
            matches!(case, DuplicateTool | BadAction) || (historical && case != AdoptAssignments);
        let base = "a".repeat(40);
        let head = "b".repeat(40);
        let root = std::env::temp_dir().join(format!("judge-ci-{:?}-{}", case, std::process::id()));
        fs::create_dir(&root).unwrap();
        // Inert regular files for candidate program resolution, never executed.
        for name in ["routes", "registration"] {
            fs::write(root.join(name), []).unwrap();
        }
        let mut profile = json!({
            "schema":"chrono-ci-check/v3","judge":{"program":"judge","timeout_seconds":7,"output_limit_bytes":4096},
            "report_path":".chrono-harness/state/main",
            "policy":{"filemap":MAP,"projects":PROJECTS,"registration_config":CONFIG,"facts_config":CONFIG,
                "environment":{"A":"local"},"artifacts":[".chrono-harness/state/"],"required_inputs":[],
                "operation_timeout_seconds":7,"operation_output_limit_bytes":4096,
                "units":{"ci":{"tests":[TEST,"test:tool","test:stable"],"report_path":".chrono-harness/state/ci"}},
                "shared_operations":{}}
        });
        if case == RepairReplay {
            profile["policy"]["selection_evidence"] = json!("reachable-graph/v1");
        }
        if first || historical {
            profile["policy"]["adoption_base"] = json!(base);
        }
        if historical {
            profile["policy"]["required_inputs"] = json!([PROFILE, FILE]);
            if case == AdoptAssignments {
                profile["policy"]["bindings"] = json!({
                    (TEST):["build","docs"], "test:tool":["build","lint"], "test:stable":["old"]
                });
            }
            if case == WrongAdoption {
                profile["policy"]["adoption_base"] = json!("c".repeat(40));
            }
        }
        let local_tools = |value: &mut Value| {
            value["policy"]
                .as_object_mut()
                .unwrap()
                .remove("registration_config");
            value["policy"]["tools"] = json!({
                "chrono-judge-registration":"./registration","chrono-judge-routes":"./routes",
                "chrono-judge-filemap":"filemap","rust":"compiler","fmt":"fmt-new","text":"docs"
            });
        };
        if local {
            local_tools(&mut profile);
        }
        let bytes = serde_json::to_vec(&profile).unwrap();
        let mut old_profile = profile.clone();
        if case == MovedReport {
            old_profile["policy"]["units"]["ci"]["report_path"] =
                json!(".chrono-harness/state/previous-ci");
        }
        if transition {
            old_profile["policy"]["units"]["ci"]["tests"]
                .as_array_mut()
                .unwrap()
                .push(json!("test:old"));
        }
        if matches!(case, Environment | ToolsAndEnvironment | TwoBoundTools) {
            old_profile["policy"]["environment"]["A"] = json!("previous");
        }
        if local {
            // Inherited inputs live in the policy only for a non-registry profile.
            old_profile["policy"]["inherit_environment"] = json!(["OLD_INPUT"]);
        } else if case == MissingBaseIdentity {
            local_tools(&mut old_profile);
        }
        let old_bytes = serde_json::to_vec(&old_profile).unwrap();
        fs::write(root.join(PROFILE), &bytes).unwrap();
        let request:Request = serde_json::from_value(json!({
            "protocol":"chrono-ci-judge/v1","request_id":"ci","host_root":root,
            "config_path":PROFILE,"config_sha256":super::digest(&bytes),"base":base,"candidate":head,"initial":false
        })).unwrap();

        let operation = |id: &str, tool: &str| json!({"operation":id,"tool":tool,"argv":[id]});
        let mut projects = json!({"schema_version":2,"owners":["app"],"projects":[{"id":"app",
            "actions":{"check":operation("build","rust"),"lint":operation("lint","fmt"),
                "unchanged":operation("docs","text"),"old":operation("old","fmt")}}],"scripts":[]});
        let expected_tail = json!([{
            "owner":"project:app", "operation":"old", "tool":"fmt",
            "argv":["old","--input","a b","--input",""],
            "output_contract":{"version":"1","commit":"candidate"}
        }]);
        // An unselected tail operation still belongs to both complete method tables.
        if case == First {
            let tail = &mut projects["projects"][0]["actions"]["old"];
            tail["argv"] = json!(["old", "--input", "a b", "--input", ""]);
            tail["output_contract"] = json!({"version":"1","commit":"candidate"});
        }
        if case == BadAction {
            // A missing tool must win over a malformed argument on the same action.
            projects["projects"][0]["actions"]["check"]["tool"] = json!("missing");
            projects["projects"][0]["actions"]["check"]["argv"] = json!(["bad\0argument"]);
        }
        if first || matches!(case, NewSchema | Collection | AdoptAssignments) {
            projects["owners"] = json!(["app", "launcher"]);
            projects["scripts"] = json!([{"id":"launcher","actions":{}}]);
        }
        if case == AdoptAssignments {
            let docs = projects["projects"][0]["actions"]
                .as_object_mut()
                .unwrap()
                .remove("unchanged")
                .unwrap();
            projects["scripts"][0]["actions"]["docs"] = docs;
        }
        let mut old_projects = projects.clone();
        match case {
            HistoricBrokenProject => {
                // A bad operation in the second project precedes the missing scripts array.
                old_projects["projects"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"id":"extra","actions":{"bad":{"operation":false}}}));
                old_projects.as_object_mut().unwrap().remove("scripts");
            }
            HistoricBrokenScript => {
                old_projects["scripts"] = json!([{"id":"early","actions":{}},
                    {"id":"broken"},{"id":"later","actions":{"bad":{}}}]);
            }
            AdoptAssignments => {
                old_projects["projects"][0]["actions"]
                    .as_object_mut()
                    .unwrap()
                    .remove("lint");
            }
            ActionArgs | Collection => {
                old_projects["projects"][0]["actions"]["check"]["argv"] = json!(["build", "old"])
            }
            MultipleActions => {
                // 'old' has an owner but no binding at either endpoint.
                for name in ["check", "lint", "old"] {
                    old_projects["projects"][0]["actions"][name]["argv"] = json!(["previous"]);
                }
            }
            MovedAction => {
                let prior = old_projects["projects"][0]["actions"]
                    .as_object_mut()
                    .unwrap()
                    .remove("check")
                    .unwrap();
                old_projects["scripts"] = json!([{"id":"legacy","actions":{"check":prior}}]);
                old_projects["owners"] = json!(["app", "legacy"]);
            }
            NewSchema => old_projects["schema_version"] = json!(1),
            _ => {}
        }
        let plan =
            |id: &str| json!({"operations":[id],"timeout_seconds":4,"output_limit_bytes":512});
        let mut files = vec![MAP, SHARD, CONFIG, PROJECTS, PROFILE, "judges"];
        if read_canonical {
            files.push(CANONICAL);
        }
        files.push(FILE);
        let mut map = json!({"schema_version":2,"project_edges":[],"files":[],
            "execution_plans":{(TEST):plan("build"),"test:tool":plan("lint"),"test:stable":plan("docs")}});
        for path in &files[..files.len() - 1] {
            map["files"].as_array_mut().unwrap().push(json!({
                "path":path,"owner":"app","surface":"product","cost":"unknown","edges":[]}));
        }
        let edge = json!({"kind":"test-execution","to":TEST});
        let row =
            json!({"path":FILE,"owner":"app","surface":"product","cost":"unknown","edges":[edge]});
        let mut shard = json!({"files":[row]});
        if case == DuplicateEdge {
            shard["files"][0]["edges"] = json!([edge, edge]);
        }
        if case == EditedShard {
            shard["extra"] = json!("changed");
        }
        let old_shard = if repair {
            json!({"files":[]})
        } else {
            shard.clone()
        };
        if case == AdoptAssignments {
            map["schema_version"] = json!(1);
            map.as_object_mut().unwrap().remove("execution_plans");
        }
        let mut old_map = map.clone();
        if case == MovedReport {
            old_map["execution_plans"]["test:tool"]["timeout_seconds"] = json!(3);
            old_map["execution_plans"]["test:stable"]["output_limit_bytes"] = json!(511);
        }
        if case == MovedRow {
            // Projection sees the same existing row. Its original document lost it.
            let moved = map["files"].as_array_mut().unwrap().remove(0);
            shard["files"].as_array_mut().unwrap().push(moved);
        }
        if matches!(
            case,
            HistoricEdges | HistoricBrokenProject | HistoricBrokenScript | AdoptAssignments
        ) {
            old_map["files"]
                .as_array_mut()
                .unwrap()
                .retain(|row| row["path"] != PROFILE);
        }
        if case == HistoricEdges {
            old_map["project_edges"] =
                json!([{"from":"project:app","kind":"compile","to":"tool:historic"}]);
        }
        if case == MovedAction {
            old_map["execution_plans"]["test:tool"]["operations"] = json!(["lint", "build"]);
        }
        if case == Rebound {
            old_map["execution_plans"][TEST] = plan("old");
        }
        if case == Edges {
            old_map["project_edges"] = json!([
                {"from":"file:projects","kind":"test-execution","to":"test:tool"},
                {"from":"project:app","kind":"runtime-input","to":"tool:fmt"},
                {"from":"tool:text","kind":"build-input","to":"environment:B"}
            ]);
            map["project_edges"] = json!([
                {"from":"project:app","kind":"compile","to":"tool:rust"},
                {"from":"tool:text","kind":"compile","to":"environment:B"}
            ]);
        } else if case == MissingTarget {
            map["project_edges"] = json!([
                {"from":"project:app","kind":"compile","to":"tool:missing"},
                {"from":"project:app","kind":"invalid","to":"tool:rust"}
            ]);
        }
        if transition {
            old_map["execution_plans"]["test:old"] = plan("old");
            old_map["execution_scheduling"] = json!({"max_running":1,"resources":[],"claims":{}});
            if case == TwoBoundTools {
                old_map["execution_plans"]["test:old"]["operations"] = json!(["old", "docs"]);
            }
        }
        let mut config = json!({"schema_version":5,"registries":{"filemap":MAP,"judges":"judges"},
            "tools":[{"id":"chrono-judge-registration","program":"./registration"},
                {"id":"chrono-judge-routes","program":"./routes"},
                {"id":"chrono-judge-filemap","program":"filemap"},
                {"id":"rust","program":"compiler"},{"id":"fmt","program":"fmt-new"},{"id":"text","program":"docs"}],
            "artifacts":[{"path":".chrono-harness/state/"}],
            "environment":{"inputs":[],"inherit":[],"values":{"A":"registered","B":"fixed"}}});
        let canonical_doc = json!({"schema":"canonical-test","entry":"retained"});
        if read_canonical || case == FirstUntracked {
            config["canonical_check"] = json!({"profile":CANONICAL});
        } else if case == FirstCached {
            config["canonical_check"] = json!({"profile":PROFILE});
        }
        let mut old_config = config.clone();
        if transition {
            old_config["tools"][4]["program"] = json!("fmt-old");
            if case == TwoBoundTools {
                old_config["tools"][5]["program"] = json!("previous-docs");
            }
        } else if case == DuplicateTool {
            old_config["tools"][5]["id"] = json!("fmt");
        }
        let docs = |cfg: &Value, fm: &Value, part: &Value| {
            json!({
                (CONFIG):cfg,(MAP):fm,(SHARD):part,(PROJECTS):projects,"judges":{"judges":[]}
            })
        };
        let mut before = docs(&old_config, &old_map, &old_shard);
        before[PROJECTS] = old_projects.clone();
        if case == HistoricProjectsOnly {
            before = json!({(PROJECTS):old_projects});
        }
        let mut after = docs(&config, &map, &shard);
        if projects_blob {
            after.as_object_mut().unwrap().remove(PROJECTS);
            after[PROFILE] = json!({"stale":true});
        }
        let tree = |candidate: bool| {
            let mut tree = json!({});
            for &path in &files {
                if first && !candidate && path != FILE {
                    continue;
                }
                if !candidate
                    && historical
                    && (path == PROFILE || (case == HistoricProjectsOnly && path != PROJECTS))
                {
                    continue;
                }
                let touched = (repair && path == SHARD)
                    || (matches!(case, MovedRow | EditedShard) && path == MAP)
                    || (case == AdoptAssignments && matches!(path, PROJECTS | MAP | PROFILE))
                    || (action && path == PROJECTS)
                    || (matches!(case, MovedAction | Edges | MissingTarget | Rebound)
                        && path == MAP)
                    || (case == EditedFile && path == FILE)
                    || (path == PROFILE && old_profile != profile)
                    || (transition && matches!(path, MAP | CONFIG));
                tree[path] = json!({"mode":"100644","kind":"blob","oid":if candidate && touched {&head} else {&base}});
            }
            if !candidate && matches!(case, FirstRemoved | FirstRemovedAndMissing) {
                for path in ["z-last", "t-first"] {
                    tree[path] = json!({"mode":"100644","kind":"blob","oid":base});
                }
            } else if candidate && case == FirstRemovedAndMissing {
                tree["unregistered"] = json!({"mode":"100644","kind":"blob","oid":head});
            }
            tree
        };
        let facts = json!({"config":"fixed","processes":["reader"]});
        let mut expected = Vec::new();
        let mut replies = String::new();
        let mut frame = |input: Value, reply: Value| {
            expected.push(input);
            replies.push_str(&format!("{}\n", json!({"Ok":reply})));
        };
        let verify = json!({"op":"verify-config","candidate":head});
        let blob =
            |commit: &str, path: &str| json!({"op":"blob-bytes","commit":commit,"path":path});
        let registry =
            |endpoint: &str| json!({"op":"registry-at","endpoint":endpoint,"config":CONFIG});
        let view = |endpoint: &str| json!({"op":"tree-entries","endpoint":endpoint,"retain_output_modes":endpoint=="candidate"});
        frame(
            json!({"mode":"scoped","config":CONFIG,"base":base,"candidate":head}),
            json!({"bound":true}),
        );
        frame(verify.clone(), Value::Null);
        frame(
            json!({"op":"verify-tree","endpoint":"candidate"}),
            json!("head-tree"),
        );
        frame(blob(&head, PROFILE), json!(bytes));
        if execute {
            frame(
                json!({"op":"checkout-excluding","artifacts":[".chrono-harness/state/"]}),
                json!({"head":head,"tracked":[],"untracked":[".chrono-harness/state/report"],"index_flags":["index"]}),
            );
        }
        let filemap = |endpoint: &str| json!({"op":"filemap-at","endpoint":endpoint,"path":MAP});
        if !local {
            frame(
                registry("candidate"),
                json!({"effective_path":CONFIG,"values":after}),
            );
        }
        frame(
            json!({"op":"verify-tree","endpoint":"base"}),
            json!("base-tree"),
        );
        frame(view("base"), tree(false));
        if !first && case != WrongAdoption {
            if !historical {
                frame(blob(&base, PROFILE), json!(old_bytes));
            }
            if local || case == MissingBaseIdentity {
                frame(filemap("base"), json!({"values":before}));
            } else {
                frame(
                    registry("base"),
                    json!({"effective_path":CONFIG,"values":before}),
                );
            }
        }
        if !invalid_base {
            frame(view("candidate"), tree(true));
        }
        if local {
            frame(filemap("candidate"), json!({"values":after}));
        }
        if projects_blob {
            let bytes = if case == FirstBadProjects {
                b"{".to_vec()
            } else {
                serde_json::to_vec(&projects).unwrap()
            };
            frame(blob(&head, PROJECTS), json!(bytes));
        }
        if read_canonical {
            let doc = if case == FirstInvalid {
                b"{".to_vec()
            } else {
                serde_json::to_vec(&canonical_doc).unwrap()
            };
            frame(blob(&head, CANONICAL), json!(doc));
        }
        if matches!(case, MovedRow | EditedShard) {
            // MAP sorts before SHARD. Formatting alone is harmless, but a
            // moved row rejects here and must prevent both later blob reads.
            frame(
                blob(&base, MAP),
                json!(serde_json::to_vec(&old_map).unwrap()),
            );
            frame(
                blob(&head, MAP),
                json!(serde_json::to_vec_pretty(&map).unwrap()),
            );
        }
        if repair && !invalid_base && !matches!(case, EditedFile | DuplicateEdge | MovedRow) {
            frame(
                blob(&base, SHARD),
                json!(serde_json::to_vec(&old_shard).unwrap()),
            );
            frame(
                blob(&head, SHARD),
                json!(serde_json::to_vec(&shard).unwrap()),
            );
        }
        let reached_assignments = !invalid_base
            && !matches!(
                case,
                EditedFile
                    | EditedShard
                    | MovedRow
                    | DuplicateEdge
                    | FirstInvalid
                    | FirstRemovedAndMissing
                    | FirstBadProjects
                    | MissingTarget
                    | DuplicateTail
                    | EmptyTail
            );
        let reached_closure = reached_assignments
            && !matches!(case, ScheduleError | AdoptAssignments | CandidateAssignment);
        let reached_selection = reached_closure && case != FirstRemoved;
        if reached_selection {
            if !first {
                frame(blob(&base, PROFILE), json!(old_bytes));
            }
            frame(blob(&head, PROFILE), json!(bytes));
            if !first && !local && !matches!(case, BadInvocation | MissingBaseIdentity) {
                frame(verify, Value::Null);
                frame(json!({"op":"observation"}), facts.clone());
            }
            if !matches!(
                case,
                BadInvocation | Blocked | OrderDrift | MissingBaseIdentity | WrongRetirement
            ) {
                frame(json!({"op":"observation"}), facts.clone());
            }
        }
        frame(json!({"op":"observation"}), facts.clone());
        let mut sent = Vec::new();
        let writer = RefCell::new(Some(&mut sent));
        let calls = std::sync::Mutex::new(Vec::<String>::new());
        let expected_owners = if first {
            // No selected test belongs to this script. Initial inventory still covers it.
            json!(["file:src/app.rs", "project:app", "script:launcher"])
        } else {
            json!(["file:src/app.rs", "project:app"])
        };
        let selected = if first
            || matches!(
                case,
                Environment | ToolsAndEnvironment | TwoBoundTools | Inherited | MovedReport
            ) {
            vec![TEST, "test:stable", "test:tool"]
        } else if transition || matches!(case, MovedAction | MultipleActions) {
            vec![TEST, "test:tool"]
        } else {
            vec![TEST]
        };
        let bound = json!({"config":CONFIG,"git_facts":{"config":"fixed"}});
        let mut reader = Default::default();
        let mut evidence = GitEvidence::default();
        let commands = ScopedCommands {
            spawn_git: &|cmd| {
                assert_eq!(cmd.get_program(), "chrono-harness");
                assert_eq!(cmd.get_current_dir(), Some(root.as_path()));
                assert_eq!(
                    cmd.get_args().collect::<Vec<_>>(),
                    ["exec-with-descriptors-v1", "chrono-harness", "git-facts-v1"]
                );
                Ok((writer.borrow_mut().take(), replies.as_bytes(), ()))
            },
            wait_git: |_| Ok(ExitStatus::from_raw(0)),
            index: &|dir, service, request| {
                assert_eq!(dir, root);
                assert_eq!(service, "judge-evidence-v1");
                assert_eq!(
                    request,
                    json!({"operation":"checkout-index-issue","flags":["index"]})
                );
                calls.lock().unwrap().push("index".into());
                Ok(None)
            },
            runner: &|dir, op, input| {
                if op == "compiler-output-v1" {
                    assert_eq!(dir, root);
                    assert_eq!(case, First);
                    assert_eq!(
                        input,
                        &json!({"operation":"validate-contract","contract":{"version":"1","commit":"candidate"}})
                    );
                    calls.lock().unwrap().push(op.into());
                    return Ok(());
                }
                assert_eq!(dir, root);
                assert_eq!(op, "check-invocation-v1");
                assert_eq!(
                    input,
                    &json!({"mode":"scoped-request","request":request,"config":config,"admit_entry":admit_entry})
                );
                calls.lock().unwrap().push(op.into());
                if case == BadInvocation {
                    Err("invalid invocation".into())
                } else {
                    Ok(())
                }
            },
            invoke: &|dir, cmd, stdin| {
                assert_eq!(dir, root);
                let [op] = cmd.args.as_slice() else {
                    panic!("unexpected query arguments")
                };
                assert_eq!(cmd.timeout_seconds, 7);
                assert_eq!(
                    cmd.output_limit_bytes,
                    if matches!(op.as_str(), "closure-v1" | "source-plan-v1") {
                        67108864
                    } else {
                        4096
                    }
                );
                let input: Value = serde_json::from_slice(stdin).unwrap();
                calls.lock().unwrap().push(op.clone());
                let reply = match op.as_str() {
                    "filemap-view-v1" => {
                        assert!(cmd.program.ends_with("/registration"));
                        assert_eq!(input["path"], MAP);
                        assert_eq!(input["projects_path"], PROJECTS);
                        let docs = &input["documents"];
                        let before = !first
                            && calls
                                .lock()
                                .unwrap()
                                .iter()
                                .filter(|s| *s == "filemap-view-v1")
                                .count()
                                == 1;
                        if historical && before {
                            assert!(input.get("config_path").is_none());
                            assert!(docs.get(PROFILE).is_none());
                        } else {
                            assert_eq!(input["config_path"], PROFILE);
                            assert_eq!(
                                &docs[PROFILE],
                                if before { &old_profile } else { &profile }
                            );
                        }
                        assert_eq!(
                            &docs[PROJECTS],
                            if before { &old_projects } else { &projects }
                        );
                        let mut fm = docs[MAP].clone();
                        fm["files"]
                            .as_array_mut()
                            .unwrap()
                            .extend(docs[SHARD]["files"].as_array().unwrap().clone());
                        json!({"projects":docs[PROJECTS],"filemap":fm,"config":docs[PROFILE]})
                    }
                    "scoped-execution-v1" => {
                        let mut bindings = json!({});
                        if case == AdoptAssignments {
                            assert_eq!(input["filemap"], json!({"schema_version":1}));
                            bindings[TEST] = json!([{"operation":"build","owner":"project:app"}]);
                            bindings["test:tool"] =
                                json!([{"operation":"build","owner":"project:app"}]);
                            if input["projects"] == projects {
                                bindings["test:stable"] =
                                    json!([{"operation":"old","owner":"project:app"}]);
                            } else {
                                assert_eq!(input["projects"], old_projects);
                            }
                        } else {
                            for (key, plan) in
                                input["filemap"]["execution_plans"].as_object().unwrap()
                            {
                                let owner = if key == TEST
                                    && input["projects"]["scripts"][0]["id"] == "legacy"
                                {
                                    "script:legacy"
                                } else {
                                    "project:app"
                                };
                                bindings[key] =
                                    json!([{"operation":plan["operations"][0],"owner":owner}]);
                            }
                        }
                        if matches!(case, DuplicateTail | EmptyTail)
                            && calls
                                .lock()
                                .unwrap()
                                .iter()
                                .filter(|s| *s == "scoped-execution-v1")
                                .count()
                                == 2
                        {
                            let row = bindings["test:tool"][0].clone();
                            assert_eq!(row, json!({"owner":"project:app","operation":"lint"}));
                            bindings["test:tool"] = if case == EmptyTail {
                                json!([])
                            } else {
                                json!([row,{"owner":"project:app","operation":"build"}])
                            };
                        }
                        bindings
                    }
                    "check-unit-assignments-v1" => {
                        assert!(
                            !matches!(case, EmptyTail | DuplicateTail),
                            "{case:?} reached assignment"
                        );
                        assert!(cmd.program.ends_with("/routes"));
                        let endpoint = if input["plans"].get("test:old").is_some() {
                            &old_profile
                        } else {
                            &profile
                        };
                        assert_eq!(
                            input["execution_units"]["units"],
                            endpoint["policy"]["units"]
                        );
                        let first_assignment = calls
                            .lock()
                            .unwrap()
                            .iter()
                            .filter(|s| *s == "check-unit-assignments-v1")
                            .count()
                            == 1;
                        if case == AdoptAssignments {
                            // Only this pair exists in full across the old project and script.
                            // The mixed binding lacks lint and test:stable was not registered.
                            assert!(first_assignment);
                            assert_eq!(
                                input["plans"],
                                json!({
                                    (TEST):{"operations":["build","docs"],"timeout_seconds":7,"output_limit_bytes":4096}
                                })
                            );
                            return Ok((
                                12,
                                b"null".to_vec(),
                                b"old assignment rejected\n".to_vec(),
                            ));
                        }
                        if case == CandidateAssignment {
                            assert_eq!(input["plans"].get("test:old").is_some(), first_assignment);
                            if !first_assignment {
                                return Ok((
                                    13,
                                    b"null".to_vec(),
                                    b"candidate assignment rejected\n".to_vec(),
                                ));
                            }
                        }
                        let prior_binding = case == Rebound && first_assignment;
                        assert_eq!(
                            input["plans"][TEST],
                            plan(if prior_binding { "old" } else { "build" })
                        );
                        Value::Null
                    }
                    "scheduling-tests-v1" => {
                        if case == TwoBoundTools {
                            assert_eq!(input[0]["operations"]["test:old"], json!(["old", "docs"]));
                        } else {
                            assert_eq!(input[0]["operations"]["test:old"], json!(["old"]));
                        }
                        assert!(input[1]["operations"].get("test:old").is_none());
                        assert_eq!(input[0]["scheduling"]["max_running"], 1);
                        assert!(input[1]["scheduling"].is_null());
                        if case == ScheduleError {
                            json!([TEST, "test:ghost"])
                        } else if case == MovedReport {
                            json!(["test:stable", "test:tool", "test:old"])
                        } else {
                            json!(["test:old"])
                        }
                    }
                    "closure-v1" => {
                        assert_eq!(cmd.program, "filemap");
                        assert_eq!(input["reachable_only"], case == RepairReplay);
                        let seeds = input["seeds"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|s| s["node"].as_str().unwrap())
                            .collect::<Vec<_>>();
                        if repair {
                            assert_eq!(
                                seeds,
                                ["file:.chrono-harness/filemap.app.json", "file:src/app.rs"]
                            );
                            assert_eq!(input["base"], json!([]));
                        } else if transition {
                            assert_eq!(
                                seeds,
                                [
                                    "file:.chrono-harness/FILEMAP.json",
                                    "file:.chrono-harness/config.json",
                                    "file:profile"
                                ]
                            );
                            assert_eq!(input["base"], input["candidate"]);
                        } else if matches!(case, Environment | Inherited | MissingBaseIdentity) {
                            assert_eq!(seeds, ["file:profile"]);
                            assert_eq!(input["base"], input["candidate"]);
                        } else if case == Edges {
                            assert_eq!(
                                seeds,
                                [
                                    "environment:B",
                                    "file:.chrono-harness/FILEMAP.json",
                                    "file:projects",
                                    "project:app",
                                    "tool:fmt",
                                    "tool:rust",
                                    "tool:text"
                                ]
                            );
                            assert_eq!(
                                input["base"],
                                json!([
                                    {"from":"file:projects","kind":"test-execution","to":"test:tool"},
                                    {"from":"file:src/app.rs","kind":"test-execution","to":TEST},
                                    {"from":"project:app","kind":"runtime-input","to":"tool:fmt"},
                                    {"from":"tool:text","kind":"build-input","to":"environment:B"}
                                ])
                            );
                        } else if case == Rebound {
                            assert_eq!(seeds, ["file:.chrono-harness/FILEMAP.json"]);
                        } else if matches!(case, ActionArgs | Collection | MultipleActions) {
                            assert_eq!(seeds, ["file:projects", "project:app"]);
                        } else if case == MovedAction {
                            assert_eq!(
                                seeds,
                                [
                                    "file:.chrono-harness/FILEMAP.json",
                                    "file:projects",
                                    "project:app",
                                    "script:legacy"
                                ]
                            );
                        } else if case == NewSchema {
                            assert_eq!(
                                seeds,
                                [
                                    "file:projects",
                                    "project:app",
                                    "project:launcher",
                                    "script:launcher"
                                ]
                            );
                        } else {
                            assert_eq!(seeds.len(), files.len());
                        }
                        let mut expected_edges = vec![
                            json!({"from":"file:src/app.rs","kind":"test-execution","to":TEST}),
                        ];
                        expected_edges
                            .extend(map["project_edges"].as_array().unwrap().iter().cloned());
                        assert_eq!(input["candidate"], json!(expected_edges));
                        let hits = if transition
                            || matches!(
                                case,
                                Environment
                                    | Inherited
                                    | ActionArgs
                                    | Collection
                                    | MultipleActions
                                    | MovedAction
                                    | Rebound
                            ) {
                            json!([])
                        } else if first {
                            json!(selected)
                        } else {
                            json!([TEST])
                        };
                        json!({"selected_tests":hits,"reached":["file:src/app.rs"],"edges":input["candidate"],"closure":{"fixed":true}})
                    }
                    "check-pairs-v1" => {
                        assert_eq!(input["registry"], projects);
                        assert_eq!(input["owners"], expected_owners);
                        return Ok((0, vec![], vec![]));
                    }
                    "check-documents-v1" => {
                        assert_eq!(input["entry"], CONFIG);
                        assert_eq!(input["documents"][SHARD], shard);
                        assert_eq!(input["documents"][PROFILE], profile);
                        if projects_blob {
                            assert!(input["documents"].get(PROJECTS).is_none());
                        }
                        if case == FirstProfile {
                            assert_eq!(input["documents"][CANONICAL], canonical_doc);
                        } else {
                            assert!(input["documents"].get(CANONICAL).is_none());
                        }
                        json!(CONFIG)
                    }
                    "ci-transition-v1" => {
                        assert_eq!(input["base"], base);
                        assert_eq!(input["candidate"], head);
                        assert_eq!(input["git"], bound);
                        assert_eq!(input["documents"][0][SHARD], old_shard);
                        assert_eq!(input["documents"][1][SHARD], shard);
                        assert_eq!(input["documents"][0][CONFIG], old_config);
                        assert_eq!(input["documents"][1][CONFIG], config);
                        assert_eq!(input["documents"][0][PROJECTS], old_projects);
                        assert_eq!(input["documents"][1][PROJECTS], projects);
                        assert_eq!(input["documents"][0][PROFILE], old_profile);
                        assert_eq!(input["documents"][1][PROFILE], profile);
                        if execute {
                            assert_eq!(
                                input["mode"],
                                json!({"execute":{"environment":{"A":"local","B":"fixed"}}})
                            );
                        } else {
                            assert_eq!(input["mode"], "schedule");
                        }
                        let mut retired = json!({});
                        if transition {
                            assert_eq!(input["retired"], json!(["test:old"]));
                            let id = if case == WrongRetirement {
                                "test:stable"
                            } else {
                                "test:old"
                            };
                            retired[id] = json!({"replacement":if case==Blocked {"test:absent"} else {TEST},"context":"retired"});
                        } else {
                            assert_eq!(input["retired"], json!([]));
                        }
                        json!({"previous":base,"candidate":head,
                            "git_facts":{"config":"fixed","processes":["transition"]},
                            "result":{"Ok":{"tools":config["tools"],"reused":{},"conversion":null,"retirements":retired}}})
                    }
                    "source-plan-v1" => {
                        if case == First {
                            assert_eq!(input["methods"]["old"], expected_tail);
                        }
                        assert!(cmd.program.ends_with("/routes"));
                        assert_eq!(input["git"], bound);
                        assert_eq!(input["candidate"]["commit"], head);
                        assert_eq!(input["candidate"]["projects"], projects);
                        assert_eq!(
                            input["candidate"]["artifacts"],
                            profile["policy"]["artifacts"]
                        );
                        assert_eq!(
                            input["candidate"]["filemap"]["files"]
                                .as_array()
                                .unwrap()
                                .last(),
                            Some(&row)
                        );
                        if first {
                            assert!(input["previous"].is_null());
                            assert_eq!(input["adoption"], json!({"base":base,"profile":PROFILE}));
                        } else {
                            assert!(input.get("adoption").is_none());
                            assert_eq!(input["previous"]["commit"], base);
                            assert_eq!(input["previous"]["projects"], old_projects);
                            assert_eq!(
                                input["previous"]["filemap"]["files"]
                                    .as_array()
                                    .unwrap()
                                    .len(),
                                if repair { 6 } else { 7 }
                            );
                        }
                        assert_eq!(input["affected"], expected_owners);
                        assert_eq!(
                            input["operations"].as_array().unwrap().len(),
                            selected.len()
                        );
                        assert_eq!(
                            input["operations"][0]["method"],
                            input["methods"]["build"][0]
                        );
                        json!({"previous":if first{Value::Null}else{json!(base)},"candidate":head,
                            "error":if case==SourceError {Some("source rejected")}else{None},
                            "git_facts":{"config":"fixed","processes":["source"]}})
                    }
                    _ => panic!("unexpected command {op}"),
                };
                Ok((0, serde_json::to_vec(&reply).unwrap(), Vec::new()))
            },
            ordered: &|dir, path, op, input| {
                assert_eq!(dir, root);
                assert_eq!(path, root.join("routes"));
                assert_eq!(op, "scoped-operations-v1");
                assert_eq!(input["graph"]["selected"], json!(selected));
                if case == First {
                    assert_eq!(input["graph"]["methods"]["old"], expected_tail);
                }
                assert_eq!(
                    input["graph"]["methods"]["build"][0]["owner"],
                    "project:app"
                );
                assert_eq!(input["graph"]["execute"][TEST], "build");
                calls.lock().unwrap().push(op.into());
                let mut result = json!({"selected":{},"operations":[]});
                for test in &selected {
                    let plan = &map["execution_plans"][*test];
                    let id = plan["operations"][0].as_str().unwrap();
                    result["selected"][*test] = plan.clone();
                    result["operations"].as_array_mut().unwrap().push(json!({
                        "method":input["graph"]["methods"][id][0],"predecessors":[],
                        "timeout_seconds":4,"output_limit_bytes":512
                    }));
                }
                if case == OrderDrift {
                    result["selected"][TEST]["timeout_seconds"] = json!(5);
                }
                serde_json::from_value(result).map_err(|e| e.to_string())
            },
        };
        let result = inventory(
            &request,
            &commands,
            &mut reader,
            &mut evidence,
            &mut String::new(),
            admit_entry,
            execute,
        );
        let observed = evidence.finish(reader.finish().unwrap());
        let frames = String::from_utf8(sent)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(frames, expected, "{case:?} {:?}", result.as_ref().err());
        let mut anticipated = Vec::new();
        if execute {
            anticipated.push("index");
        }
        let snapshots = if matches!(
            case,
            DuplicateTool | FirstBadProjects | HistoricProjectsOnly | WrongAdoption
        ) {
            0
        } else if first
            || matches!(
                case,
                BadAction | HistoricEdges | HistoricBrokenProject | HistoricBrokenScript
            )
        {
            1
        } else {
            2
        };
        for _ in 0..snapshots {
            anticipated.extend(["filemap-view-v1", "scoped-execution-v1"]);
            if case == First {
                anticipated.push("compiler-output-v1");
            }
        }
        if reached_assignments {
            anticipated.extend(vec![
                "check-unit-assignments-v1";
                if first || case == AdoptAssignments {
                    1
                } else {
                    2
                }
            ]);
            if transition && case != CandidateAssignment {
                anticipated.push("scheduling-tests-v1");
            }
        }
        let mut history = vec!["reader"];
        if reached_closure {
            anticipated.push("closure-v1");
        }
        if reached_selection {
            anticipated.push("check-pairs-v1");
            if !local && case != MissingBaseIdentity {
                anticipated.extend(["check-documents-v1", "check-invocation-v1"]);
            }
            if !matches!(case, BadInvocation | MissingBaseIdentity) {
                if !first && !local {
                    anticipated.push("ci-transition-v1");
                    history.push("transition");
                }
                if !matches!(case, Blocked | WrongRetirement) {
                    anticipated.push("scoped-operations-v1");
                    if case != OrderDrift {
                        anticipated.push("source-plan-v1");
                        history.push("source");
                    }
                }
            }
        }
        assert_eq!(calls.into_inner().unwrap(), anticipated);
        assert_eq!(observed["processes"], json!(history));
        for path in ["routes", "registration", PROFILE] {
            fs::remove_file(root.join(path)).unwrap();
        }
        fs::remove_dir(root).unwrap();
        result
    }

    #[test]
    fn repaired_shard_supplies_only_the_candidate_edge_and_preserves_history() {
        let i = run(Case::Repair).unwrap();
        assert!(i.selection_explanation.get("representation").is_none());
        assert_eq!(i.selection_explanation["closure"], json!({"fixed":true}));
        assert_eq!(json!(i.paths), json!([SHARD]));
        assert_eq!(json!(i.global_selected), json!([TEST]));
        assert_eq!(
            i.selection_explanation["forward_file_registration"]["original_unregistered_files"],
            json!([FILE])
        );
        assert_eq!(i.selection_explanation["extra_selections"], json!({}));
        assert_eq!(json!(i.environment), json!({"A":"local","B":"fixed"}));
        assert_eq!(i.environment_policy["values"], json!(i.environment));
    }

    #[test]
    fn replayed_repair_preserves_the_original_gap_and_uses_reachable_evidence() {
        let i = run(Case::RepairReplay).unwrap();
        assert_eq!(json!(i.global_selected), json!([TEST]));
        let evidence = i.selection_explanation;
        assert_eq!(evidence["representation"], "reachable-graph/v1");
        assert_eq!(
            evidence["closure"],
            json!({"schema":"chrono-ci-reachability/v1",
            "reached":["file:src/app.rs"],"selected_tests":[TEST]})
        );
        assert_eq!(
            evidence["forward_file_registration"],
            json!({
                "base":"a".repeat(40),"original_unregistered_files":[FILE],
                "inventory_only":true,"candidate_inventory_complete":true
            })
        );
    }

    #[test]
    fn old_only_plan_and_changed_tool_reach_the_admitted_order_after_retirement() {
        let i = run(Case::ChangedTools).unwrap();
        assert_eq!(json!(i.global_selected), json!([TEST, "test:tool"]));
        assert_eq!(i.removed["test:old"].as_deref(), Some(TEST));
        let extras = &i.selection_explanation["extra_selections"];
        assert_eq!(extras["test:tool"], json!(["changed bound tool: fmt"]));
        assert!(extras.get("test:stable").is_none());
        let old = extras["test:old"].as_array().unwrap();
        for reason in [
            "changed execution scheduling declaration",
            "changed unit assignment: ci",
            "changed bound tool: fmt",
        ] {
            assert!(old.contains(&json!(reason)), "{old:?}");
        }
        let blocked = run(Case::Blocked).unwrap();
        assert_eq!(blocked.blocked, ["affected binding removed: test:absent"]);
    }

    #[test]
    fn all_scheduled_tests_and_report_producers_keep_each_reason() {
        let result = run(Case::MovedReport).unwrap();
        assert_eq!(
            json!(result.global_selected),
            json!([TEST, "test:stable", "test:tool"])
        );
        let reasons = &result.selection_explanation["extra_selections"];
        let member = "changed unit assignment: ci";
        let scheduled = "changed execution scheduling declaration";
        assert_eq!(reasons[TEST], json!([member]));
        assert_eq!(
            reasons["test:stable"],
            json!([scheduled, "changed operation output limit", member])
        );
        assert_eq!(
            reasons["test:tool"],
            json!([
                "changed bound tool: fmt",
                scheduled,
                "changed operation timeout",
                member
            ])
        );
        assert_eq!(
            reasons["test:old"],
            json!([
                "changed binding",
                "changed bound tool: fmt",
                scheduled,
                "changed test action binding",
                member
            ])
        );
        assert_eq!(reasons.as_object().unwrap().len(), 4);
    }

    #[test]
    fn retired_test_keeps_both_bound_tools_and_its_prior_reasons() {
        let result = run(Case::TwoBoundTools).unwrap();
        assert_eq!(result.removed["test:old"].as_deref(), Some(TEST));
        assert_eq!(
            json!(result.global_selected),
            json!([TEST, "test:stable", "test:tool"])
        );
        let reasons = &result.selection_explanation["extra_selections"];
        assert_eq!(
            reasons["test:old"],
            json!([
                "changed binding",
                "changed bound tool: fmt",
                "changed bound tool: text",
                "changed environment",
                "changed execution scheduling declaration",
                "changed test action binding",
                "changed unit assignment: ci"
            ])
        );
        assert_eq!(
            reasons["test:stable"],
            json!(["changed bound tool: text", "changed environment"])
        );
        assert_eq!(
            reasons["test:tool"],
            json!(["changed bound tool: fmt", "changed environment"])
        );
        assert_eq!(reasons[TEST], json!(["changed environment"]));
        assert_eq!(reasons.as_object().unwrap().len(), 4);
    }

    #[test]
    fn simultaneous_environment_and_tool_changes_preserve_old_and_current_consumers() {
        let result = run(Case::ToolsAndEnvironment).unwrap();
        assert_eq!(
            json!(result.global_selected),
            json!([TEST, "test:stable", "test:tool"])
        );
        let reasons = &result.selection_explanation["extra_selections"];
        assert_eq!(reasons["test:stable"], json!(["changed environment"]));
        assert_eq!(
            reasons["test:tool"],
            json!(["changed bound tool: fmt", "changed environment"])
        );
        let old = reasons["test:old"].as_array().unwrap();
        assert!(old.contains(&json!("changed bound tool: fmt")));
        assert!(old.contains(&json!("changed environment")));
        assert_eq!(result.removed["test:old"].as_deref(), Some(TEST));
    }

    #[test]
    fn empty_and_ambiguous_last_test_stop_before_assignment() {
        for case in [Case::EmptyTail, Case::DuplicateTail] {
            let error = run(case).err().unwrap();
            assert!(
                error.ends_with("E_TEST_BINDING: duplicate test identity test:tool"),
                "{case:?} {error}"
            );
        }
    }

    #[test]
    fn historical_bindings_and_assignment_errors_stop_before_impact() {
        for (case, expected) in [
            (
                Case::AdoptAssignments,
                "check-unit-assignments-v1 exited 12: old assignment rejected",
            ),
            (
                Case::CandidateAssignment,
                "check-unit-assignments-v1 exited 13: candidate assignment rejected",
            ),
        ] {
            let error = run(case).err().unwrap();
            assert!(error.ends_with(expected), "{case:?}: {error}");
        }
    }

    #[test]
    fn collection_executes_with_the_checked_environment_and_only_affected_owners() {
        let collected = run(Case::Collection).unwrap();
        assert!(
            collected
                .selection_explanation
                .get("forward_file_registration")
                .is_none()
        );
        assert!(
            collected
                .selection_explanation
                .get("representation")
                .is_none()
        );
        assert_eq!(json!(collected.global_selected), json!([TEST]));
        assert_eq!(
            json!(collected.environment),
            json!({"A":"local","B":"fixed"})
        );
        assert_eq!(
            collected.selection_explanation["extra_selections"],
            json!({(TEST):["changed operation: build"]})
        );
    }

    #[test]
    fn both_action_endpoints_supply_seeds_and_only_bound_consumers() {
        // Neither the closure nor a changed plan selects TEST on an argv-only edit.
        let changed = run(Case::ActionArgs).unwrap();
        assert_eq!(json!(changed.global_selected), json!([TEST]));
        assert_eq!(
            changed.selection_explanation["extra_selections"],
            json!({(TEST):["changed operation: build"]})
        );
        let moved = run(Case::MovedAction).unwrap();
        assert_eq!(json!(moved.global_selected), json!([TEST, "test:tool"]));
        assert_eq!(
            moved.selection_explanation["extra_selections"],
            json!({(TEST):["changed operation: build"],"test:tool":["changed binding","changed operation: build"]})
        );
        let adopted = run(Case::NewSchema).unwrap();
        assert_eq!(json!(adopted.global_selected), json!([TEST]));
        assert_eq!(adopted.selection_explanation["extra_selections"], json!({}));
    }

    #[test]
    fn environment_change_alone_selects_every_binding_and_passes_the_effective_values() {
        let i = run(Case::Environment).unwrap();
        assert_eq!(json!(i.paths), json!([PROFILE]));
        let tests = [TEST, "test:stable", "test:tool"];
        assert_eq!(json!(i.global_selected), json!(tests));
        for name in tests {
            assert_eq!(
                i.selection_explanation["extra_selections"][name],
                json!(["changed environment"])
            );
        }
        assert_eq!(json!(i.environment), json!({"A":"local","B":"fixed"}));
    }

    #[test]
    fn adopting_a_profile_preserves_historical_registration_failures() {
        for (case, expected) in [
            (
                Case::HistoricBrokenProject,
                "missing/string field operation",
            ),
            (Case::HistoricBrokenScript, "actions missing"),
            (
                Case::WrongAdoption,
                "base profile absent; explicit exact adoption_base required",
            ),
            (
                Case::HistoricProjectsOnly,
                "missing effective registration config",
            ),
            (
                Case::HistoricEdges,
                "unresolved edge project:app -> tool:historic",
            ),
        ] {
            assert_eq!(run(case).err().unwrap(), expected, "{case:?}");
        }
    }

    #[test]
    fn changed_edges_seed_only_unmatched_sources_and_non_test_targets() {
        let result = run(Case::Edges).unwrap();
        assert_eq!(json!(result.paths), json!([MAP]));
        assert_eq!(result.selection_explanation["extra_selections"], json!({}));
        let error = run(Case::MissingTarget).err().unwrap();
        assert_eq!(error, "unresolved edge project:app -> tool:missing");
    }

    #[test]
    fn rebinding_without_action_edits_preserves_both_reasons() {
        let result = run(Case::Rebound).unwrap();
        assert_eq!(json!(result.global_selected), json!([TEST]));
        assert_eq!(
            result.selection_explanation["extra_selections"],
            json!({(TEST):["changed binding","changed test action binding"]})
        );
    }

    #[test]
    fn missing_projects_read_the_pinned_blob_before_overlay_and_projection() {
        let result = run(Case::FirstProjects).unwrap();
        assert_eq!(result.global_selected.len(), 3);
        let error = run(Case::FirstBadProjects).err().unwrap();
        assert!(error.contains("EOF while parsing an object"), "{error}");
    }

    #[test]
    fn removing_inheritance_selects_every_local_binding_without_a_registry_transition() {
        let result = run(Case::Inherited).unwrap();
        assert_eq!(json!(result.paths), json!([PROFILE]));
        assert_eq!(json!(result.environment), json!({"A":"local"}));
        let tests = [TEST, "test:stable", "test:tool"];
        assert_eq!(json!(result.global_selected), json!(tests));
        for test in tests {
            assert_eq!(
                result.selection_explanation["extra_selections"][test],
                json!(["changed environment"])
            );
        }
    }

    #[test]
    fn multiple_changed_actions_reach_only_their_own_bound_tests() {
        let result = run(Case::MultipleActions).unwrap();
        assert_eq!(json!(result.global_selected), json!([TEST, "test:tool"]));
        assert_eq!(
            result.selection_explanation["extra_selections"],
            json!({(TEST):["changed operation: build"],"test:tool":["changed operation: lint"]})
        );
    }

    #[test]
    fn canonical_profile_reads_only_a_tracked_unsupplied_document_before_admission() {
        for case in [Case::FirstProfile, Case::FirstCached, Case::FirstUntracked] {
            let result = run(case).unwrap();
            assert_eq!(result.paths.contains(CANONICAL), case == Case::FirstProfile);
            assert_eq!(result.global_selected.len(), 3);
        }
        let error = run(Case::FirstInvalid).err().unwrap();
        assert!(error.contains("EOF while parsing an object"), "{error}");
    }

    #[test]
    fn first_registration_checks_candidate_rows_before_the_first_removed_base_path() {
        let removed = run(Case::FirstRemoved).err().unwrap();
        assert_eq!(
            removed,
            "adoption has no previous registration for removed path: t-first"
        );
        let missing = run(Case::FirstRemovedAndMissing).err().unwrap();
        assert_eq!(
            missing,
            format!(
                "unregistered tracked path at {}: unregistered",
                "b".repeat(40)
            )
        );
    }

    #[test]
    fn first_registration_forwards_only_the_exact_adoption_and_actual_git_delta() {
        let i = run(Case::First).unwrap();
        assert_eq!(
            json!(i.paths),
            json!([MAP, CONFIG, SHARD, "judges", PROFILE, PROJECTS])
        );
        assert_eq!(
            i.selection_explanation["registration_adoption"],
            json!({"base":"a".repeat(40),"base_files":1,"candidate_files":7})
        );
        assert_eq!(
            json!(i.global_selected),
            json!([TEST, "test:stable", "test:tool"])
        );
    }

    #[test]
    fn scoped_failures_stop_at_the_first_invalid_document_query_or_order() {
        use Case::*;
        for (case, expected) in [
            (EditedFile, "non-FILEMAP bytes or file mode changed"),
            (
                EditedShard,
                "in .chrono-harness/filemap.app.json: non-file FILEMAP declaration changed",
            ),
            (
                MovedRow,
                "in .chrono-harness/FILEMAP.json: existing file row changed or moved: .chrono-harness/FILEMAP.json",
            ),
            (DuplicateTool, "duplicate registered tool fmt"),
            (BadAction, "unknown tool missing"),
            (
                DuplicateEdge,
                "duplicate edge file:src/app.rs -> test:check",
            ),
            (ScheduleError, "scheduling returned an unregistered test"),
            (BadInvocation, "invalid invocation"),
            (MissingBaseIdentity, "missing base registration"),
            (
                WrongRetirement,
                "E_PLAN_BINDING: registration returned different retired tests",
            ),
            (OrderDrift, "E_PLAN_BINDING"),
            (SourceError, "source rejected"),
        ] {
            let error = run(case).err().unwrap();
            assert!(error.contains(expected), "{case:?}: {error}");
        }
    }
}
#[cfg(verus_keep_ghost)]
verus! {
pub fn queries_preserve_scope_and_stop_at_recheck(paths:u8, selected:u8) {
    use super::policy::judge_request::{requirement_plan,finish_requirements};
    let select = |keys:&u8| -> (out:Result<Vec<String>,String>)
        requires *keys == selected,
        ensures out matches Ok(units) && units.len() == 0,
    { Ok(Vec::new()) };
    let dirty = |_:&u8| -> (out:Result<(),String>)
        ensures out matches Err(e) && e@ == "dirty"@,
    { Err("dirty".to_string()) };
    let finish = |reader:u8| -> (out:Result<u8,String>)
        ensures out == Ok(reader),
    { Ok(reader) };
    let scheduled = finish_requirements(requirement_plan(None).mode,selected,paths,(),1u8,
        select,dirty,finish);
    assert(scheduled matches Ok(reply) && reply.changed_paths == Some(paths));
    let collected = finish_requirements(requirement_plan(Some("manifest")).mode,selected,paths,(),2u8,
        select,dirty,finish);
    assert(collected matches Err(e) && e@ == "dirty"@);
}

pub fn registry_reuse_requires_the_selected_root() {
    use super::policy::git_terminal::registered_filemap_matches;
    use crate::expect;
    proof {
        reveal_strlit("site/FILEMAP.json");
        reveal_strlit("custom/project.json");
        assert("site/FILEMAP.json"@.len() != "custom/project.json"@.len());
    }
    expect(registered_filemap_matches(Some("site/FILEMAP.json"), "site/FILEMAP.json"));
    expect(!registered_filemap_matches(Some("site/FILEMAP.json"), "custom/project.json"));
    expect(!registered_filemap_matches(None, "site/FILEMAP.json"));
}

pub fn original_frames_accept_one_complete_line(bytes: &[u8])
{
    let complete = super::policy::session_frame::complete_line(bytes);
    if bytes.len() == 0 { assert(!complete); }
    else {
        let terminal = bytes[bytes.len()-1];
        assert(complete == (terminal == 10u8));
    }
}
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn local_files_match_exactly_and_only_directories_can_hold_reports() {
    let policy: chrono_judge_ci::Policy = serde_json::from_value(serde_json::json!({
        "artifacts": [".chrono-harness/pr.json", ".chrono-harness/state/"],
        "filemap": "files.json", "projects": "projects.json", "required_inputs": [],
        "operation_timeout_seconds": 1, "operation_output_limit_bytes": 1024
    }))
    .unwrap();
    for (path, declared, report_directory) in [
        (".chrono-harness/pr.json", true, false),
        (".chrono-harness/pr.json.bak", false, false),
        (".chrono-harness/pr.json/child", false, false),
        (".chrono-harness/state/report", true, true),
        (".chrono-harness/state-old/report", false, false),
    ] {
        assert_eq!(policy.is_declared_artifact(path), declared, "{path}");
        assert_eq!(
            policy.in_artifact_directory(path),
            report_directory,
            "{path}"
        );
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn book_skill_directory_and_guide_alias_use_the_fixed_git_tree() {
    use std::collections::BTreeMap;
    let tree = BTreeMap::from([
        (
            ".claude/skills".to_string(),
            ("120000".to_string(), String::new()),
        ),
        (
            "CLAUDE.md".to_string(),
            ("100644".to_string(), String::new()),
        ),
        (
            "skills/publish/SKILL.md".to_string(),
            ("100644".to_string(), String::new()),
        ),
    ]);
    assert!(chrono_judge_ci::check_tree_alias(&tree, ".claude/skills", "../skills").is_ok());
    assert!(chrono_judge_ci::check_tree_alias(&tree, "AGENTS.md", "CLAUDE.md").is_ok());
    for target in [
        "../../skills",
        "../skill",
        "../.claude",
        "../missing",
        "../",
    ] {
        assert!(
            chrono_judge_ci::check_tree_alias(&tree, ".claude/skills", target).is_err(),
            "{target}"
        );
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn a_gitlink_has_no_regular_file_or_directory_alias() {
    let mut tree = std::collections::BTreeMap::from([
        ("vendor/module".into(), ("160000".into(), "a".repeat(40))),
        ("vendor/readme".into(), ("100644".into(), "b".repeat(40))),
    ]);
    assert!(chrono_judge_ci::check_tree_alias(&tree, "alias", "vendor/readme").is_ok());
    for target in ["vendor/module", "vendor/module/readme", "vendor"] {
        assert!(
            chrono_judge_ci::check_tree_alias(&tree, "alias", target).is_err(),
            "{target}"
        );
    }
    tree.remove("vendor/module");
    tree.insert("vendor/sub/link".into(), ("120000".into(), "c".repeat(40)));
    assert!(chrono_judge_ci::check_tree_alias(&tree, "alias", "vendor").is_err());
    tree.insert("vendor/sub/link".into(), ("100755".into(), "d".repeat(40)));
    tree.insert("vendor2/link".into(), ("120000".into(), "e".repeat(40)));
    assert!(chrono_judge_ci::check_tree_alias(&tree, "alias", "vendor").is_ok());
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn fixed_tree_entries_distinguish_gitlinks_from_blobs() {
    use scheduling_git::{Entry, regular_blob_mode};
    use serde_json::json;
    use std::collections::BTreeMap;

    let path = "vendor/module";
    let read = |mode: &str, kind: &str, oid: &str| {
        let mut reply: Result<BTreeMap<String, Entry>, String> =
            serde_json::from_value(json!({"Ok":{(path):{"mode":mode,"kind":kind,"oid":oid}}}))
                .unwrap();
        reply
            .as_mut()
            .unwrap()
            .remove(path)
            .unwrap()
            .into_inventory(path)
    };
    for oid in ["a".repeat(40), "b".repeat(64)] {
        assert_eq!(
            read("160000", "commit", &oid).unwrap(),
            ("160000".into(), oid)
        );
    }

    let oid = "c".repeat(40);
    for mode in ["100644", "100755", "120000"] {
        assert_eq!(
            read(mode, "blob", &oid).unwrap(),
            (mode.into(), oid.clone())
        );
    }
    for (mode, kind) in [
        ("160000", "blob"),
        ("160000", "tree"),
        ("100644", "commit"),
        ("100755", "commit"),
        ("120000", "commit"),
        ("040000", "tree"),
        ("040000", "blob"),
    ] {
        assert_eq!(
            read(mode, kind, &oid).unwrap_err(),
            format!("unsupported tree entry {path}: {mode} {kind} {oid}")
        );
    }
    for bad_oid in ["deadbeef".to_owned(), "0".repeat(40), "A".repeat(40)] {
        assert!(read("160000", "commit", &bad_oid).is_err());
    }
    assert!(!regular_blob_mode("160000"));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn forward_registration_admits_only_complete_inventory_repairs() {
    use chrono_judge_ci::forward_file_registration;
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    let path = ".chrono-harness/FILEMAP.json";
    let shard = ".chrono-harness/filemap.project.json";
    let names = [path, shard, "known.rs", "missing.en.md", "missing.zh.md"];
    let before_tree: BTreeMap<_, _> = names
        .into_iter()
        .map(|name| (name.to_owned(), ("100644".into(), "old".into())))
        .collect();
    let row = |name| {
        json!({"path":name,"owner":"book","cost":"unknown",
                          "surface":"documentation","edges":[{"kind":"test-execution","to":"test:book"}]})
    };
    let before = json!({"schema_version":2,"files":[row(path),row(shard),row("known.rs")],"project_edges":[]});
    let mut after = before.clone();
    after["files"]
        .as_array_mut()
        .unwrap()
        .extend([row("missing.en.md"), row("missing.zh.md")]);
    let mut after_tree = before_tree.clone();
    after_tree.get_mut(shard).unwrap().1 = "new".into();
    let check = |tree: &BTreeMap<String, (String, String)>, fm: &Value| {
        forward_file_registration("base-oid", path, &before_tree, &before, tree, fm)
    };
    let repaired = check(&after_tree, &after).unwrap();
    assert_eq!(
        check(&after_tree, &json!({})).unwrap_err(),
        "missing/array field files"
    );
    assert_eq!(
        check(&after_tree, &json!({"files":[{"path":7}]})).unwrap_err(),
        "missing/string field path"
    );
    assert_eq!(
        check(&after_tree, &json!({"files":[row(path),row(path)]})).unwrap_err(),
        format!("duplicate FILEMAP path {path}")
    );
    assert_eq!(
        repaired,
        ["missing.en.md".to_owned(), "missing.zh.md".to_owned()].into()
    );
    for (name, edit) in [
        ("missing one row", 0),
        ("changed existing edge", 1),
        ("changed policy", 2),
        ("removed old row", 3),
        ("extra nonexistent row", 4),
    ] {
        let mut bad = after.clone();
        match edit {
            0 => {
                bad["files"].as_array_mut().unwrap().pop();
            }
            1 => {
                bad["files"][2]["edges"] = json!([]);
            }
            2 => {
                bad["project_edges"] = json!([{"new":"policy"}]);
            }
            3 => {
                bad["files"].as_array_mut().unwrap().remove(2);
            }
            _ => {
                bad["files"].as_array_mut().unwrap().push(row("absent"));
            }
        }
        let error = check(&after_tree, &bad).unwrap_err();
        assert!(
            error.contains("unregistered tracked path at base-oid: missing.en.md"),
            "{name}: {error}"
        );
    }
    for (name, edit) in [
        ("changed missing content", 0),
        ("changed known content", 1),
        ("changed mode", 2),
        ("added path", 3),
        ("removed path", 4),
    ] {
        let mut bad = after_tree.clone();
        match edit {
            0 => {
                bad.get_mut("missing.en.md").unwrap().1 = "different".into();
            }
            1 => {
                bad.get_mut("known.rs").unwrap().1 = "different".into();
            }
            2 => {
                bad.get_mut(shard).unwrap().0 = "100755".into();
            }
            3 => {
                bad.insert("added".into(), ("100644".into(), "new".into()));
            }
            _ => {
                bad.remove("missing.zh.md");
            }
        }
        assert!(check(&bad, &after).is_err(), "{name}");
    }
    let mut symlink_tree = before_tree.clone();
    symlink_tree.get_mut("missing.en.md").unwrap().0 = "120000".into();
    assert!(
        forward_file_registration("base", path, &symlink_tree, &before, &symlink_tree, &after)
            .is_err()
    );
    let mut product_change = after_tree.clone();
    product_change.get_mut("known.rs").unwrap().1 = "ordinary-change".into();
    assert!(
        forward_file_registration("base", path, &after_tree, &after, &product_change, &after)
            .unwrap()
            .is_empty()
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn repair_checks_tree_then_content_then_rows_then_non_file_declarations() {
    use chrono_judge_ci::forward_file_registration;
    use serde_json::json;
    use std::collections::BTreeMap;
    let root = "registry/FILEMAP.json";
    let mut before = BTreeMap::from([
        ("a".to_owned(), ("100644".to_owned(), "a".to_owned())),
        ("missing".into(), ("120000".into(), "link".into())),
    ]);
    let mut candidate = before.clone();
    candidate.get_mut("a").unwrap().1 = "changed".into();
    let missing = candidate.remove("missing").unwrap();
    candidate.insert("moved".into(), missing);
    let old = json!({"files":[{"path":"a","owner":"kept"}],"project_edges":[]});
    let mut new =
        json!({"files":[{"path":"a","owner":"other"}],"project_edges":[{"changed":true}]});
    let reject = |base: &BTreeMap<_, _>,
                  next: &BTreeMap<_, _>,
                  doc: &serde_json::Value,
                  reason: &str| {
        assert_eq!(
            forward_file_registration("base", root, base, &old, next, doc).unwrap_err(),
            format!(
                "unregistered tracked path at base: missing; forward registration denied: {reason}"
            )
        );
    };
    // Equal path counts do not allow indexing a renamed entry.
    reject(&before, &candidate, &new, "tracked path set changed");
    let moved = candidate.remove("moved").unwrap();
    candidate.insert("missing".into(), moved);
    reject(
        &before,
        &candidate,
        &new,
        "non-FILEMAP bytes or file mode changed",
    );
    candidate = before.clone();
    reject(
        &before,
        &candidate,
        &new,
        "missing historical file is not a regular blob",
    );
    before.get_mut("missing").unwrap().0 = "100755".into();
    candidate = before.clone();
    reject(
        &before,
        &candidate,
        &new,
        "existing file row changed or was removed",
    );
    new["files"][0] = old["files"][0].clone();
    reject(
        &before,
        &candidate,
        &new,
        "candidate does not cover exactly the missing file rows",
    );
    new["files"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":"missing"}));
    reject(
        &before,
        &candidate,
        &new,
        "non-file FILEMAP declaration changed",
    );
    new["project_edges"] = json!([]);
    assert_eq!(
        forward_file_registration("base", root, &before, &old, &candidate, &new).unwrap(),
        ["missing".to_owned()].into()
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn repair_only_exempts_the_exact_root_and_its_case_sensitive_json_siblings() {
    use chrono_judge_ci::forward_file_registration;
    use serde_json::json;
    use std::collections::BTreeMap;
    let root = "custom/index";
    for (edited, allowed) in [
        (root, true),
        ("custom/filemap.文.json", true),
        ("custom/filemap.json", true),
        ("custom/filemap.x.json.bak", false),
        ("custom/xfilemap.x.json", false),
        ("custom/filemap.x.JSON", false),
        ("custom/other/filemap.x.json", false),
        ("filemap.x.json", false),
    ] {
        let mut before = BTreeMap::new();
        for p in [root, edited, "gap"] {
            before.insert(p.to_owned(), ("100644".to_owned(), "old".to_owned()));
        }
        let mut after = before.clone();
        after.get_mut(edited).unwrap().1 = "new".into();
        let file = |p: &str| json!({"path":p});
        let mut rows = vec![file(root)];
        if edited != root {
            rows.push(file(edited));
        }
        let old = json!({"files":rows});
        rows.push(file("gap"));
        let new = json!({"files":rows});
        let result = forward_file_registration("base", root, &before, &old, &after, &new);
        if allowed {
            assert_eq!(result.unwrap(), ["gap".to_owned()].into(), "{edited}");
        } else {
            assert_eq!(
                result.unwrap_err(),
                "unregistered tracked path at base: gap; forward registration denied: non-FILEMAP bytes or file mode changed",
                "{edited}"
            );
        }
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn repair_indexes_rows_before_metadata_and_keeps_the_first_row_error() {
    use chrono_judge_ci::{forward_file_registration, registration_document_additions};
    use serde_json::json;
    use std::collections::BTreeMap;
    let tree = BTreeMap::from([("gap".to_owned(), ("100644".to_owned(), "oid".to_owned()))]);
    let bad = json!({"files":[{"path":"x"},{"path":"x"},{}]});
    let malformed = json!({"files":[{},{"path":"x"},{"path":"x"}],"other":true});
    let run = |old, new| registration_document_additions(old, new, &Default::default());
    assert_eq!(
        run(json!(false), bad.clone()).unwrap_err(),
        "expected FILEMAP document"
    );
    assert_eq!(
        run(json!({"files":null}), bad.clone()).unwrap_err(),
        "expected FILEMAP files array"
    );
    assert_eq!(
        run(bad.clone(), malformed.clone()).unwrap_err(),
        "duplicate file row"
    );
    assert_eq!(
        run(json!({}), malformed.clone()).unwrap_err(),
        "missing/string field path"
    );
    assert_eq!(run(json!({}), json!({"files":[]})), Ok(()));
    let check = |a, b| forward_file_registration("base", "index", &tree, a, &tree, b);
    assert_eq!(
        check(&bad, &malformed).unwrap_err(),
        "duplicate FILEMAP path x"
    );
    assert_eq!(
        check(&malformed, &bad).unwrap_err(),
        "missing/string field path"
    );
    // A complete historical inventory does not require a forward repair.
    assert!(
        check(&json!({"files":[{"path":"gap"}]}), &bad)
            .unwrap()
            .is_empty()
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn raw_repair_rejects_metadata_before_the_first_moved_or_extra_row() {
    use chrono_judge_ci::registration_document_additions;
    use serde_json::json;
    let missing = ["allowed".to_owned()].into();
    let before = json!({"files":[{"path":"z"},{"path":"a"}],"reserved_files":[]});
    let mut after =
        json!({"files":[{"path":"y"},{"path":"allowed"},{"path":"b"}],"reserved_files":["new"]});
    let reject = |doc: &serde_json::Value| {
        registration_document_additions(before.clone(), doc.clone(), &missing).unwrap_err()
    };
    assert_eq!(reject(&after), "non-file FILEMAP declaration changed");
    after["reserved_files"] = json!([]);
    assert_eq!(reject(&after), "existing file row changed or moved: a");
    after["files"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":"a"}));
    assert_eq!(reject(&after), "existing file row changed or moved: z");
    after["files"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path":"z"}));
    assert_eq!(reject(&after), "added row was already registered: b");
    after["files"].as_array_mut().unwrap().remove(2);
    assert_eq!(reject(&after), "added row was already registered: y");
    after["files"].as_array_mut().unwrap().remove(0);
    registration_document_additions(before, after, &missing).unwrap();
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn inventory_repair_seeds_both_new_rows_when_git_only_changes_the_shard() {
    use chrono_judge_ci::file_row_seeds;
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet};
    let shard = ".chrono-harness/filemap.publication.json".to_owned();
    let en = "books/omega-unification/en/appendix-g-arc-body-reflection-quotient.md".to_owned();
    let zh = "books/omega-unification/zh/appendix-g-arc-body-reflection-quotient.md".to_owned();
    let row =
        |path: &str| json!({"path":path,"edges":[{"kind":"test-execution","to":"test:tbook"}]});
    let before = BTreeMap::from([(shard.clone(), row(&shard))]);
    let mut candidate = before.clone();
    candidate.insert(en.clone(), row(&en));
    candidate.insert(zh.clone(), row(&zh));
    let git_paths = BTreeSet::from([shard.clone()]);
    let seeds = file_row_seeds(&git_paths, &before, &candidate);
    assert_eq!(
        seeds,
        BTreeSet::from([
            format!("file:{shard}"),
            format!("file:{en}"),
            format!("file:{zh}")
        ])
    );
    assert_eq!(
        file_row_seeds(&git_paths, &candidate, &candidate),
        BTreeSet::from([format!("file:{shard}")])
    );
    assert_eq!(
        file_row_seeds(&BTreeSet::new(), &candidate, &before),
        BTreeSet::from([format!("file:{en}"), format!("file:{zh}")])
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn repair_preserves_raw_reservations_and_file_ownership_in_each_document() {
    use chrono_judge_ci::registration_document_additions;
    use serde_json::json;
    let existing = json!({"path": "known.md"});
    let missing = json!({"path": "appendix.md"});
    let paths = ["appendix.md".to_string()].into();
    let root = json!({"reserved_files": [], "files": [existing]});
    let mut repaired = root.clone();
    repaired["files"].as_array_mut().unwrap().push(missing);
    assert!(registration_document_additions(root.clone(), repaired.clone(), &paths).is_ok());
    let duplicate = json!({"files":[existing,existing],"reserved_files":["changed"]});
    assert_eq!(
        registration_document_additions(root.clone(), duplicate, &paths).unwrap_err(),
        "duplicate file row"
    );
    let mut changed_reservations = repaired.clone();
    changed_reservations["reserved_files"] = json!([{"prefix": "volume/"}]);
    assert!(registration_document_additions(root.clone(), changed_reservations, &paths).is_err());
    repaired["files"].as_array_mut().unwrap().remove(0);
    assert!(registration_document_additions(root, repaired, &paths).is_err());
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn only_bound_first_registration_forwards_the_requested_base_and_profile() {
    use chrono_judge_ci::wire::source_adoption;
    let oid = "a".repeat(40);
    let profile = ".chrono-harness/ci/check.json";
    for bound in [true, false] {
        for first in [true, false] {
            assert_eq!(
                source_adoption(bound, first, Some(&oid), profile),
                (bound && first).then(|| serde_json::json!({"base":oid,"profile":profile}))
            );
            assert_eq!(source_adoption(bound, first, None, profile), None);
        }
    }
}
