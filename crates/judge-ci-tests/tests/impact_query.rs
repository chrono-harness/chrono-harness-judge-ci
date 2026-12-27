#![allow(unexpected_cfgs)]
#[cfg(not(verus_keep_ghost))]
use chrono_judge_ci::impact_query::Query;
#[cfg(not(verus_keep_ghost))]
use serde_json::{Value, json};
#[cfg(not(verus_keep_ghost))]
use std::path::Path;

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
verus! {
pub fn rejected_batch_does_not_displace_prior_observations(at:usize, first:u8, second:u8) {
    use super::policy::git_rows::{next_insertion, record_external};
    let mut rows = Vec::new();
    let accepted = record_external(&mut rows,false,Some(first),true,Some(at));
    assert(accepted.is_ok());
    let rejected = record_external(&mut rows,false,Some(second),false,Some(at));
    assert(rejected.is_err());
    let later = record_external(&mut rows,false,Some(second),true,Some(at));
    assert(later.is_ok());
    let right = next_insertion(&mut rows);
    let left = next_insertion(&mut rows);
    assert(right == Some((at,second)) && left == Some((at,first)));
    assert(rows@.len() == 0);
}

pub fn tied_batches_precede_the_later_reader_suffix(a:u8,b:u8,c:u8,d:u8,e:u8) {
    use super::policy::git_rows::{history, merge_processes};
    let reader = vec![a,e];
    let batches = vec![(1usize,vec![b,c]),(1usize,vec![d])];
    let out = merge_processes(Some(reader),batches).unwrap();
    assert(out@ =~= seq![a,b,c,d,e]) by { reveal_with_fuel(history,3); }
}
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn fixed_endpoint_query_forwards_only_bound_business_inputs_and_reports_the_child_result() {
    let config = json!({"protocol":{"timeout_seconds":13,"stdout_limit_bytes":4096}});
    let observed = json!({"environment":{"inherited":{
        "PATH":"/selected","EXAMPLE":"","MISSING":null,"ACQUISITION_TOKEN":null}}});
    let query = Query::full(Path::new("."), &config)
        .unwrap()
        .with_git_environment(&observed)
        .unwrap();
    let request = json!({"config":"policy","base":"before","candidate":"after","scheduling":true});
    for (observation, expected) in [
        (Value::Null, json!({"PATH":"/selected","EXAMPLE":""})),
        (
            json!({"environment":{"inherited":{"PATH":null,"MISSING":null}}}),
            json!({"EXAMPLE":""}),
        ),
        (
            json!({"environment":{"inherited":{"PATH":"","EXAMPLE":"value"}}}),
            json!({"PATH":"","EXAMPLE":"value"}),
        ),
    ] {
        let actual = Query::full(Path::new("."), &config)
            .unwrap()
            .with_git_environment(&observed)
            .unwrap()
            .with_git_environment(&observation)
            .unwrap()
            .read_with::<Value>("filemap", "endpoint-tests", &request, |mut spec, input| {
                let link = chrono_bulk::Receiver::parse(
                    "endpoint-tests",
                    &spec.env.remove(chrono_bulk::ENV).unwrap(),
                    268_435_456,
                    268_435_456,
                )
                .unwrap();
                assert_eq!(
                    link.read(input).unwrap(),
                    serde_json::to_vec(&request).unwrap()
                );
                assert_eq!(serde_json::to_value(spec.env).unwrap(), expected);
                Ok((0, b"[]".to_vec(), vec![]))
            })
            .unwrap();
        assert_eq!(actual, json!([]));
    }
    for invalid in [json!({}), json!({"environment":{"inherited":null}})] {
        assert!(
            Query::full(Path::new("."), &config)
                .unwrap()
                .with_git_environment(&invalid)
                .is_err()
        );
    }
    let run = |reply| {
        query.read_with::<Value>("filemap", "endpoint-tests", &request, |mut spec, stdin| {
            let link = chrono_bulk::Receiver::parse(
                "endpoint-tests",
                &spec.env.remove(chrono_bulk::ENV).unwrap(),
                268_435_456,
                268_435_456,
            )
            .unwrap();
            assert_eq!(link.read(stdin).unwrap(), stdin);
            assert_eq!(spec.program, "filemap");
            assert_eq!(spec.args, ["endpoint-tests"]);
            assert_eq!(spec.timeout_seconds, 13);
            assert_eq!(spec.output_limit_bytes, 4096);
            assert_eq!(
                serde_json::to_value(spec.env).unwrap(),
                json!({"PATH":"/selected","EXAMPLE":""})
            );
            assert_eq!(serde_json::from_slice::<Value>(stdin).unwrap(), request);
            reply
        })
    };
    assert_eq!(run(Ok((0, b"[]".to_vec(), vec![]))).unwrap(), json!([]));
    assert!(run(Ok((0, b"incomplete".to_vec(), vec![]))).is_err());
    assert_eq!(
        run(Ok((2, vec![], b"missing original\n".to_vec()))).unwrap_err(),
        "filemap endpoint-tests exited 2: missing original"
    );
    assert_eq!(run(Err("timeout".into())).unwrap_err(), "timeout");
    let reply = || (0, b"[]".to_vec(), vec![]);
    assert_eq!(
        run(chrono_judge_ci::impact_query::process_streams(
            Some("truncated".into()),
            reply()
        ))
        .unwrap_err(),
        "truncated"
    );
    assert_eq!(
        run(chrono_judge_ci::impact_query::process_streams(
            None,
            reply()
        ))
        .unwrap(),
        json!([])
    );
    assert!(
        Query::full(Path::new("."), &config)
            .unwrap()
            .with_git_environment(&json!({"environment":{"inherited":{"PATH":42}}}))
            .is_err()
    );
}

#[cfg(not(verus_keep_ghost))]
#[path = "../../judge-ci/src/source_observations.rs"]
mod source_observations;

#[cfg(not(verus_keep_ghost))]
#[test]
fn source_plan_errors_are_ordered_and_only_bound_batches_are_inserted() {
    use source_observations::{GitEvidence, binding};
    assert_eq!(binding(&Value::Null).unwrap(), (Value::Null, None));
    assert_eq!(binding(&json!(["processes"])).unwrap(), (Value::Null, None));
    assert_eq!(
        binding(&json!({"nested":{"processes":[]}})).unwrap_err(),
        "E_GIT_FACTS: missing caller processes"
    );
    assert_eq!(
        binding(&json!({"processes":false})).unwrap_err(),
        "E_GIT_FACTS: missing caller processes"
    );
    let prefix = json!({"config":"fixed","processes":["a"]});
    let (bound, offset) = binding(&prefix).unwrap();
    assert_eq!(bound, json!({"config":"fixed"}));
    assert_eq!(offset, Some(1));
    let mut evidence = GitEvidence::default();
    evidence
        .record(
            &bound,
            offset,
            json!({"config":"fixed","processes":["x","y"]}),
        )
        .unwrap();
    let reply = |previous: &str, error: Value, processes: Value| {
        serde_json::from_value(
            json!({"previous":previous, "candidate":"new", "error":error,
            "git_facts":{"config":"fixed","processes":processes}}),
        )
        .unwrap()
    };
    let mut admit = |input| evidence.admit(Some("old"), "new", &bound, Some(2), input);
    let rejected = admit(reply("wrong", json!(42), json!(false))).unwrap_err();
    assert_eq!(
        rejected,
        "E_PLAN_BINDING: source plan returned different endpoints"
    );
    let malformed = admit(reply("old", json!(42), json!(false))).unwrap_err();
    assert!(malformed.contains("invalid type"));
    assert_eq!(
        admit(reply("old", json!("remote"), json!(false))).unwrap_err(),
        "E_GIT_FACTS: missing external Git processes"
    );
    admit(reply("old", Value::Null, json!(["z"]))).unwrap();
    evidence.record(&bound, None, Value::Null).unwrap();
    assert_eq!(
        evidence.record(&bound, None, prefix.clone()).unwrap_err(),
        "E_GIT_FACTS: unexpected bound external Git reader"
    );
    let end = json!({"config":"fixed","processes":["a","b","c"]});
    assert_eq!(
        evidence.finish(end),
        json!({"config":"fixed","processes":["a","x","y","b","z","c"]})
    );
    let mut failed = GitEvidence::default();
    failed.opening = prefix.clone();
    assert_eq!(failed.finish(Value::Null), prefix);
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn empty_history_has_a_bound_zero_offset_and_keeps_the_following_reader_rows() {
    use source_observations::{GitEvidence, binding};
    let (bound, offset) = binding(&json!({"processes":[]})).unwrap();
    assert_eq!((bound.clone(), offset), (json!({}), Some(0)));
    let mut evidence = GitEvidence::default();
    for rows in [json!([]), json!(["first", "second"]), json!([])] {
        evidence
            .record(&bound, offset, json!({"processes":rows}))
            .unwrap();
    }
    assert_eq!(
        evidence.finish(json!({"processes":["tail"]})),
        json!({"processes":["first","second","tail"]})
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn source_rejection_retains_git_processes_between_the_two_caller_reads() {
    let binding = json!({"config_sha256":"fixed"});
    let reply = json!({"previous":null,"candidate":"commit","error":"原错误\0é",
        "git_facts":{"config_sha256":"fixed","processes":["routes"]}});
    let mut evidence = source_observations::GitEvidence::default();
    let error = evidence
        .admit(
            None,
            "commit",
            &binding,
            Some(1),
            serde_json::from_value(reply.clone()).unwrap(),
        )
        .unwrap_err();
    assert_eq!(error, "原错误\0é");
    let facts = json!({"config_sha256":"fixed","processes":["before","after"]});
    assert_eq!(
        evidence.finish(facts.clone())["processes"],
        json!(["before", "routes", "after"])
    );
    for (candidate, binding, expected) in [
        ("other", binding, "E_PLAN_BINDING"),
        ("commit", json!({"config_sha256":"other"}), "E_GIT_FACTS"),
    ] {
        let mut evidence = source_observations::GitEvidence::default();
        let error = evidence
            .admit(
                None,
                candidate,
                &binding,
                Some(1),
                serde_json::from_value(reply.clone()).unwrap(),
            )
            .unwrap_err();
        assert!(error.starts_with(expected));
        assert_eq!(evidence.finish(facts.clone()), facts);
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn separate_queries_at_the_same_position_keep_their_original_process_order() {
    let facts = json!({"config_sha256":"fixed","processes":["before"]});
    let (binding, offset) = source_observations::binding(&facts).unwrap();
    let mut evidence = source_observations::GitEvidence::default();
    for program in ["registration", "routes"] {
        evidence
            .record(
                &binding,
                offset,
                json!({"config_sha256":"fixed","processes":[program]}),
            )
            .unwrap();
    }
    assert!(
        evidence
            .record(&binding, offset, json!({"config_sha256":"fixed"}))
            .is_err()
    );
    assert_eq!(
        evidence.finish(facts)["processes"],
        json!(["before", "registration", "routes"])
    );
}

#[cfg(not(verus_keep_ghost))]
fn file_receipt(bytes: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let digest: String = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("chrono-ci-file-v1 {digest}\n").into_bytes()
}

#[cfg(not(verus_keep_ghost))]
fn write_private(path: &Path, bytes: &[u8]) {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn only_full_planning_allocates_a_fresh_private_reply() {
    use std::os::unix::fs::PermissionsExt;
    let config = json!({"protocol":{"timeout_seconds":13,"stdout_limit_bytes":256}});
    let query = Query::full(Path::new("."), &config)
        .unwrap()
        .with_git_environment(&json!({"environment":{"inherited":{
            "CHRONO_CI_TRANSITION_FILE":"stale", "CHRONO_CI_COLLECTION_FILE":"stale"
        }}}))
        .unwrap();
    let program = "chrono-judge-registration";
    let schedule = "CHRONO_CI_TRANSITION_FILE";
    let collect = "CHRONO_CI_COLLECTION_FILE";
    let mut previous = std::collections::BTreeSet::new();
    for (operation, request, setting) in [
        (
            "ci-transition-v1",
            json!({"mode":"full-schedule"}),
            Some(schedule),
        ),
        (
            "impact-views-v1",
            json!({"operation":{"mode":"ci-collection"}}),
            Some(collect),
        ),
        (
            "impact-views-v1",
            json!({"operation":{"mode":"ci-collection","migration":["unit"]}}),
            Some(collect),
        ),
        ("ci-transition-v1", json!({"mode":"schedule"}), None),
        (
            "impact-views-v1",
            json!({"operation":{"mode":"ci-collection-other"}}),
            None,
        ),
        ("other", json!({"mode":"full-schedule"}), None),
    ] {
        for legacy in [false, true] {
            let reply: Value = query
                .read_with(program, operation, &request, |cmd, input| {
                    assert_eq!(cmd.output_limit_bytes, 256);
                    assert_eq!(serde_json::from_slice::<Value>(input).unwrap(), request);
                    for key in [schedule, collect] {
                        assert_eq!(cmd.env.contains_key(key), setting == Some(key));
                    }
                    let bytes = b"{\"ok\":true}".to_vec();
                    let Some(key) = setting else {
                        return Ok((0, bytes, vec![]));
                    };
                    let path = Path::new(&cmd.env[key]);
                    assert!(path.is_absolute() && path.ends_with("reply.json") && !path.exists());
                    let dir = path.parent().unwrap();
                    assert_eq!(dir.metadata().unwrap().permissions().mode() & 0o777, 0o700);
                    assert!(previous.insert(dir.to_path_buf()));
                    if legacy {
                        return Ok((0, bytes, vec![]));
                    }
                    write_private(path, &bytes);
                    Ok((0, file_receipt(&bytes), vec![]))
                })
                .unwrap();
            assert_eq!(reply, json!({"ok":true}));
            assert!(previous.iter().all(|d| !d.exists()));
        }
    }
    let other = Query::full(Path::new("."), &config).unwrap();
    let value: Value = other
        .read_with(
            "other",
            "ci-transition-v1",
            &json!({"mode":"full-schedule"}),
            |cmd, _| {
                assert!(!cmd.env.contains_key(schedule));
                Ok((0, b"true".to_vec(), vec![]))
            },
        )
        .unwrap();
    assert_eq!(value, json!(true));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn bound_file_authentication_errors_and_child_failures_do_not_leave_a_reply() {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    let config = json!({"protocol":{"timeout_seconds":7,"stdout_limit_bytes":256}});
    let query = Query::full(Path::new("."), &config).unwrap();
    let read = |case: &str| {
        let mut parent = None;
        let result = query.read_with::<Value>(
            "chrono-judge-registration",
            "ci-transition-v1",
            &json!({"mode":"full-schedule"}),
            |cmd, _| {
                let path = Path::new(&cmd.env["CHRONO_CI_TRANSITION_FILE"]);
                parent = Some(path.parent().unwrap().to_path_buf());
                let mut data = b"{\"ok\":true}".to_vec();
                data.resize(512, b' ');
                match case {
                    "overflow" => data.push(b' '),
                    "trailing" => data = b"{}{}".to_vec(),
                    "duplicate" => data = br#"{"x":1,"x":2}"#.to_vec(),
                    _ => {}
                }
                let mut receipt = file_receipt(&data);
                match case {
                    "missing" => {}
                    "directory" => fs::create_dir(path).unwrap(),
                    "link" => {
                        let original = path.with_extension("original");
                        write_private(&original, &data);
                        symlink(original, path).unwrap();
                    }
                    _ => {
                        write_private(path, &data);
                        match case {
                            "extra-link" => {
                                fs::hard_link(path, path.with_extension("alias")).unwrap()
                            }
                            "public" => {
                                fs::set_permissions(path, fs::Permissions::from_mode(0o644))
                                    .unwrap()
                            }
                            "truncated" => fs::write(path, b"{}").unwrap(),
                            "wrong" => receipt[20] ^= 1,
                            "double" => receipt.extend_from_within(..),
                            "plain" => receipt = b"{}".to_vec(),
                            "runner" => return Err("timeout".into()),
                            "child" => {
                                return Ok((2, b"invalid".to_vec(), b"child refused".to_vec()));
                            }
                            _ => {}
                        }
                    }
                }
                Ok((0, receipt, vec![]))
            },
        );
        assert!(!parent.unwrap().exists());
        result
    };
    for bad in [
        "overflow",
        "trailing",
        "duplicate",
        "missing",
        "directory",
        "link",
        "extra-link",
        "public",
        "truncated",
        "wrong",
        "double",
        "plain",
        "runner",
        "child",
    ] {
        let error = read(bad).unwrap_err();
        match bad {
            "runner" => assert_eq!(error, "timeout"),
            "child" => assert_eq!(
                error,
                "chrono-judge-registration ci-transition-v1 exited 2: child refused"
            ),
            _ => {}
        }
        assert_eq!(read("valid").unwrap(), json!({"ok":true}));
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn pair_checks_keep_the_bodyless_contract_for_file_requests() {
    let registry = json!({"schema_version":2,"owners":["x".repeat(67_108_864)]});
    let owners = std::collections::BTreeSet::from(["project:app".to_owned()]);
    chrono_judge_ci::project_pairs::check(
        &registry,
        &owners,
        None,
        "/tools".into(),
        19,
        4096,
        |cmd, wire| {
            assert_eq!(wire.len(), 80);
            assert_eq!(cmd.args, ["check-pairs-v1"]);
            assert_eq!(cmd.env["PATH"], "/tools");
            let receiver = chrono_bulk::Receiver::parse(
                "check-pairs-v1",
                &cmd.env[chrono_bulk::ENV],
                268_435_456,
                0,
            )?;
            assert_eq!(receiver.response_limit(), 0);
            let bytes = receiver.read(wire)?;
            let data: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(data["registry"], registry);
            assert_eq!(data["owners"], json!(["project:app"]));
            Ok((0, vec![], vec![]))
        },
    )
    .unwrap();
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn collection_request_threshold_is_measured_after_json_encoding() {
    let config = json!({"protocol":{"timeout_seconds":9,"stdout_limit_bytes":256}});
    let query = Query::full(Path::new("."), &config).unwrap();
    let operation = "impact-views-v1";
    for length in [67_108_863, 67_108_864, 67_108_865] {
        let mut request = json!({"operation":{"mode":"ci-collection"},"originals":[{"map":""},{}]});
        let overhead = serde_json::to_vec(&request).unwrap().len();
        request["originals"][0]["map"] = Value::String(" ".repeat(length - overhead));
        let started = std::time::Instant::now();
        let mut directory = None;
        let result = query
            .read_with::<Value>(
                "chrono-judge-registration",
                operation,
                &request,
                |cmd, wire| {
                    let offer = &cmd.env[chrono_bulk::ENV];
                    let settings: Value = serde_json::from_str(offer).unwrap();
                    let dir = Path::new(settings["directory"].as_str().unwrap()).to_path_buf();
                    let disk: u64 = dir
                        .read_dir()
                        .unwrap()
                        .map(|f| f.unwrap().metadata().unwrap().len())
                        .sum();
                    directory = Some(dir);
                    let receiver =
                        chrono_bulk::Receiver::parse(operation, offer, 268_435_456, 134_217_728)?;
                    let bytes = receiver.read(wire)?;
                    assert_eq!(bytes.len(), length);
                    assert_eq!(wire.len(), if length < 67_108_864 { length } else { 80 });
                    assert_eq!(
                        disk,
                        if length < 67_108_864 {
                            0
                        } else {
                            length as u64
                        }
                    );
                    eprintln!(
                        "collection body={length} wire={} disk={disk} elapsed={:?}",
                        wire.len(),
                        started.elapsed()
                    );
                    Ok((0, b"[]".to_vec(), vec![]))
                },
            )
            .unwrap();
        assert_eq!(result, json!([]));
        assert!(!directory.unwrap().exists());
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn full_calls_choose_each_direction_once_and_reject_competing_results() {
    let config = json!({"protocol":{"timeout_seconds":9,"stdout_limit_bytes":256}});
    let query = Query::full(Path::new("."), &config)
        .unwrap()
        .with_git_environment(&json!({"environment":{"inherited":{"CHRONO_BULK_V1":"stale"}}}))
        .unwrap();
    for (operation, request, key) in [
        (
            "ci-transition-v1",
            json!({"mode":"full-schedule"}),
            "CHRONO_CI_TRANSITION_FILE",
        ),
        (
            "impact-views-v1",
            json!({"operation":{"mode":"ci-collection"}}),
            "CHRONO_CI_COLLECTION_FILE",
        ),
    ] {
        for size in [255, 256, 257, 512, 513] {
            let result = query.read_with::<Value>(
                "chrono-judge-registration",
                operation,
                &request,
                |cmd, input| {
                    assert_eq!(cmd.output_limit_bytes, 256);
                    let receiver = chrono_bulk::Receiver::parse(
                        operation,
                        &cmd.env[chrono_bulk::ENV],
                        268_435_456,
                        134_217_728,
                    )?;
                    assert_eq!(receiver.read(input)?, serde_json::to_vec(&request).unwrap());
                    let mut bytes = br#"{"selected":["t"]}"#.to_vec();
                    bytes.resize(size, b' ');
                    let mut stdout = Vec::new();
                    receiver.write(&mut stdout, &bytes)?;
                    assert_eq!(stdout == bytes, size <= 256);
                    assert!(stdout.len() <= 256);
                    Ok((0, stdout, vec![]))
                },
            );
            if size <= 512 {
                assert_eq!(result.unwrap(), json!({"selected":["t"]}));
            } else {
                assert!(result.is_err());
            }
        }
        let result = query.read_with::<Value>(
            "chrono-judge-registration",
            operation,
            &request,
            |cmd, input| {
                let receiver = chrono_bulk::Receiver::parse(
                    operation,
                    &cmd.env[chrono_bulk::ENV],
                    268_435_456,
                    134_217_728,
                )?;
                receiver.read(input)?;
                let mut stdout = Vec::new();
                receiver.write(&mut stdout, &[b' '; 257])?;
                write_private(Path::new(&cmd.env[key]), b"{}");
                Ok((0, stdout, vec![]))
            },
        );
        assert_eq!(result.unwrap_err(), "conflicting CI reply files");
    }
}
