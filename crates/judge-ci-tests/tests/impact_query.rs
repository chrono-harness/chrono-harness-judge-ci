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
            .read_with::<Value>("filemap", "endpoint-tests", &request, |spec, _| {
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
        query.read_with::<Value>("filemap", "endpoint-tests", &request, |spec, stdin| {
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
#[test]
fn only_the_full_registration_transition_requests_a_bounded_member() {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;
    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }
    const FLAG: &str = "CHRONO_CI_TRANSITION_GZIP";
    const PROGRAM: &str = "chrono-judge-registration";
    const OPERATION: &str = "ci-transition-v1";
    let config = json!({"protocol":{"timeout_seconds":13,"stdout_limit_bytes":256}});
    let query = Query::full(Path::new("."), &config).unwrap();
    let read = |program: &str, operation: &str, mode: &str, enabled: bool, code, bytes| {
        let request = json!({"mode":mode,"base":"a","candidate":"b"});
        query.read_with::<Value>(program, operation, &request, |spec, stdin| {
            assert_eq!(spec.output_limit_bytes, 256);
            assert_eq!(
                spec.env.get(FLAG).map(String::as_str),
                enabled.then_some("1")
            );
            assert!(!spec.env.contains_key("CHRONO_IMPACT_VIEWS_GZIP"));
            assert_eq!(serde_json::from_slice::<Value>(stdin).unwrap(), request);
            Ok((code, bytes, b"child refused".to_vec()))
        })
    };
    let full = |bytes| read(PROGRAM, OPERATION, "full-schedule", true, 0, bytes);
    let original = json!({"previous":"a","candidate":"b","git_facts":{"processes":[]}});
    let mut json = serde_json::to_vec(&original).unwrap();
    assert_eq!(full(json.clone()).unwrap(), original);
    for (p, op, mode) in [
        (PROGRAM, OPERATION, "schedule"),
        (PROGRAM, OPERATION, "full-schedule-extra"),
        (PROGRAM, "impact-views-v1", "full-schedule"),
        ("other", OPERATION, "full-schedule"),
    ] {
        assert_eq!(read(p, op, mode, false, 0, json.clone()).unwrap(), original);
        assert!(read(p, op, mode, false, 0, gzip(&json)).is_err());
    }
    json.resize(512, b' ');
    let member = gzip(&json);
    assert!(member.len() < 256);
    assert_eq!(full(member.clone()).unwrap(), original);
    json.push(b' ');
    assert!(full(gzip(&json)).is_err());
    let mut corrupt = member.clone();
    let crc = corrupt.len() - 8;
    corrupt[crc] ^= 1;
    for bad in [
        corrupt,
        member[..member.len() - 1].to_vec(),
        [member.as_slice(), b" "].concat(),
        member.repeat(2),
        gzip(b"{}{}"),
        gzip(br#"{"x":1,"x":2}"#),
        vec![31, 139],
    ] {
        assert!(full(bad).is_err());
    }
    let err = read(PROGRAM, OPERATION, "full-schedule", true, 2, member.clone()).unwrap_err();
    assert_eq!(
        err,
        "chrono-judge-registration ci-transition-v1 exited 2: child refused"
    );
    assert_eq!(full(member).unwrap(), original);
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn collection_uses_the_impact_flag_on_both_reads_and_keeps_the_wire_limit() {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;
    let original = json!({"request_id":"id", "commits":["a", "b"], "outcome":{"needed":["setup"]}});
    let raw = serde_json::to_vec(&original).unwrap();
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    gzip.write_all(&raw).unwrap();
    let member = gzip.finish().unwrap();
    let query = Query::full(
        Path::new("."),
        &json!({"protocol":{"timeout_seconds":7,"stdout_limit_bytes":67108864}}),
    )
    .unwrap();
    for migration in [Value::Null, json!({"units":["setup"]})] {
        let request = json!({"operation":{"mode":"ci-collection","migration":migration}});
        for reply in [member.clone(), raw.clone()] {
            let actual: Value = query
                .read_with(
                    "chrono-judge-registration",
                    "impact-views-v1",
                    &request,
                    |cmd, bytes| {
                        assert_eq!(cmd.env["CHRONO_IMPACT_VIEWS_GZIP"], "1");
                        assert!(!cmd.env.contains_key("CHRONO_CI_TRANSITION_GZIP"));
                        assert_eq!(cmd.output_limit_bytes, 67108864);
                        assert_eq!(serde_json::from_slice::<Value>(bytes).unwrap(), request);
                        Ok((0, reply, vec![]))
                    },
                )
                .unwrap();
            assert_eq!(actual, original);
        }
    }
    for mode in ["ci-collection-other", "workflow"] {
        let request = json!({"operation":{"mode":mode}});
        assert!(
            query
                .read_with::<Value>(
                    "chrono-judge-registration",
                    "impact-views-v1",
                    &request,
                    |cmd, _| {
                        assert!(!cmd.env.contains_key("CHRONO_IMPACT_VIEWS_GZIP"));
                        Ok((0, member.clone(), vec![]))
                    }
                )
                .is_err()
        );
    }
}
