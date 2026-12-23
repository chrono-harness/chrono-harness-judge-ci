#![allow(unexpected_cfgs)]
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
verus! {
/// A later event and a finish attempt cannot replace an early terminal failure.
pub fn terminal_event_owns_the_diagnostic_result(record:u8) {
    use super::policy::diagnostic_status::{Reply, event_reply, advance, finish_session};
    let mut errors = Vec::new();
    errors.push(record);
    let first = event_reply(Reply::Finished(errors));
    let later = advance(first, || event_reply(Reply::Accepted));
    let result = finish_session(later, || Ok(Vec::new()));
    assert(result matches Ok(rows) && rows.len() == 1 && rows@[0] == record);
    let empty = event_reply(Reply::<u8>::Finished(Vec::new()));
    assert(empty.is_err());
}
}

#[cfg(not(verus_keep_ghost))]
#[path = "../../judge-ci/src/trace_source.rs"]
mod trace_source;
#[cfg(not(verus_keep_ghost))]
use serde_json::json;
#[cfg(not(verus_keep_ghost))]
use std::io::{self, Write};
#[cfg(not(verus_keep_ghost))]
use std::sync::{Arc, Mutex};
#[cfg(not(verus_keep_ghost))]
use tracing_tunnel::{TracingEvent, TracingEventReceiver};

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Default)]
struct Pipe(Arc<Mutex<Vec<u8>>>);

#[cfg(not(verus_keep_ghost))]
impl Write for Pipe {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(not(verus_keep_ghost))]
impl Pipe {
    fn frames(&self) -> Vec<serde_json::Value> {
        let data = self.0.lock().unwrap();
        serde_json::Deserializer::from_slice(&data)
            .into_iter()
            .map(Result::unwrap)
            .collect()
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn diagnostics_relay_sink_io_and_stop_on_the_first_terminal_frame() {
    use chrono_judge_ci::verified_collection::diagnostic_status::session;
    let outbound = Pipe::default();
    let sink = Pipe::default();
    let mut errors = Vec::new();
    let (work, status) = session(
        outbound.clone(),
        br#"{"write":"record"}
"flush"
"ready"
{"finished":[]}
"#
        .as_slice(),
        sink.clone(),
        &mut errors,
        || Ok(42),
    );
    assert_eq!((work, status), (Ok(42), Some(0)));
    assert!(errors.is_empty());
    assert_eq!(*sink.0.lock().unwrap(), b"record");
    assert_eq!(
        outbound.frames(),
        [json!("ok"), json!("ok"), json!("finish")]
    );

    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flush lost"))
        }
    }
    let outbound = Pipe::default();
    let (work, status) = session(
        outbound.clone(),
        br#""ready"
{"write":"record"}
"flush"
{"finished":[{"error":{"message":"sink failed"}}]}
"#
        .as_slice(),
        Broken,
        &mut errors,
        || {
            tracing::info!("first");
            tracing::warn!("must not send after terminal");
            Err::<(), _>("work failed".into())
        },
    );
    assert_eq!((work, status), (Err("work failed".into()), Some(2)));
    assert_eq!(errors, [json!({"error":{"message":"sink failed"}})]);
    let frames = outbound.frames();
    assert_eq!(frames.len(), 3);
    assert!(frames[0]["event"]["new_call_site"].is_object());
    assert_eq!(frames[1]["error"]["kind"], "BrokenPipe");
    assert_eq!(frames[2]["error"]["message"], "flush lost");
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn diagnostics_reject_wrong_phase_and_preserve_the_business_result() {
    use chrono_judge_ci::verified_collection::diagnostic_status::session;
    for (reply, expected) in [
        (
            b"\"accepted\"\n".as_slice(),
            "missing diagnostics ready reply",
        ),
        (b"\"ready\"", "diagnostics closed stdout before its reply"),
        (
            b"{\"finished\":[{\"error\":{\"message\":\"rejected\"}}]}\n",
            "rejected",
        ),
    ] {
        let mut errors = Vec::new();
        let (result, status) = session(
            Pipe::default(),
            reply,
            io::sink(),
            &mut errors,
            || -> Result<(), String> { panic!("work before ready") },
        );
        assert_eq!(result.unwrap_err(), expected);
        assert_eq!(status, (expected == "rejected").then_some(2));
        assert_eq!(errors[0]["error"]["message"], expected);
    }
    for (reply, expected) in [
        (
            b"\"ready\"\n{\"finished\":[]}\n".as_slice(),
            "missing tracing event acknowledgment",
        ),
        (
            b"\"ready\"\n\"accepted\"\n\"accepted\"\n\"accepted\"\n",
            "missing diagnostics terminal reply",
        ),
    ] {
        let outbound = Pipe::default();
        let mut errors = Vec::new();
        let (result, status) = session(outbound.clone(), reply, io::sink(), &mut errors, || {
            tracing::info!("one event");
            Ok(29)
        });
        assert_eq!((result, status), (Ok(29), None));
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0]["error"]["code"], "E_LOG_PROTOCOL");
        assert_eq!(errors[0]["error"]["message"], expected);
        let frames = outbound.frames();
        if expected.contains("terminal") {
            assert_eq!(frames.len(), 3);
            assert_eq!(frames[2], "finish");
        } else {
            assert_eq!(frames.len(), 1);
        }
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn span_metadata_precedes_use_and_the_last_handle_closes_the_span() {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let stream = sent.clone();
    let source = trace_source::Source::new(move |event| stream.lock().unwrap().push(event));
    tracing::subscriber::with_default(source, || {
        let parent = tracing::info_span!("request", unit = tracing::field::Empty);
        let clone = parent.clone();
        clone.record("unit", "worker");
        let child = tracing::info_span!("work");
        child.follows_from(parent.id());
        drop(parent);
        let _entered = clone.enter();
        for _ in 0..2 {
            tracing::info!("activity");
        }
    });
    let frames = std::mem::take(&mut *sent.lock().unwrap());
    assert_eq!(
        frames
            .iter()
            .filter(|f| matches!(f, TracingEvent::NewCallSite { .. }))
            .count(),
        3
    );
    assert_eq!(
        frames
            .iter()
            .filter(|f| matches!(f, TracingEvent::NewEvent { .. }))
            .count(),
        2
    );
    let mut replay = receiver();
    for frame in frames {
        replay.try_receive(frame).unwrap();
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn successive_diagnostic_sessions_each_describe_replayed_project_metadata() {
    let site = json!({"new_call_site":{
        "id":7, "kind":"event", "name":"worker", "target":"projects", "level":"info", "fields":["result"]
    }});
    let event = json!({"new_event":{"metadata_id":7,"values":{"result":{"string":"done"}}}});
    for _ in 0..2 {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let stream = Arc::clone(&sent);
        let sender = trace_source::Source::new(move |event| stream.lock().unwrap().push(event));
        tracing::subscriber::with_default(sender, || {
            let mut project = receiver();
            for item in [&site, &event] {
                project
                    .try_receive(serde_json::from_value(item.clone()).unwrap())
                    .unwrap();
            }
        });
        let mut diagnostics = receiver();
        let frames = std::mem::take(&mut *sent.lock().unwrap());
        assert_eq!(frames.len(), 2);
        assert!(matches!(frames[0], TracingEvent::NewCallSite { .. }));
        assert!(matches!(frames[1], TracingEvent::NewEvent { .. }));
        for frame in frames {
            diagnostics.try_receive(frame).unwrap();
        }
    }
}

#[cfg(not(verus_keep_ghost))]
fn receiver() -> TracingEventReceiver {
    TracingEventReceiver::new(Default::default(), Default::default(), Default::default())
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn project_diagnostics_forward_only_original_coherent_wake_notices() {
    let base = json!({"schema":"chrono-maintenance-request/v1","reason":"retention-complete","accepted":true,"status":"requested",
        "round_completion":"not-established","disposal":"not-attempted","responsibility":"existing-owner-state",
        "activation_root":"/checkout","socket":"/checkout/.chrono-harness/state/s","policy_sha256":"a".repeat(64)});
    let line = |value: &serde_json::Value| format!("W_MAINTENANCE_ACTIVATION: {value}\n");
    let mut failure = base.clone();
    failure["status"] = json!("wake-failed");
    failure["accepted"] = json!(false);
    failure["error"] = json!("path must be shorter than SUN_LEN");
    let good = format!("{}{}", line(&base), line(&failure));
    let mut malformed = base.clone();
    malformed["accepted"] = json!(false);
    let mut unknown = base.clone();
    unknown["extra"] = json!("diagnostic");
    let mut weak = base.clone();
    weak["policy_sha256"] = json!("missing");
    let bad = format!(
        "{}{}{}other diagnostic\nW_MAINTENANCE_ACTIVATION: broken JSON\n",
        line(&malformed),
        line(&unknown),
        line(&weak)
    );
    let mut output = Vec::new();
    let mut errors = Vec::new();
    let input = format!("{good}{bad}chrono-trace-v1 broken\n");
    let remaining =
        chrono_judge_ci::receive_project_diagnostics(input.as_bytes(), &mut output, &mut errors)
            .unwrap();
    assert_eq!(output, good.as_bytes());
    assert_eq!(remaining, bad.as_bytes());
    assert_eq!(errors.len(), 1);
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn project_notice_distinguishes_absent_null_and_invalid_optional_fields() {
    let mut requested = json!({
        "schema":"chrono-maintenance-request/v1", "status":"requested","accepted":true,
        "reason":"é".repeat(32), "responsibility":"existing-owner-state",
        "round_completion":"not-established","disposal":"not-attempted",
        "activation_root":null,"socket":null,"policy_sha256":"f".repeat(64)
    });
    let line = |value: &serde_json::Value| format!("W_MAINTENANCE_ACTIVATION: {value}\n");
    let mut failed = requested.clone();
    for key in ["activation_root", "socket", "policy_sha256"] {
        failed.as_object_mut().unwrap().remove(key);
    }
    failed["status"] = json!("wake-failed");
    failed["accepted"] = json!(false);
    failed["error"] = json!("busy");
    let good = format!("{}{}", line(&requested), line(&failed));
    let mut bad = format!("x{}W_MAINTENANCE_ACTIVATION: []\n", line(&requested));
    for (key, value) in [
        ("activation_root", json!("relative")),
        ("socket", json!("relative")),
        ("socket", json!(false)),
        ("policy_sha256", json!(null)),
        ("policy_sha256", json!("F".repeat(64))),
        ("reason", json!(format!("{}x", "é".repeat(32)))),
        ("reason", json!("line\nbreak")),
        ("error", json!(null)),
    ] {
        let mut invalid = requested.clone();
        invalid[key] = value;
        bad.push_str(&line(&invalid));
    }
    requested.as_object_mut().unwrap().remove("socket");
    bad.push_str(&line(&requested));
    failed["error"] = json!("");
    bad.push_str(&line(&failed));
    let mut out = Vec::new();
    let mut errors = Vec::new();
    let input = format!("{bad}{good}");
    let remaining =
        chrono_judge_ci::receive_project_diagnostics(input.as_bytes(), &mut out, &mut errors)
            .unwrap();
    assert_eq!(out, good.as_bytes());
    assert_eq!(remaining, bad.as_bytes());
    assert!(errors.is_empty());
}
