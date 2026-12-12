//! Verify the runner response protocol consumed by CI.

fn collection_entry(unit: &str) -> serde_json::Value {
    serde_json::json!({
        "unit":unit, "path":format!("{unit}/check.json"),
        "sha256":"a".repeat(64), "runner_sha256":"b".repeat(64), "judge_sha256":"c".repeat(64)
    })
}

fn collect_reports(
    entries: Option<Vec<serde_json::Value>>,
    rejected: Option<&str>,
    visited: &mut Vec<String>,
) -> Result<Vec<serde_json::Value>, (String, serde_json::Value)> {
    use chrono_judge_ci::wire::Unit;
    let units = ["build", "test"]
        .into_iter()
        .map(|unit| {
            (
                unit.to_owned(),
                Unit {
                    tests: vec![],
                    report_path: format!("{unit}/check.json"),
                },
            )
        })
        .collect();
    let bytes = entries
        .map(|rows| {
            serde_json::to_vec(&serde_json::json!({
                "schema":"chrono-ci-collection/v1", "reports":rows
            }))
            .unwrap()
        })
        .ok_or_else(|| "missing manifest".to_owned());
    chrono_judge_ci::inspect_collection(
        bytes,
        "manifest.json",
        "check.json",
        &units,
        &["build".into(), "test".into()],
        |input| {
            visited.push(input.unit.clone());
            if rejected == Some(input.unit.as_str()) {
                Err("candidate differs".into())
            } else {
                Ok(serde_json::json!({"unit":input.unit, "status":"verified"}))
            }
        },
    )
    .map(|(_, reports)| reports)
}

#[test]
fn collection_failure_preserves_verified_prefix_and_identifies_rejected_input() {
    let rows = vec![collection_entry("build"), collection_entry("test")];
    let (cause, evidence) = collect_reports(Some(rows), Some("test"), &mut vec![]).unwrap_err();
    assert_eq!(cause, "candidate differs");
    assert_eq!(evidence["reports"][0]["unit"], "build");
    assert_eq!(evidence["reports"].as_array().unwrap().len(), 1);
    assert_eq!(evidence["unverified_units"], serde_json::json!(["test"]));
    assert_eq!(evidence["rejected_report"]["unit"], "test");
    assert_eq!(evidence["rejected_report"]["path"], "test/check.json");
    assert_eq!(evidence["rejected_report"]["sha256"], "a".repeat(64));
    assert_eq!(evidence["manifest_sha256"].as_str().unwrap().len(), 64);
}

#[test]
fn incomplete_manifest_reports_missing_units_before_any_report_is_used() {
    let mut visited = vec![];
    let (_, evidence) =
        collect_reports(Some(vec![collection_entry("test")]), None, &mut visited).unwrap_err();
    assert_eq!(evidence["missing_units"], serde_json::json!(["build"]));
    assert!(visited.is_empty());
    let (_, absent) = collect_reports(None, None, &mut visited).unwrap_err();
    assert!(absent["manifest_sha256"].is_null());
    assert_eq!(
        absent["unverified_units"],
        serde_json::json!(["build", "test"])
    );
    assert!(visited.is_empty());
}

#[test]
fn duplicate_and_conflicting_deliveries_never_add_coverage() {
    let original = collection_entry("build");
    for altered in [false, true] {
        let mut duplicate = original.clone();
        if altered {
            duplicate["sha256"] = serde_json::json!("d".repeat(64));
        }
        for reverse in [false, true] {
            let mut rows = vec![
                original.clone(),
                collection_entry("test"),
                duplicate.clone(),
            ];
            if reverse {
                rows.reverse();
            }
            let mut visited = vec![];
            let (cause, evidence) = collect_reports(Some(rows), None, &mut visited).unwrap_err();
            assert_eq!(cause, "duplicate unit in CI unit report: build");
            assert!(visited.is_empty());
            assert_eq!(evidence["rejected_report"]["unit"], "build");
            assert_eq!(evidence["reports"], serde_json::json!([]));
        }
    }
}

#[test]
fn completing_the_same_batch_in_either_order_keeps_a_late_failure() {
    for (first, last) in [("build", "test"), ("test", "build")] {
        let mut visited = vec![];
        let partial = vec![collection_entry(first)];
        let (_, waiting) = collect_reports(Some(partial), None, &mut visited).unwrap_err();
        assert_eq!(waiting["missing_units"], serde_json::json!([last]));
        assert!(visited.is_empty());

        let rows = vec![collection_entry(first), collection_entry(last)];
        let (failure, evidence) =
            collect_reports(Some(rows.clone()), Some("test"), &mut visited).unwrap_err();
        assert_eq!(failure, "candidate differs");
        assert_eq!(evidence["rejected_report"]["unit"], "test");
        assert_eq!(visited.last().unwrap(), "test");

        let good = collect_reports(Some(rows), None, &mut vec![]).unwrap();
        let mut accepted: Vec<_> = good.iter().map(|x| x["unit"].as_str().unwrap()).collect();
        accepted.sort_unstable();
        assert_eq!(accepted, ["build", "test"]);
    }
}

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
