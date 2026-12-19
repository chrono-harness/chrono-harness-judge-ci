//! Verify the pinned installer, setup sequence and version selection deployed by this host.
#![allow(unexpected_cfgs)]
use vstd::prelude::*;

verus! {
/// A mise setup installs tools first and refreshes the rules only when selected.
pub fn setup_sequence(commands: &[String], instructions: bool) -> (accepted: bool)
    ensures accepted == (commands.len() == (if instructions { 3usize } else { 2usize })
        && commands@[0]@ == "sh .chrono-harness/install-tools.sh"@
        && (!instructions || commands@[1]@ == "mise exec -- chrono-instructions sync-rules --host-root ."@)
        && commands@[commands@.len() - 1]@ == "sh .chrono-harness/setup-maintenance.sh"@),
{
    if commands.len() != (if instructions { 3usize } else { 2usize }) { return false; }
    commands[0] == "sh .chrono-harness/install-tools.sh".to_string() && (!instructions
        || commands[1] == "mise exec -- chrono-instructions sync-rules --host-root .".to_string())
        && commands[commands.len() - 1] == "sh .chrono-harness/setup-maintenance.sh".to_string()
}

/// The landing workflow delegates selection and report reading to pinned binaries.
pub fn landed_dependency_sources() -> (&'static str, &'static str, &'static str) {
    (include_str!("../../../.github/landed_dependency.py"),
     include_str!("../../../.github/workflows/check-landed-dependency.yml"),
     include_str!("../../../.github/landed_report.py"))
}

pub fn matches_landed_dependency_release(selector: &String, workflow: &String, report: &String) -> (matched: bool)
    ensures matched == (selector@ == "80a3024b06e79873627dedfc3cdce6f9484eb7437b56198d57258b5fd874c82a"@
        && workflow@ == "045e9c14a10f81825dc1cc273ffd79743d7bf708e377dd2e67f6308acb0d7abc"@
        && report@ == "a85ce8b34c4add68c63e01eac3b4bbfcc74554ac05fea25644cc699af5b4bdf2"@),
{
    *selector == "80a3024b06e79873627dedfc3cdce6f9484eb7437b56198d57258b5fd874c82a".to_string()
        && *workflow == "045e9c14a10f81825dc1cc273ffd79743d7bf708e377dd2e67f6308acb0d7abc".to_string()
        && *report == "a85ce8b34c4add68c63e01eac3b4bbfcc74554ac05fea25644cc699af5b4bdf2".to_string()
}

/// The deployed native check binds both proof artifacts to the executed reply decision.
pub fn native_check_script() -> &'static str {
    include_str!("../../../check.sh")
}

pub fn native_check_recipe() -> &'static str {
    include_str!("../../../.chrono-harness/ci/native-check.json")
}

pub fn reply_source_argument(independent: bool) -> (arg: &'static str)
    ensures arg@ == if independent { "crates/judge-ci-tests/tests/../../judge-ci/src/project_execution.rs"@ }
        else { "crates/judge-ci/src/project_execution.rs"@ },
{
    if independent { "crates/judge-ci-tests/tests/../../judge-ci/src/project_execution.rs" } else { "crates/judge-ci/src/project_execution.rs" }
}

pub fn mise_manifest() -> (s: &'static str) {
    include_str!("../../../.config/mise/conf.d/chrono-harness.toml")
}

/// The template renders these same rows into both mise platform tables.
pub fn installed_asset(linux: bool) -> (fields: (&'static str, usize))
    ensures linux ==> fields.0@ == "linux-x86_64"@ && fields.1 == 1,
        !linux ==> fields.0@ == "macos-aarch64"@ && fields.1 == 2,
{
    if linux {
        ("linux-x86_64", 1)
    } else {
        ("macos-aarch64", 2)
    }
}

/// mise reports file/key presence and applies the selected Rust-regex expression.
#[derive(Clone, Copy)]
pub enum InstalledValue { Pin, Use, Reject }

pub fn installed_value(present: bool, matches: bool) -> (action: InstalledValue)
    ensures !present ==> action == InstalledValue::Pin,
        present && matches ==> action == InstalledValue::Use,
        present && !matches ==> action == InstalledValue::Reject,
{
    if !present { InstalledValue::Pin } else if matches { InstalledValue::Use }
    else { InstalledValue::Reject }
}

pub fn installed_pattern(is_version: bool) -> (pattern: &'static str)
    ensures is_version ==> pattern@ == "^[0-9]+[.][0-9]+[.][0-9]+(-[A-Za-z0-9-]+([.][A-Za-z0-9-]+)*)?$"@,
        !is_version ==> pattern@ == "^sha256:[a-f0-9]{64}$"@,
{
    if is_version { "^[0-9]+[.][0-9]+[.][0-9]+(-[A-Za-z0-9-]+([.][A-Za-z0-9-]+)*)?$" } else { "^sha256:[a-f0-9]{64}$" }
}

pub fn installed_config() -> (s: &'static str) {
    include_str!("../../../.config/mise/conf.d/selected-chrono-harness.toml")
}

pub fn tool_installer() -> (s: &'static str) { concat!(include_str!("../../../.chrono-harness/install-tools.sh"), "\0", include_str!("../../../.chrono-harness/installer/request.json"), "\0", include_str!("../../../.chrono-harness/setup-maintenance.sh")) }

pub fn installer_digest_matches(digest: &String) -> (accepted: bool)
    ensures accepted == (digest@ == "3e6c65b37073a6dc09944e4c5531300bec1e7edf892803fc8ceaa3fa6192d3ed"@),
{
    *digest == "3e6c65b37073a6dc09944e4c5531300bec1e7edf892803fc8ceaa3fa6192d3ed".to_string()
}
}

#[cfg(all(test, not(verus_keep_ghost)))]
mod native {
    use super::*;

    #[test]
    fn installed_landing_workflow_and_selector_match_the_exercised_release() {
        use sha2::{Digest, Sha256};
        let (selector, workflow, report) = landed_dependency_sources();
        let digest = |source: &str| {
            Sha256::digest(source.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert!(matches_landed_dependency_release(
            &digest(selector),
            &digest(workflow),
            &digest(report)
        ));
    }

    fn when_selected(condition: &str, installed: &str, pinned: &str) -> String {
        format!("{{% if {condition} %}}{installed}{{% else %}}{pinned}{{% endif %}}")
    }

    // Reconstruct the actions of the host's actual mise expressions for every
    // outcome of its built-in file, TOML lookup and regex operations.
    fn installed_field_expression(is_version: bool, command: &str, index: usize) -> String {
        let (value, lookup, field) = if is_version {
            ("version", format!(r#"data["{command}"][0]"#), "version")
        } else {
            (
                "hash",
                format!(r#"read_toml(path=vars.chrono_selection)["{command}"][{index}]"#),
                "checksum",
            )
        };
        let action = |present, matches| match installed_value(present, matches) {
            InstalledValue::Pin if is_version => String::new(),
            InstalledValue::Pin => r#"{{ PLATFORM["checksum"] }}"#.to_owned(),
            InstalledValue::Use => format!("{{{{ {value} }}}}"),
            InstalledValue::Reject => {
                format!(r#"{{{{ throw(message="Invalid installed release {field}") }}}}"#)
            }
        };
        let assign = format!("{{% set {value} = {lookup} %}}");
        let pattern = installed_pattern(is_version);
        let check = format!(r#"{{% if {value} is matching(pat="{pattern}") %}}"#);
        let yes = action(true, true);
        let no = action(true, false);
        let fallback = action(false, false);
        let end = "{% endif %}";
        let otherwise = "{% else %}";
        let inner = format!("{assign}{check}{yes}{otherwise}{no}{end}");
        if is_version {
            let file = "{% if vars.chrono_selection is exists %}{% set data = read_toml(path=vars.chrono_selection) %}{% endif %}";
            let has = format!(r#"{{% if data is defined and "{command}" in data %}}"#);
            format!("{file}{has}{inner}{end}{fallback}")
        } else {
            when_selected("SELECTED", &inner, &fallback)
        }
    }

    #[test]
    fn both_compiler_checks_bind_the_executed_reply_policy() {
        assert!(native_check_script().contains("component-check-v1"));
        let recipe: serde_json::Value = serde_json::from_str(native_check_recipe()).unwrap();
        let proofs = recipe["proofs"].as_array().unwrap();
        for (independent, operation) in [
            (false, "verify.ci-collection"),
            (true, "verify.ci-collection-tests"),
        ] {
            let artifact = format!(".chrono-harness/state/admission-proofs/{operation}.rlib");
            let mut calls = proofs.iter().filter(|proof| proof["artifact"] == artifact);
            let call = calls.next().expect("missing compiler artifact check");
            assert_eq!(
                call["sources"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|arg| arg.as_str() == Some(reply_source_argument(independent)))
                    .count(),
                1
            );
            assert!(calls.next().is_none(), "duplicate artifact check");
        }
    }

    #[test]
    fn installed_assets_use_the_verified_platforms() {
        let document: toml::Value = toml::from_str(installed_config()).unwrap();
        assert_eq!(
            document["vars"]["chrono_selection"].as_str(),
            Some("{{ config_root }}/.chrono-harness/state/tool-selection/versions.toml")
        );
        assert_eq!(
            document["vars"]["chrono_pins"].as_str(),
            Some("{{ config_root }}/.config/mise/conf.d/chrono-harness.toml")
        );
        let entries = document["tools"].as_table().unwrap();
        assert_eq!(entries.len(), 21);
        for (key, tool) in entries {
            let command = key.strip_prefix("http:").unwrap();
            let repository = match command {
                "chrono-cache" => "chrono-harness/chrono-harness-cache",
                "chrono-ci" => "chrono-harness/chrono-harness-ci",
                "chrono-diagnostics" => "chrono-harness/chrono-harness-diagnostics",
                "chrono-distribution" => "chrono-harness/chrono-harness-distribution",
                "chrono-harness" => "chrono-harness/chrono-harness-runner",
                "chrono-host-bootstrap" => "chrono-harness/chrono-harness-host-bootstrap",
                "chrono-host-release" => "chrono-harness/chrono-harness-host-release",
                "chrono-inputs" => "chrono-harness/chrono-harness-inputs",
                "chrono-instructions" => "chrono-harness/chrono-harness-instructions",
                "chrono-judge-ci" => "chrono-harness/chrono-harness-judge-ci",
                "chrono-judge-cost" => "chrono-harness/chrono-harness-judge-cost",
                "chrono-judge-filemap" => "chrono-harness/chrono-harness-judge-filemap",
                "chrono-judge-mixed" => "chrono-harness/chrono-harness-judge-mixed",
                "chrono-judge-projects" => "chrono-harness/chrono-harness-judge-projects",
                "chrono-judge-registration" => "chrono-harness/chrono-harness-judge-registration",
                "chrono-judge-routes" => "chrono-harness/chrono-harness-judge-routes",
                "chrono-judge-workflow" => "chrono-harness/chrono-harness-judge-workflow",
                "chrono-pr" => "chrono-harness/chrono-harness-pr",
                "chrono-test-git" => "chrono-harness/chrono-harness-test-git",
                "chrono-test-git-profile" => "chrono-harness/chrono-harness-test-git",
                "chrono-worktree" => "chrono-harness/chrono-harness-worktree",
                _ => panic!("unexpected selected tool {command}"),
            };
            let variable = format!("selected_{}", command.replace('-', "_"));
            assert_eq!(
                document["vars"][&variable].as_str(),
                Some(installed_field_expression(true, command, 0).as_str())
            );
            let selected = format!("vars.{variable}");
            let value = format!("{{{{ {selected} }}}}");
            let pin_tool =
                format!(r#"read_toml(path=vars.chrono_pins)["tools"]["http:{command}"]"#);
            let pinned_version = format!(r#"{{{{ {pin_tool}["version"] }}}}"#);
            let version = when_selected(&selected, &value, &pinned_version);
            assert_eq!(tool["version"].as_str(), Some(version.as_str()));
            let platforms = tool["platforms"].as_table().unwrap();
            assert_eq!(platforms.len(), 2);
            for (name, linux) in [("linux-x64", true), ("macos-arm64", false)] {
                let (suffix, index) = installed_asset(linux);
                let pin = format!(r#"{pin_tool}["platforms"]["{name}"]"#);
                let asset = format!(
                    "https://github.com/{repository}/releases/download/v{value}/{command}-{suffix}"
                );
                let pinned_url = format!(r#"{{{{ {pin}["url"] }}}}"#);
                let url = when_selected(&selected, &asset, &pinned_url);
                let checksum = installed_field_expression(false, command, index)
                    .replace("SELECTED", &selected)
                    .replace("PLATFORM", &pin);
                assert_eq!(platforms[name]["url"].as_str(), Some(url.as_str()));
                assert_eq!(
                    platforms[name]["checksum"].as_str(),
                    Some(checksum.as_str())
                );
            }
        }
    }

    fn setup_matches(source: &str, instructions: bool) -> bool {
        let Ok(doc) = source.parse::<toml::Table>() else {
            return false;
        };
        let instruction_tool = doc
            .get("tools")
            .and_then(toml::Value::as_table)
            .is_some_and(|tools| tools.contains_key("http:chrono-instructions"));
        let Some(setup) = doc
            .get("tasks")
            .and_then(|tasks| tasks.get("harness-setup"))
            .and_then(toml::Value::as_table)
        else {
            return false;
        };
        if instruction_tool != instructions
            || setup.keys().any(|key| key != "run" && key != "description")
        {
            return false;
        }
        let commands: Vec<String> = match setup.get("run") {
            Some(toml::Value::String(one)) => vec![one.clone()],
            Some(toml::Value::Array(steps)) => {
                let Some(all) = steps
                    .iter()
                    .map(|value| value.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()
                else {
                    return false;
                };
                all
            }
            _ => return false,
        };
        setup_sequence(&commands, instructions)
    }

    #[test]
    fn every_installed_organization_tool_can_follow_the_selected_channel() {
        use sha2::{Digest, Sha256};
        use std::collections::BTreeSet;

        let source = tool_installer();
        let digest = Sha256::digest(source.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert!(installer_digest_matches(&digest));

        let manifest = mise_manifest().parse::<toml::Table>().unwrap();
        let expected: BTreeSet<_> = manifest["tools"]
            .as_table()
            .unwrap()
            .keys()
            .filter_map(|name| name.strip_prefix("http:chrono-"))
            .collect();
        let request: serde_json::Value = serde_json::from_str(include_str!(
            "../../../.chrono-harness/installer/request.json"
        ))
        .unwrap();
        let tools = request["tools"].as_array().unwrap();
        let mut selected = BTreeSet::new();
        for tool in tools {
            let command = tool["command"].as_str().unwrap();
            assert!(
                selected.insert(command.strip_prefix("chrono-").unwrap()),
                "{command}"
            );
        }
        assert_eq!(selected, expected);

        let projection = installed_config().parse::<toml::Table>().unwrap();
        let projected: BTreeSet<_> = projection["tools"]
            .as_table()
            .unwrap()
            .iter()
            .map(|(key, tool)| {
                let command = tool["bin"].as_str().unwrap();
                assert_eq!(key.strip_prefix("http:"), Some(command));
                command.strip_prefix("chrono-").unwrap()
            })
            .collect();
        assert_eq!(projected, expected);
    }

    #[test]
    fn mise_installs_the_selected_tools_before_refreshing_instructions() {
        let original = mise_manifest();
        let selected = true;
        assert!(setup_matches(original, selected));
        assert!(!setup_matches(
            &original.replace(
                "sh .chrono-harness/install-tools.sh",
                "sh .chrono-harness/install-tools.sh --dry-run"
            ),
            selected
        ));
        assert!(!setup_matches(
            &original.replace(
                "[tasks.harness-setup]",
                "[tasks.harness-setup]\ndepends = ['other']"
            ),
            selected
        ));
        let install_only =
            "[tools]\n[tasks.harness-setup]\nrun = ['sh .chrono-harness/install-tools.sh', 'sh .chrono-harness/setup-maintenance.sh']";
        assert!(setup_matches(install_only, false));
        assert!(!setup_matches(install_only, true));
        assert!(!setup_matches(
            &install_only.replace(", 'sh .chrono-harness/setup-maintenance.sh'", ""),
            false
        ));
        assert!(!setup_matches(
            &original.replace("setup-maintenance.sh", "install-tools.sh"),
            selected
        ));
        let reverse = "[tools.'http:chrono-instructions']\n[tasks.harness-setup]\nrun=['mise exec -- chrono-instructions sync-rules --host-root .','sh .chrono-harness/install-tools.sh','sh .chrono-harness/setup-maintenance.sh']";
        assert!(!setup_matches(reverse, true));
        let extra = "[tools]\n[tasks.harness-setup]\nrun = ['sh .chrono-harness/install-tools.sh', 'another-command']";
        assert!(!setup_matches(extra, false));
    }
}
