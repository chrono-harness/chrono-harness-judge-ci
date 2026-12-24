//! Boundary proofs exercise the same executable preparation predicate.
#![allow(unexpected_cfgs)]
#[cfg(verus_keep_ghost)]
#[path = "../../judge-ci/src/verified_consumption.rs"]
mod policy;
#[cfg(not(verus_keep_ghost))]
use chrono_judge_ci::verified_consumption as policy;
#[cfg(verus_keep_ghost)]
#[path = "consumption.rs"]
mod consumption_tests;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
fn profile_admission_and_roles() {
    let absent = policy::consumer_profiles::<u8>(None);
    assert(absent == Err::<&[u8],&str>("missing consumer profiles"));
    let empty = policy::consumer_profiles::<u8>(Some(&[]));
    assert(empty.is_err());
    let profiles = [2u8,3];
    let accepted = policy::consumer_profiles(Some(&profiles));
    assert(accepted matches Ok(rows) && rows@ == seq![2u8,3u8]);
    let roles = policy::startup_roles(Some("gen"),None,Some("cache"));
    assert(roles[0]==Some("gen") && roles[1].is_none() && roles[2]==Some("cache"));
}

fn preparation_resolves_each_method_before_membership(error:&String) {
    let methods = ["one","two"];
    let operations = ["one"];
    let stopped = policy::preparation_consumers(&methods,&operations,
        |s:&str| -> (r:Result<(),String>)
        ensures if s@=="one"@ {r==Ok::<(),String>(())} else {r matches Err(e) && e==*error},
        { if s=="one" {Ok(())} else {Err(error.clone())} });
    assert("one"@ != "two"@) by { reveal_strlit("one"); reveal_strlit("two"); }
    assert(policy::listed(operations@,"one"));
    assert(stopped==Err::<(),String>(*error));
    let missing = policy::preparation_consumers(&methods,&operations,
        |_:&str| -> (r:Result<(),String>) ensures r==Ok::<(),String>(()), {Ok(())});
    assert(!policy::listed(operations@,"two"));
    assert(missing matches Err(e) && e@=="data output consumer is not a preparation operation"@);
}

fn preparation_cannot_replace_an_unmatched_command(original:Vec<String>) {
    let direct=policy::verification_input(None::<&u8>,original,
        |_:&u8| -> Result<(u8,Vec<String>),String> requires false, {Err(String::new())},
        |_:&u8,_:u8,_:&Vec<String>| -> Result<(bool,Vec<String>),String> requires false, {Err(String::new())});
    assert(direct==Ok::<Vec<String>,String>(original));
    let mismatch=policy::verification_input(Some(&1u8),Vec::new(),
        |p:&u8| -> (r:Result<(u8,Vec<String>),String>)
            requires *p==1, ensures r matches Ok((7,args)) && args.len()==1,
            {Ok((7,vec!["other".to_string()]))},
        |_:&u8,_:u8,_:&Vec<String>| -> Result<(bool,Vec<String>),String> requires false, {Err(String::new())});
    assert(mismatch matches Err(e) && e@=="unit preparation invocation mismatch"@);
}

fn preparation_forwards_the_verified_command(ok:bool) {
    let out=policy::verification_input(Some(&1u8),Vec::new(),
        |p:&u8| -> (r:Result<(u8,Vec<String>),String>)
            requires *p==1, ensures r matches Ok((7,args)) && args.len()==0,
            {Ok((7,Vec::new()))},
        |p:&u8,c:u8,args:&Vec<String>| -> (r:Result<(bool,Vec<String>),String>)
            requires *p==1,c==7,args.len()==0,
            ensures r matches Ok((v,a)) && v==ok && a.len()==1 && a@[0]@=="check"@,
            {Ok((ok,vec!["check".to_string()]))});
    assert(if ok {out matches Ok(a) && a.len()==1 && a@[0]@=="check"@}
        else {out matches Err(e) && e@=="unit preparation must invoke its declared verification prerequisite"@});
}

fn no_rows_after_a_profile_refusal(error:&String) {
    let data=[1u8];
    let one:&[u8]=&data;
    let load = |_:&u8| -> (r:Result<(&[u8],u8),String>) ensures r matches Err(e) && e==*error,
        {Err(error.clone())};
    let add = |s:u8,_:&u8,_:&u8| -> (r:Result<u8,String>) ensures r==Ok::<u8,String>(s), {Ok(s)};
    let out = policy::install_profiles(one,7u8,&load,&add);
    if let Ok(v)=out {
        let ghost states=choose|s:Seq<u8>| #[trigger] policy::profile_prefix(one@,&&load,&&add,7u8,s)
            && s.len()==2 && s.last()==v;
        assert(policy::profile_prefix(one@,&&load,&&add,7u8,states));
        assert(states.len()==2);
        assert(policy::profile_step(&one@[0],&&load,&&add,states[0],Ok(states[1])));
        assert(false);
    }
    assert(out matches Err(e) && e==*error);
}
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn delta_stops_on_the_first_decisive_endpoint() {
    let unexpected = || -> Result<bool, &str> { panic!("unexpected endpoint read") };
    assert_eq!(
        policy::chain_selected(false, true, unexpected, unexpected),
        Ok(true)
    );
    assert_eq!(
        policy::chain_selected(true, false, unexpected, unexpected),
        Ok(true)
    );
    assert_eq!(
        policy::chain_selected(true, true, || Err("base"), unexpected),
        Err("base")
    );
    assert_eq!(
        policy::chain_selected(true, true, || Ok(true), unexpected),
        Ok(true)
    );
    assert_eq!(
        policy::chain_selected(true, true, || Ok(false), || Err("candidate")),
        Err("candidate")
    );
    assert_eq!(
        policy::chain_selected::<(), _, _>(true, true, || Ok(false), || Ok(false)),
        Ok(false)
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn startup_commands_share_the_producer_configuration() {
    let produce = ["sh", "run", ".", "a", "produce"].map(String::from);
    let mut install = ["sh", "run", ".", "a", "install", "unit_a"].map(String::from);
    assert!(policy::startup_commands(&produce, &install, "a", "unit_a"));
    assert!(!policy::startup_commands(
        &produce,
        &install[..5],
        "a",
        "unit_a"
    ));
    install[3] = "b".into();
    assert!(!policy::startup_commands(&produce, &install, "a", "unit_a"));
    install[4] = "verify".into();
    assert!(!policy::verification_command(&produce, &install));
    install[3] = "a".into();
    assert!(policy::verification_command(&produce, &install));
}

// Cargo builds this same release obligation as an executable for the publishing workflow.
mod release_observation {
    #[cfg(not(verus_keep_ghost))]
    use vstd::prelude::verus;
    #[cfg(verus_keep_ghost)]
    use vstd::prelude::*;

    verus! {
    pub fn deployed_workflow() -> &'static str {
        include_str!("../../../.github/workflows/release.yml")
    }

    pub fn query_diagnostic() -> (value: &'static str)
        ensures value@ == "E_REQUIREMENTS: invalid relative path"@,
    { "E_REQUIREMENTS: invalid relative path" }

    pub fn judge_diagnostic() -> (value: &'static str)
        ensures value@ == "E_REQUEST:"@,
    { "E_REQUEST:" }

    pub fn accepts(query_exit: i32, query_match: bool, judge_exit: i32, judge_match: bool) -> (accepted: bool)
        ensures accepted == (query_exit == 2 && query_match && judge_exit == 2 && judge_match),
    {
        query_exit == 2 && query_match && judge_exit == 2 && judge_match
    }
    }

    #[cfg(not(verus_keep_ghost))]
    fn matching_lines(mode: &str, pattern: &str, path: &str) -> Result<bool, String> {
        use std::io::Write;
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        let mut found = false;
        let mut out = std::io::stdout().lock();
        for line in bytes.split(|b| *b == 10) {
            if if mode == "-Fx" {
                line == pattern.as_bytes()
            } else {
                line.windows(pattern.len())
                    .any(|part| part == pattern.as_bytes())
            } {
                out.write_all(line)
                    .and_then(|_| out.write_all(b"\n"))
                    .map_err(|e| e.to_string())?;
                found = true;
            }
        }
        Ok(found)
    }

    #[cfg(not(verus_keep_ghost))]
    pub(super) fn evaluate_observations() -> Result<(), String> {
        let arguments: Vec<_> = std::env::args().skip(1).collect();
        if arguments == ["--build"] {
            return release_build::build().map_err(|e| e.to_string());
        }
        observe(&arguments)
    }

    #[cfg(not(verus_keep_ghost))]
    fn observe(arguments: &[String]) -> Result<(), String> {
        let [query_exit, query_error, judge_exit, judge_error] = arguments else {
            return Err(
                "usage: release_observation QUERY_EXIT QUERY_ERROR JUDGE_EXIT JUDGE_ERROR".into(),
            );
        };
        let query_exit = query_exit.parse::<i32>().map_err(|e| e.to_string())?;
        let judge_exit = judge_exit.parse::<i32>().map_err(|e| e.to_string())?;
        let query_match = matching_lines("-F", query_diagnostic(), query_error)?;
        let judge_match = matching_lines("-F", judge_diagnostic(), judge_error)?;
        let admitted = accepts(query_exit, query_match, judge_exit, judge_match);
        if admitted {
            Ok(())
        } else {
            Err(format!("unexpected release observation for {arguments:?}"))
        }
    }

    #[cfg(not(verus_keep_ghost))]
    mod release_build {
        use std::{
            env, fs,
            io::Write,
            path::{Path, PathBuf},
            process::{Command, Stdio},
        };
        type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
        type Run<'a> = dyn FnMut(&mut Command, &[u8]) -> Result<(i32, Vec<u8>, Vec<u8>)> + 'a;
        fn exercise(binary: &Path, temp: &Path, run: &mut Run<'_>) -> Result<()> {
            let mut cmd = Command::new(binary);
            cmd.arg("requirements-v1");
            let (query_code,stdout,stderr)=run(&mut cmd,b"{\"operation\":\"schedule\",\"profile\":\"../escape\",\"candidate\":\"abc\",\"initial\":true}\n")?;
            std::io::stdout().write_all(&stdout)?;
            fs::write(temp.join("query-error"), &stderr)?;
            let mut cmd = Command::new(binary);
            let (code, stdout, stderr) = run(&mut cmd, b"{}\n")?;
            std::io::stdout().write_all(&stdout)?;
            fs::write(temp.join("judge-error"), &stderr)?;

            let path = |file: &str| {
                temp.join(file)
                    .into_os_string()
                    .into_string()
                    .map_err(|_| "release path must be UTF-8")
            };
            super::observe(&[
                query_code.to_string(),
                path("query-error")?,
                code.to_string(),
                path("judge-error")?,
            ])?;
            Ok(())
        }

        pub(super) fn build() -> Result<()> {
            let temp = PathBuf::from(env::var("RUNNER_TEMP")?);
            let root = PathBuf::from(env::var("CARGO_TARGET_DIR")?).join("release");
            let binary = root.join("chrono-judge-ci");
            exercise(&binary, &temp, &mut |cmd, input| {
                let mut child = cmd
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()?;
                let write = child.stdin.take().unwrap().write_all(input);
                let out = child.wait_with_output()?;
                write?;
                Ok((
                    out.status.code().ok_or("child terminated by signal")?,
                    out.stdout,
                    out.stderr,
                ))
            })?;
            let dist = temp.join("dist");
            fs::create_dir(&dist)?;
            let platform = env::var("PLATFORM")?;
            fs::copy(binary, dist.join(format!("chrono-judge-ci-{platform}")))?;

            Ok(())
        }

        #[test]
        fn release_calls_use_the_actual_sample_and_check_outputs() -> Result<()> {
            let root = env::temp_dir().join(format!("judge-ci-release-{}", std::process::id()));
            let temp = root.as_path();
            fs::create_dir(temp)?;
            let binary = Path::new("/release/program");
            let mut calls = 0;
            let mut mock = |cmd: &mut Command, input: &[u8]| -> Result<_> {
                calls += 1;
                assert_eq!(cmd.get_program(), binary);
                match calls {
                    1 => {
                        assert_eq!(cmd.get_args().collect::<Vec<_>>(), ["requirements-v1"]);
                        let request: serde_json::Value = serde_json::from_slice(input)?;
                        assert_eq!(request["operation"], serde_json::json!("schedule"));
                        Ok((
                            2,
                            b"".to_vec(),
                            b"E_REQUIREMENTS: invalid relative path\n".to_vec(),
                        ))
                    }
                    2 => {
                        assert_eq!(cmd.get_args().count(), 0);
                        assert_eq!(input, b"{}\n");
                        Ok((2, b"".to_vec(), b"E_REQUEST: sample\n".to_vec()))
                    }
                    _ => panic!("unexpected release process"),
                }
            };
            exercise(binary, temp, &mut mock)?;
            assert_eq!(calls, 2);
            let mut failed = 0;
            let result = exercise(binary, temp, &mut |_, _| {
                failed += 1;
                Ok((7, Vec::new(), Vec::new()))
            });
            assert!(result.is_err());
            assert_eq!(failed, 2);
            fs::remove_dir_all(temp)?;
            Ok(())
        }
    }
}

#[cfg(all(not(verus_keep_ghost), not(test)))]
fn main() -> Result<(), String> {
    release_observation::evaluate_observations()
}

#[cfg(all(test, not(verus_keep_ghost)))]
#[test]
fn publishing_build_calls_release_observation() {
    let launches = |source: &str| {
        let workflow: serde_yaml::Value = serde_yaml::from_str(source).unwrap();
        workflow["jobs"]["build"]["steps"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|step| step["run"].as_str())
            .flat_map(str::lines)
            .any(|line| line.trim() == "cargo run --quiet --release --locked --manifest-path crates/judge-ci-tests/Cargo.toml --example release_observation -- --build")
    };
    let source = release_observation::deployed_workflow();
    assert!(launches(source));
    assert!(!launches(&source.replace("-- --build", "-- --skip")));
}

verus! {

#[cfg_attr(not(verus_keep_ghost), test)]
fn release_accepts_the_expected_observations_only() {
    let accepted = release_observation::accepts(2, true, 2, true);
    assert(accepted);
    let refused_1 = release_observation::accepts(0, true, 2, true);
    assert(!refused_1);
    let refused_2 = release_observation::accepts(2, false, 2, true);
    assert(!refused_2);
    let refused_3 = release_observation::accepts(2, true, 0, true);
    assert(!refused_3);
    let refused_4 = release_observation::accepts(2, true, 2, false);
    assert(!refused_4);
}


#[cfg_attr(not(verus_keep_ghost), test)]
fn preparation_requires_exact_command_and_prerequisite() {
    proof {
        reveal_strlit("python"); reveal_strlit("bootstrap"); reveal_strlit(".");
        reveal_strlit("profile"); reveal_strlit("projects"); reveal_strlit("verify");
        reveal_strlit("chrono-bootstrap/v1"); reveal_strlit("other"); reveal_strlit("extra");
        assert("verify"@.len() != "other"@.len());
        assert("profile"@.len() != "other"@.len());
        assert("chrono-bootstrap/v1"@.len() != "other"@.len());
        assert("."@.len() != "other"@.len());
        assert("python"@.len() != "other"@.len());
        assert("projects"@.len() != "other"@.len());
    }
    let command = vec!["python", "bootstrap", ".", "profile"];
    let prerequisites = vec!["verify"];
    let accepted = policy::matches_preparation(&command, "python", "bootstrap", "profile",
        "chrono-bootstrap/v1", &prerequisites, "verify", "python", "python", "projects", "projects");
    assert(accepted);
    let missing: Vec<&str> = Vec::new();
    let absent = policy::matches_preparation(&command, "python", "bootstrap", "profile",
        "chrono-bootstrap/v1", &missing, "verify", "python", "python", "projects", "projects");
    assert(!absent);
    let duplicate = vec!["verify", "verify"];
    let duplicated = policy::matches_preparation(&command, "python", "bootstrap", "profile",
        "chrono-bootstrap/v1", &duplicate, "verify", "python", "python", "projects", "projects");
    assert(!duplicated);
    let wrong = policy::matches_preparation(&command, "python", "bootstrap", "profile",
        "chrono-bootstrap/v1", &prerequisites, "other", "python", "python", "projects", "projects");
    assert(!wrong);
    let changed = policy::matches_preparation(&command, "python", "bootstrap", "other",
        "chrono-bootstrap/v1", &prerequisites, "verify", "python", "python", "projects", "projects");
    assert(!changed);
    let schema = policy::matches_preparation(&command, "python", "bootstrap", "profile",
        "other", &prerequisites, "verify", "python", "python", "projects", "projects");
    assert(!schema);
    let root = vec!["python", "bootstrap", "other", "profile"];
    let wrong_root = policy::matches_preparation(&root, "python", "bootstrap", "profile",
        "chrono-bootstrap/v1", &prerequisites, "verify", "python", "python", "projects", "projects");
    assert(!wrong_root);
    let extra = vec!["python", "bootstrap", ".", "profile", "extra"];
    let extra_arg = policy::matches_preparation(&extra, "python", "bootstrap", "profile",
        "chrono-bootstrap/v1", &prerequisites, "verify", "python", "python", "projects", "projects");
    assert(!extra_arg);
    let executor = policy::matches_preparation(&command, "python", "bootstrap", "profile",
        "chrono-bootstrap/v1", &prerequisites, "verify", "other", "python", "projects", "projects");
    assert(!executor);
    let registry = policy::matches_preparation(&command, "python", "bootstrap", "profile",
        "chrono-bootstrap/v1", &prerequisites, "verify", "python", "python", "other", "projects");
    assert(!registry);
}

}
