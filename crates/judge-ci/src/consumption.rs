//! Opted-in internal consumption references. These checks establish consistency,
//! not the engineering judgment that a need or an output is useful.
#[cfg(not(verus_keep_ghost))]
use crate::scheduling_git::Connected;
#[cfg(not(verus_keep_ghost))]
use crate::{codec::json, files::relative_path};
#[cfg(not(verus_keep_ghost))]
use serde::{Deserialize, Serialize};
#[cfg(not(verus_keep_ghost))]
use serde_json::Value;
#[cfg(not(verus_keep_ghost))]
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub schema: String,
    pub shared_startup: Vec<Chain>,
}
#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Chain {
    pub id: String,
    pub units: String,
    pub startup: String,
    pub consumer: String,
    pub producer: String,
    pub caller: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preparation: Option<Preparation>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub data_outputs: BTreeMap<String, DataOutput>,
    pub evidence: Evidence,
}
#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DataOutput {
    pub producer: String,
    pub consumer: String,
}
#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Preparation {
    pub operation: String,
    pub config: String,
    pub verifier: String,
}
#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub test: String,
    pub operation: String,
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary f3f4a6a584bfce1fd054c48dce062f64e7875d68ffd794f18062e801a2834044 Decode optional adoption. Supply index_contract with chain_fields, ordered check_outputs and the ID and evidence projection.
pub fn contract(value: Option<&Value>) -> Result<BTreeMap<String, Chain>, String> {
    let Some(value) = value else {
        return Ok(BTreeMap::new());
    };
    let c: Contract =
        serde_json::from_value(value.clone()).map_err(|e| format!("E_CONSUMPTION_SCHEMA: {e}"))?;
    index_contract(
        &c.schema,
        c.shared_startup,
        |chain| {
            chain_fields(
                [
                    &chain.id,
                    &chain.consumer,
                    &chain.producer,
                    &chain.caller,
                    &chain.evidence.operation,
                ],
                &chain.units,
                &chain.startup,
                chain
                    .preparation
                    .as_ref()
                    .map(|p| (p.operation.as_str(), p.verifier.as_str(), p.config.as_str())),
                relative_path,
            )
        },
        |chain| {
            let outputs = chain
                .data_outputs
                .iter()
                .map(|(path, output)| {
                    (
                        path.as_str(),
                        output.producer.as_str(),
                        output.consumer.as_str(),
                    )
                })
                .collect::<Vec<_>>();
            check_outputs(&outputs, chain.preparation.is_some(), relative_path)
        },
        |chain| {
            (
                chain.id.clone(),
                evidence_id(chain.evidence.test.as_bytes()),
            )
        },
    )
}

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartupDeclarations {
    pub methods: Result<BTreeMap<String, Vec<StartupMethod>>, String>,
    pub plans: Result<BTreeMap<String, Vec<String>>, String>,
    pub owners: Result<BTreeMap<String, Vec<String>>, String>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartupMethod {
    pub owner: String,
    pub tool: String,
    pub argv: Vec<String>,
}

/// Fixed endpoint data. Only paths explicitly referenced by the adopted chain
/// are loaded; unavailable bytes remain unavailable until that chain is checked.
#[cfg(not(verus_keep_ghost))]
pub struct Endpoint {
    pub adoption: Option<Value>,
    pub filemap: Value,
    pub startup: Option<StartupDeclarations>,
    pub config: Value,
    pub config_paths: BTreeSet<String>,
    pub documents: BTreeMap<String, Value>,
    pub unavailable: BTreeMap<String, String>,
}
#[cfg(not(verus_keep_ghost))]
impl Endpoint {
    // verus-boundary 886f57d287bd12547cb743cec90115012ae01b52de3390a42a28337a548a6f4d Borrow the startup option for declared and own its error text.
    fn declarations(&self) -> Result<&StartupDeclarations, String> {
        declared(self.startup.as_ref()).map_err(String::from)
    }

    // verus-boundary 03edb087d61d5c1f9457562c8f807af72aa08af159a1dbc6c46bb26cdad107ad Expose FILEMAP row strings and the native cache to registered_document. Retain the original read error only on a registered cache miss.
    fn document(&self, path: &str) -> Result<&Value, String> {
        let rows = self.filemap["files"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        registered_document(
            rows,
            path,
            |row| row["path"].as_str(),
            || self.documents.get(path),
        )
        .map_err(|issue| match issue {
            DocumentIssue::Unregistered => format!("unregistered input {path}"),
            DocumentIssue::Missing => format!(
                "missing input {path}: {}",
                self.unavailable
                    .get(path)
                    .map(String::as_str)
                    .unwrap_or("unavailable")
            ),
        })
    }
    // verus-boundary 2c0261be2dfe5d613851183abd57dc47ba37b2d2db99db1713ec5414e9ddeb9c Expose endpoint document fields and this consumer's profile slice for profile_paths and both path passes.
    fn paths<'a>(&'a self, c: &'a Chain) -> PathRefs<'a> {
        let check = self
            .documents
            .get(&c.units)
            .and_then(|v| v["collection"]["check_config"].as_str());
        let startup = self.documents.get(&c.startup);
        let profiles = profile_paths(
            &c.consumer,
            |consumer| {
                startup
                    .and_then(|s| s["consumers"][consumer].as_array())
                    .map(Vec::as_slice)
                    .unwrap_or_default()
            },
            Value::as_str,
            |id| startup.and_then(|s| s["profiles"][id]["config"].as_str()),
        );
        PathRefs {
            units: &c.units,
            startup: &c.startup,
            preparation: c.preparation.as_ref().map(|p| p.config.as_str()),
            check,
            profiles,
        }
    }
    // verus-boundary c54ca416aec83a6b17aef91c219f6c1f48bf7653408616d1acb0a383ac7aeb74 Expose operation slices for collect_fields and pass data bindings to referenced_operations.
    fn operations(&self, c: &Chain, paths: &BTreeSet<String>) -> BTreeSet<String> {
        let mut operations = BTreeSet::new();
        let declared = collect_fields(
            paths,
            |path| {
                self.documents
                    .get(path)
                    .and_then(|doc| doc["operations"].as_array())
                    .map(Vec::as_slice)
                    .unwrap_or_default()
            },
            Value::as_str,
        );
        let outputs = c
            .data_outputs
            .values()
            .map(|v| (v.producer.as_str(), v.consumer.as_str()))
            .collect::<Vec<_>>();
        referenced_operations(
            &mut operations,
            &c.producer,
            &c.caller,
            &c.evidence.operation,
            c.preparation
                .as_ref()
                .map(|p| (p.operation.as_str(), p.verifier.as_str())),
            &outputs,
            &declared,
        );
        operations
    }
    // verus-boundary 997eaae0871701cd8cd4aed994b547f65cd1a0763bbf0a003fa88ec088db06e4 Borrow the endpoint's method table first. Supply impact with the expanded operations and every method owner via collect_fields.
    fn affected(
        &self,
        c: &Chain,
        paths: &BTreeSet<String>,
        nodes: &BTreeSet<String>,
    ) -> Result<bool, String> {
        let methods = self
            .declarations()?
            .methods
            .as_ref()
            .map_err(Clone::clone)?;
        let mut inputs = self.config_paths.clone();
        Ok(impact(
            &mut inputs,
            &self.paths(c),
            paths,
            nodes,
            &c.evidence.test,
            |expanded| {
                let operations = self.operations(c, expanded);
                collect_fields(
                    &operations,
                    |id| methods.get(id).map(Vec::as_slice).unwrap_or_default(),
                    |method| &method.owner,
                )
            },
        ))
    }
}

#[cfg(not(verus_keep_ghost))]
#[derive(Default, Debug, Serialize)]
pub struct Checked {
    pub checked: BTreeSet<String>,
    pub historical: BTreeSet<String>,
    pub required_tests: BTreeSet<String>,
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary fcbc0d9ed626ab718726748d41efc4e06b4e6740a05d465a605f22b9b8ec4435 Decode endpoint contracts. Expose same-key lookups, structural equality and current evidence for delta_rows, chain_selected and check_chains. Format the first error.
pub fn validate_delta(
    old: Option<&Endpoint>,
    new: &Endpoint,
    changed: &BTreeSet<String>,
    affected: &BTreeSet<String>,
) -> Result<Checked, String> {
    let before = old
        .map(|s| contract(s.adoption.as_ref()))
        .transpose()?
        .unwrap_or_default();
    let after = contract(new.adoption.as_ref())?;
    let mut result = Checked::default();
    let rows = delta_rows(&before, &after, |before, after, id| {
        let a = before.get(id);
        let b = after.get(id);
        (a, b.map(|c| (c, &c.evidence.test)), a == b)
    });
    check_chains(
        &rows,
        |(_, a, b, same)| {
            chain_selected(
                old.is_some(),
                same,
                || {
                    a.zip(old)
                        .map(|(c, s)| s.affected(c, changed, affected))
                        .transpose()
                        .map(|v| v.unwrap_or(false))
                },
                || {
                    b.map(|(c, _)| new.affected(c, changed, affected))
                        .transpose()
                        .map(|v| v.unwrap_or(false))
                },
            )
        },
        |c| validate_chain(new, c),
        &mut result.checked,
        &mut result.historical,
        &mut result.required_tests,
    )
    .map_err(|(id, reason)| match reason {
        ChainIssue::Lookup(error) => error,
        ChainIssue::Retired => format!(
            "E_CONSUMPTION_RETIRED: {id}: adopted chain removed; retirement is not certified"
        ),
        ChainIssue::Rejected(e) => format!("E_CONSUMPTION: {id}: {e}"),
    })?;
    Ok(result)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 8bce3f27aea6ddcceae3415fda5e7742d6cf6a79be9e2b351f827d1066016f55 Expose the JSON string option to required_text and own its diagnostic.
fn nonempty(v: &Value) -> Result<&str, String> {
    required_text(v.as_str()).map_err(String::from)
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary b61dad1b4e152cd76492c66124f4e56e95346a00dc5b13d7c2180ba71c990b28 Decode the native JSON argument array and propagate element errors.
fn argv(v: &Value) -> Result<Vec<String>, String> {
    serde_json::from_value(v.clone()).map_err(|e| format!("argv: {e}"))
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary a0db6eb7e182dd164721bdd754801b83fc8c53cf7089fbc0340517c2d3603616 Read startup JSON and project operations for preparation_consumers, commands for verification_input and roles for startup_roles. Feed install_profiles the profile loader and record_install adapter with declared claims.
fn validate_chain(s: &Endpoint, c: &Chain) -> Result<(), String> {
    let units = s.document(&c.units)?;
    let startup = s.document(&c.startup)?;
    let shared = &units["job_gating"]["startup"];
    let consumer = &shared["consumers"][&c.consumer];
    let directory = &startup["directory"];
    let expected = &shared["directory"];
    let unit = startup_unit(
        startup_schema(
            units["schema"].as_str(),
            shared["schema"].as_str(),
            startup["schema"].as_str(),
        ),
        consumer["need"].as_str(),
        consumer["output_use"].as_str(),
        directory.as_str(),
        expected.as_str(),
        || directory == expected,
        c.consumer.strip_prefix("unit_"),
        |name| units["units"][name].is_object(),
    )?;
    let declarations = s.declarations()?;
    let methods = declarations.methods.as_ref().map_err(Clone::clone)?;
    let method = |id: &str| -> Result<&StartupMethod, String> {
        sole_method(methods.get(id).map(Vec::as_slice))
            .ok_or_else(|| format!("missing/ambiguous operation {id}"))
    };
    let tools = s.config["tools"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|tool| (tool["id"].as_str(), tool))
        .collect::<Vec<_>>();
    let command = |id: &str| -> Result<Vec<String>, String> {
        let m = method(id)?;
        let tool = startup_tool(&tools, &m.tool, true)
            .ok_or_else(|| format!("missing/ambiguous caller tool {}", m.tool))?;
        let mut cmd = vec![nonempty(&tool["program"])?.into()];
        cmd.extend(m.argv.iter().cloned());
        Ok(cmd)
    };
    let produce = command(&c.producer)?;
    let install = command(&c.caller)?;
    if !exact_args(
        &produce,
        &argv(&units["job_gating"]["detector"]["bootstrap"])?,
    ) || !exact_args(&install, &argv(&consumer["install"])?)
    {
        return Err("producer/caller invocation mismatch".into());
    }
    if !startup_commands(&produce, &install, &c.startup, &c.consumer) {
        return Err("producer/caller not bound to startup/consumer".into());
    }
    let profiles = consumer_profiles(
        startup["consumers"][&c.consumer]
            .as_array()
            .map(Vec::as_slice),
    )?;
    let check_path = nonempty(&units["collection"]["check_config"])?;
    let check = s.document(check_path)?;
    let verify = verification_input(
        c.preparation.as_ref(),
        argv(&units["units"][unit]["bootstrap"])?,
        |p| {
            let config = s.document(&p.config)?;
            let preparation_ops = config["operations"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>();
            let consumers = c
                .data_outputs
                .values()
                .map(|output| output.consumer.as_str())
                .collect::<Vec<_>>();
            preparation_consumers(&consumers, &preparation_ops, |id| method(id).map(|_| ()))?;
            let entrypoint = nonempty(&config["entrypoint"]["tool"])?;
            let tool = startup_tool(&tools, entrypoint, true)
                .ok_or("missing/ambiguous preparation tool")?;
            Ok(((config, tool), command(&p.operation)?))
        },
        |p, (config, tool), verify| {
            let prerequisites = argv(&config["prerequisites"])?;
            let verification = command(&p.verifier)?;
            let matched = matches_preparation(
                &verify.iter().map(String::as_str).collect(),
                nonempty(&tool["program"])?,
                nonempty(&config["entrypoint"]["script"])?,
                &p.config,
                nonempty(&config["schema"])?,
                &prerequisites.iter().map(String::as_str).collect(),
                &p.verifier,
                nonempty(&config["tools"][&method(&p.verifier)?.tool])?,
                verification.first().ok_or("missing verification program")?,
                nonempty(&config["projects"])?,
                nonempty(&s.config["registries"]["projects"])?,
            );
            Ok((matched, verification))
        },
    )?;
    let declared = profiles
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    if !verification_profile(&produce, &verify, &declared, |id| {
        startup["profiles"][id]["build"].as_bool()
    }) {
        return Err("unit startup invocation/profile mismatch".into());
    }
    let roles = startup_roles(
        units["collection"]["generator"].as_str(),
        check["judge"]["program"].as_str(),
        units["persistent_cache"]["program"].as_str(),
    );
    let tool_paths = tools
        .iter()
        .filter_map(|(_, tool)| tool["program"].as_str())
        .collect::<Vec<_>>();
    let (installed, _, data_outputs) = install_profiles(
        profiles,
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new()),
        |profile| {
            let name = nonempty(profile)?;
            let path = nonempty(&startup["profiles"][name]["config"])?;
            let config = s.document(path)?;
            let (producers, install) = profile_installations(
                config["schema"].as_str(),
                config["operations"].as_array().map(Vec::as_slice),
                config["install"].as_array().map(Vec::as_slice),
                |operation| {
                    let id = nonempty(operation)?;
                    method(id)?;
                    Ok(id)
                },
            )?;
            let mut claims = Vec::with_capacity(producers.len());
            for &id in &producers {
                let outputs = &s.filemap["execution_scheduling"]["claims"][id]["outputs"];
                claims.push(
                    outputs
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(str::as_bytes)
                        .collect::<Vec<_>>(),
                );
            }
            Ok((install, (producers, claims)))
        },
        |(mut installed, mut sources, mut data_outputs), (producers, claims), output| {
            let source = nonempty(&output["source"])?;
            let destination = nonempty(&output["destination"])?;
            relative_path(source)?;
            relative_path(destination)?;
            record_install(
                &mut installed,
                &mut sources,
                &mut data_outputs,
                source,
                destination,
                c.data_outputs
                    .get(destination)
                    .map(|data| data.producer.as_str()),
                producers,
                claims,
                s.config["runner"]["path"].as_str(),
                &roles,
                &tool_paths,
            )
            .map_err(|error| match error {
                InstallIssue::Duplicate => "ambiguous installed output".to_owned(),
                InstallIssue::Producer => {
                    format!("data output {destination} lacks its declared producer operation")
                }
                InstallIssue::Claim => format!("output {source} lacks one declared producer claim"),
                InstallIssue::Unregistered => {
                    format!("output {destination} is not a current registered tool")
                }
            })?;
            Ok((installed, sources, data_outputs))
        },
    )?;
    if !same_names(
        &data_outputs.iter().copied().collect::<Vec<_>>(),
        &c.data_outputs
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    ) {
        return Err("declared data output is not installed".into());
    }
    let runner = nonempty(&s.config["runner"]["path"])?;
    require_installed(&installed, &roles).map_err(|issue| match issue {
        None => "expected nonempty string".to_owned(),
        Some(path) => format!("missing installed current tool {path}"),
    })?;
    let participant = nonempty(&s.config["canonical_check"]["participation"]["tool"])?;
    let tool =
        startup_tool(&tools, participant, false).ok_or("missing canonical participation tool")?;
    require_installed(&installed, &[tool["program"].as_str()]).map_err(|issue| match issue {
        None => "expected nonempty string",
        Some(_) => "missing installed canonical participation tool",
    })?;
    if !canonical_runner(
        installed.contains(&runner),
        matching_path(units["collection"]["runner"].as_str(), runner),
        runner,
        || argv(&s.config["canonical_check"]["argv"]),
    )? {
        return Err("installed runner/current canonical check mismatch".into());
    }
    if !matching_path(s.config["canonical_check"]["profile"].as_str(), check_path) {
        return Err("current check profile mismatch".into());
    }
    let tests: Vec<_> = check["policy"]["units"][unit]["tests"]
        .as_array()
        .into_iter()
        .flatten()
        .map(Value::as_str)
        .collect();
    current_unit_tests(&tests, |test| {
        declarations
            .plans
            .as_ref()
            .map_err(Clone::clone)
            .map(|plans| plans.contains_key(test))
    })
    .map_err(|issue| match issue {
        TestIssue::Missing => "missing current unit check".to_owned(),
        TestIssue::Name => "expected nonempty string".to_owned(),
        TestIssue::Lookup(error) => error,
        TestIssue::Dangling(test) => format!("dangling check test {test}"),
    })?;
    let evidence = method(&c.evidence.operation)?;
    let bindings = declarations.owners.as_ref().map_err(Clone::clone)?;
    if !evidence_binding(
        sole_owner(
            bindings.get(&c.evidence.test).map(Vec::as_slice),
            &evidence.owner,
        ),
        || {
            declarations
                .plans
                .as_ref()
                .map_err(Clone::clone)
                .map(|plans| {
                    let operations = plans
                        .get(&c.evidence.test)
                        .into_iter()
                        .flatten()
                        .map(String::as_str)
                        .collect::<Vec<_>>();
                    has_name(&operations, &c.evidence.operation)
                })
        },
        s.filemap["execution_scheduling"]["claims"][&c.evidence.operation]["outputs"].is_array(),
    )? {
        return Err(
            "missing/misbound required consumption evidence operation/plan/output declaration"
                .into(),
        );
    }
    Ok(())
}

/// Documents at a fixed commit. The configured Git reader retains its observed processes.
#[cfg(not(verus_keep_ghost))]
pub trait ScopedDocuments {
    fn read_json(&self, commit: &str, path: &str) -> Result<Value, String>;
    fn contains(&self, commit: &str, path: &str) -> Result<bool, String>;
    fn configuration(&self, commit: &str, path: &str) -> Result<(String, Value), String>;
}

#[cfg(not(verus_keep_ghost))]
impl<I: std::io::Write, O: std::io::Read, C> ScopedDocuments for (&Connected<I, O, C>, &Path) {
    // verus-boundary c50c2f6f0fe103bee3cf04d6b8d8c0d83555df7300c7ff8e4696ec02c0a32f7b Read and decode a document from the fixed Git commit.
    fn read_json(&self, commit: &str, path: &str) -> Result<Value, String> {
        json(&self.0.blob(self.1, commit, path)?)
    }

    // verus-boundary acb1b821171140ac707d26c1002e12393ad5af34a5c93c7ac9f34fe9092ea00e Query path membership from the Git reader's native tree map.
    fn contains(&self, commit: &str, path: &str) -> Result<bool, String> {
        Ok(self.0.tree(self.1, commit)?.contains_key(path))
    }

    // verus-boundary ad27522d07b911022ae6526b25b95c81fa14ec655f3cc2d3b82153141f27555d Read the effective registration document and its path at a fixed Git endpoint.
    fn configuration(&self, commit: &str, path: &str) -> Result<(String, Value), String> {
        let mut snapshot = self.0.registry_snapshot(self.1, commit, path)?;
        let config = snapshot
            .values
            .remove(&snapshot.effective_path)
            .ok_or("missing effective config")?;
        Ok((snapshot.effective_path, config))
    }
}

/// The scoped adapter delegates admission and evidence obligations to this owner.
/// Both endpoints are immutable candidate-readable data; no old executable runs.
#[cfg(not(verus_keep_ghost))]
// verus-boundary ec958f9b5d50cbaedcec55701fda9747039b008bb450b4a0652791f2bf3cef3d Bind fixed reads and configuration to open_scope, configuration_paths and cache_pass. Supply chain_paths with the admitted declarations and pass both observations to validate_delta.
pub fn check_scoped<'a>(
    source: &impl ScopedDocuments,
    base: Option<&str>,
    candidate: &str,
    declarations: impl Fn(&str) -> Option<(&'a Value, Option<&'a StartupDeclarations>)>,
    config: Option<&str>,
    profile: &str,
    changed: &BTreeSet<String>,
    affected: &BTreeSet<String>,
) -> Result<Checked, String> {
    let load = |oid: &str| -> Result<Endpoint, String> {
        let read = |p: &str| -> Result<Value, String> {
            relative_path(p)?;
            source.read_json(oid, p)
        };
        let check = endpoint_profile(read(profile), oid, base, || source.contains(oid, profile))?
            .unwrap_or(Value::Null);
        let adoption = check["policy"].get("causal_consumption");
        let ((filemap, startup), chains) = open_scope(
            adoption.is_some(),
            check["schema"].as_str(),
            || declarations(oid),
            || contract(adoption),
        )
        .map_err(|issue| match issue {
            ScopeIssue::Schema => "E_CONSUMPTION_SCHEMA: scoped v3 profile required".to_owned(),
            ScopeIssue::Declarations => format!("missing scoped declarations at {oid}"),
            ScopeIssue::Contract(e) => e,
        })?;
        let mut s = Endpoint {
            adoption: adoption.cloned(),
            filemap: filemap.clone(),
            startup: startup.cloned(),
            config: Value::Null,
            config_paths: BTreeSet::new(),
            documents: BTreeMap::new(),
            unavailable: BTreeMap::new(),
        };
        let Some((cfg, (effective, config))) =
            adopted_configuration(chains.len(), config, |path| source.configuration(oid, path))?
        else {
            return Ok(s);
        };
        s.config = config;
        s.config_paths = configuration_paths(cfg, effective, profile);
        let declarations = chains.values().collect::<Vec<_>>();
        let mut initial = BTreeSet::new();
        chain_paths(&mut initial, &declarations, |c| PathRefs {
            units: &c.units,
            startup: &c.startup,
            preparation: None,
            check: None,
            profiles: Vec::new(),
        });
        Ok(load_documents(
            s,
            initial,
            |mut endpoint, paths| {
                cache_pass(
                    &mut endpoint.documents,
                    &mut endpoint.unavailable,
                    &paths,
                    |p| read(p),
                );
                endpoint
            },
            |endpoint| {
                let mut referenced = endpoint.config_paths.clone();
                chain_paths(&mut referenced, &declarations, |c| endpoint.paths(c));
                referenced
            },
        ))
    };
    let (old, new) = load_endpoints(base, candidate, load)?;
    validate_delta(old.as_ref(), &new, changed, affected)
}

#[cfg(verus_keep_ghost)]
use super::ordered_rows::{fold_rows, row_result};
#[cfg(verus_keep_ghost)]
use super::verified_text::{artifact_match, artifact_matches, equal_text};
#[cfg(not(verus_keep_ghost))]
use crate::verified_collection::ordered_rows::fold_rows;
#[cfg(not(verus_keep_ghost))]
use crate::verified_collection::verified_text::{artifact_matches, equal_text};
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::iter::IteratorSpec;
#[cfg(verus_keep_ghost)]
use vstd::string::StringSliceAdditionalSpecFns;
verus! {
type Names=std::collections::BTreeSet<String>;

type Index<T> = std::collections::BTreeMap<String,T>;

fn declared<T>(startup:Option<&T>) -> (out:Result<&T,&'static str>)
    ensures out == match startup {
        Some(d)=>Ok(d), None=>Err("missing startup execution declarations"),
    },
{
    match startup { Some(d)=>Ok(d), None=>Err("missing startup execution declarations") }
}

fn required_text(value:Option<&str>) -> (out:Result<&str,&'static str>)
    ensures out == match value {
        Some(s) if s@ != ""@ => Ok(s), _=>Err("expected nonempty string"),
    },
{
    match value { Some(s) if s != "" => Ok(s), _=>Err("expected nonempty string") }
}

#[verifier::prophetic]
spec fn profile_path<'a,T,N:Fn(&'a T)->Option<&'a str>,F:Fn(&'a str)->Option<&'a str>>(
    row:&'a T,name:N,config:F,path:Option<&'a str>) -> bool {
    (name.ensures((row,),None) && path == None) ||
        exists|id:&'a str| name.ensures((row,),Some(id)) && config.ensures((id,),path)
}

/// Resolve only this consumer's profile IDs. A missing or malformed field
/// leaves a hole at its own position and cannot displace a later reference.
fn profile_paths<'a,T:'a,C:FnOnce(&str)->&'a [T],N:Fn(&'a T)->Option<&'a str>,
    F:Fn(&'a str)->Option<&'a str>>(consumer:&'a str,profiles:C,name:N,config:F)
    -> (out:Vec<Option<&'a str>>)
    requires profiles.requires((consumer,)), forall|row:&'a T| name.requires((row,)),
        forall|id:&'a str| config.requires((id,)),
    ensures exists|rows:&'a [T]| #[trigger] profiles.ensures((consumer,),rows) && out.len()==rows.len() &&
        forall|i:int| 0 <= i < rows.len() ==> profile_path(&rows@[i],name,config,out@[i]),
{
    let rows=profiles(consumer);
    assert(profiles.ensures((consumer,),rows));
    let mut out=Vec::with_capacity(rows.len());
    for i in 0..rows.len()
        invariant profiles.ensures((consumer,),rows),out.len()==i,
            forall|row:&'a T| name.requires((row,)),
            forall|id:&'a str| config.requires((id,)),
            forall|j:int| 0 <= j < i ==> profile_path(&rows@[j],name,config,out@[j]),
    {
        let path=match name(&rows[i]) {
            Some(id)=>config(id),
            None=>None,
        };
        assert(profile_path(&rows@[i as int],name,config,path));
        out.push(path);
    }
    out
}

#[verifier::prophetic]
spec fn bucket<'a,T:'a,R,L:Fn(&String)->&'a [T],P:Fn(&'a T)->R>(
    key:&String,lookup:L,field:P,values:Seq<R>)->bool {
    exists|rows:&'a [T]| #[trigger] lookup.ensures((key,),rows) && values.len()==rows.len() &&
        forall|i:int| 0 <= i < rows.len() ==> field.ensures((&rows@[i],),values[i])
}

spec fn concatenated<R>(groups:Seq<Seq<R>>)->Seq<R>
    decreases groups.len(),
{
    if groups.len()==0 {Seq::empty()}
    else {concatenated(groups.drop_last()) + groups.last()}
}

/// Include every field of every bucket, in key order. A missing bucket is
/// exposed as an empty slice by the document or method adapter.
fn collect_fields<'a,T:'a,R,L:Fn(&String)->&'a [T],P:Fn(&'a T)->R>(
    keys:&Names,lookup:L,field:P)->(out:Vec<R>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::std_specs::btree::btree_set_inv(keys),
        forall|key:&String| lookup.requires((key,)),forall|row:&'a T| field.requires((row,)),
    ensures exists|order:Seq<&String>,groups:Seq<Seq<R>>|
        order.unref().to_set()==keys@ && #[trigger] vstd::std_specs::btree::increasing_seq(order)
        && order.len()==keys.len() && groups.len()==order.len() && out@ == #[trigger] concatenated(groups)
        && forall|i:int| 0 <= i < order.len() ==> bucket(order[i],lookup,field,groups[i]),
{
    let mut out=Vec::new();
    let mut iter=keys.iter();
    let ghost order=iter.remaining();
    let ghost mut groups:Seq<Seq<R>>=Seq::empty();
    let mut i=0;
    while i < keys.len()
        invariant order.unref().to_set()==keys@,vstd::std_specs::btree::increasing_seq(order),
            i <= order.len()==keys.len(),groups.len()==i,iter.remaining()==order.skip(i as int),
            forall|key:&String| lookup.requires((key,)),forall|row:&'a T| field.requires((row,)),
            out@ == concatenated(groups),
            forall|k:int| 0 <= k < i ==> bucket(order[k],lookup,field,groups[k]),
        decreases keys.len()-i,
    {
        let key=iter.next().unwrap();
        assert(key==order[i as int]);
        let rows=lookup(key);
        assert(lookup.ensures((key,),rows));
        let ghost prior=out@;
        let ghost mut values:Seq<R>=Seq::empty();
        for j in 0..rows.len()
            invariant forall|row:&'a T| field.requires((row,)),
                values.len()==j,out@==prior+values,
                forall|k:int| 0 <= k < j ==> field.ensures((&rows@[k],),values[k]),
        {
            let value=field(&rows[j]);
            out.push(value);
            proof {
                values=values.push(value);
                assert(out@ =~= prior+values);
            }
        }
        proof {
            assert(bucket(key,lookup,field,values));
            let previous=groups;
            groups=groups.push(values);
            assert(groups.drop_last() =~= previous);
            assert(groups.last()==values);
        }
        i+=1;
        assert(iter.remaining() =~= order.skip(i as int));
    }
    out
}

struct PathRefs<'a> {
    units:&'a str,
    startup:&'a str,
    preparation:Option<&'a str>,
    check:Option<&'a str>,
    profiles:Vec<Option<&'a str>>,
}

spec fn refers_to(row:&PathRefs,n:Seq<char>)->bool {
    n == row.units@ || n == row.startup@ ||
    (row.preparation matches Some(p) && n == p@) || (row.check matches Some(p) && n == p@) ||
    includes_name(row.profiles@,n)
}

spec fn gathered(rows:Seq<PathRefs>,initial:Set<Seq<char>>,n:Seq<char>)->bool
    decreases rows.len(),
{
    if rows.len()==0 {initial.contains(n)}
    else {gathered(rows.drop_last(),initial,n) || refers_to(&rows.last(),n)}
}

spec fn path_union(rows:Seq<PathRefs>,initial:Set<Seq<char>>,paths:Set<Seq<char>>)->bool {
    forall|n:Seq<char>| #[trigger] paths.contains(n) <==> gathered(rows,initial,n)
}

/// Both passes must include the paths of every declaration. Overlapping
/// references cause just one lookup in the ordered endpoint cache.
fn chain_paths<'a,T,F:Fn(&'a T)->PathRefs<'a>>(paths:&mut Names,chains:&[&'a T],project:F)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(paths)),
        forall|i:int| 0 <= i < chains.len() ==> project.requires((chains@[i],)),
    ensures vstd::std_specs::btree::btree_set_inv(final(paths)),
        exists|rows:Seq<PathRefs<'a>>| rows.len() == chains.len() &&
            #[trigger] path_union(rows,old(paths).deep_view(),final(paths).deep_view()) &&
            forall|i:int| 0 <= i < rows.len() ==> project.ensures((chains@[i],),rows[i]),
{
    let ghost mut rows:Seq<PathRefs<'a>>=Seq::empty();
    for i in 0..chains.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(paths),
            forall|k:int| 0 <= k < chains.len() ==> project.requires((chains@[k],)),
            rows.len() == i,
            forall|j:int| 0 <= j < i ==> project.ensures((chains@[j],),rows[j]),
            path_union(rows,old(paths).deep_view(),paths.deep_view()),
    {
        let next=project(chains[i]);
        referenced_paths(paths,&next);
        proof {
            let earlier=rows;
            rows=rows.push(next);
            assert(rows.last()==next);
            assert(rows.drop_last() =~= earlier);
            assert(path_union(rows,old(paths).deep_view(),paths.deep_view()));
        }
    }
}

spec fn has_key<T>(entries:&Index<T>,name:&String) -> bool {
    exists|key:String| #[trigger] entries@.contains_key(key) && key@ == name@
}

#[verifier::prophetic]
spec fn host_field<'a,F:Fn(&'a str)->Result<(),String>>(
    path:&'a str,relative:F,diagnostic:&str,out:Result<(),String>)->bool {
    (out matches Err(e) && relative.ensures((path,),Err(e))) ||
    ((exists|v:()| relative.ensures((path,),Ok(v))) &&
        if artifact_match(b".chrono-harness/"@,path.spec_bytes(),true) {out == Ok(())}
        else {out matches Err(e) && e@ == diagnostic@})
}

fn host_path<'a,F:Fn(&'a str)->Result<(),String>>(
    path:&'a str,relative:&F,diagnostic:&str)->(out:Result<(),String>)
    requires relative.requires((path,)),
    ensures host_field(path,*relative,diagnostic,out),
{
    let _checked=relative(path)?;
    assert(relative.ensures((path,),Ok(_checked)));
    if !artifact_matches(b".chrono-harness/",path.as_bytes(),true) {
        return Err(diagnostic.to_string());
    }
    Ok(())
}

/// Identity precedes both paths. An optional preparation can fail only
/// after the unit and startup paths have passed in that order.
fn chain_fields<'a,F:Fn(&'a str)->Result<(),String>>(
    identities:[&str;5],units:&'a str,startup:&'a str,
    preparation:Option<(&str,&str,&'a str)>,relative:F)->(out:Result<(),String>)
    requires relative.requires((units,)), relative.requires((startup,)),
        preparation matches Some((_,_,p)) ==> relative.requires((p,)),
    ensures if listed(identities@,"") {
        out matches Err(e) && e@ == "E_CONSUMPTION_SCHEMA: empty identity"@
    } else {
        (out is Err && host_field(units,relative,"E_CONSUMPTION_SCHEMA: host path required",out)) ||
        (host_field(units,relative,"E_CONSUMPTION_SCHEMA: host path required",Ok(())) && (
            (out is Err && host_field(startup,relative,"E_CONSUMPTION_SCHEMA: host path required",out)) ||
            (host_field(startup,relative,"E_CONSUMPTION_SCHEMA: host path required",Ok(())) &&
                match preparation {
                    None=>out == Ok(()),
                    Some((op,verifier,path))=>if op@ == ""@ || verifier@ == ""@ {
                        out matches Err(e) && e@ == "E_CONSUMPTION_SCHEMA: empty preparation operation"@
                    } else {host_field(path,relative,"E_CONSUMPTION_SCHEMA: host preparation path required",out)},
                })
        ))
    },
{
    if has_name(&identities,"") {
        return Err("E_CONSUMPTION_SCHEMA: empty identity".to_string());
    }
    host_path(units,&relative,"E_CONSUMPTION_SCHEMA: host path required")?;
    host_path(startup,&relative,"E_CONSUMPTION_SCHEMA: host path required")?;
    if let Some((op,verifier,path))=preparation {
        if op == "" || verifier == "" {
            return Err("E_CONSUMPTION_SCHEMA: empty preparation operation".to_string());
        }
        host_path(path,&relative,"E_CONSUMPTION_SCHEMA: host preparation path required")?;
    }
    Ok(())
}

/// Schema errors on this row precede a duplicate ID. The caller discards
/// the entire index on failure.
fn register_chain<T>(entries:&mut Index<T>,id:String,chain:T,evidence:bool)
    -> (result:Result<(),&'static str>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(old(entries)),
    ensures vstd::std_specs::btree::btree_map_inv(final(entries)),
        if !evidence {
            result == Err("E_CONSUMPTION_SCHEMA: evidence test identity") && final(entries)@ == old(entries)@
        } else if has_key(old(entries),&id) {
            result == Err("E_CONSUMPTION_SCHEMA: duplicate chain")
        } else { result == Ok(()) && final(entries)@ == old(entries)@.insert(id,chain) },
{
    if !evidence {return Err("E_CONSUMPTION_SCHEMA: evidence test identity");}
    if entries.insert(id,chain).is_some() {return Err("E_CONSUMPTION_SCHEMA: duplicate chain");}
    Ok(())
}

spec fn indexed<T>(rows:Seq<T>,ids:Seq<String>)->Map<String,T>
    recommends ids.len() <= rows.len(),
    decreases ids.len(),
{
    if ids.len()==0 { Map::empty() }
    else {indexed(rows,ids.drop_last()).insert(ids.last(),rows[ids.len()-1])}
}

#[verifier::prophetic]
spec fn admitted<T,F:Fn(&T)->Result<(),String>,O:Fn(&T)->Result<(),String>,E:Fn(&T)->(String,bool)>(
    rows:Seq<T>,ids:Seq<String>,fields:F,outputs:O,identity:E)->bool {
    ids.len() <= rows.len() && forall|i:int| 0 <= i < ids.len() ==>
        fields.ensures((&rows[i],),Ok(())) && outputs.ensures((&rows[i],),Ok(())) &&
        identity.ensures((&rows[i],),(ids[i],true)) &&
        forall|j:int| 0 <= j < i ==> (#[trigger] ids[j])@ != ids[i]@
}

#[verifier::prophetic]
spec fn rejected<T,F:Fn(&T)->Result<(),String>,O:Fn(&T)->Result<(),String>,E:Fn(&T)->(String,bool)>(
    row:&T,prior:Map<String,T>,fields:F,outputs:O,identity:E,error:String)->bool {
    fields.ensures((row,),Err(error)) || (fields.ensures((row,),Ok(())) && (
        outputs.ensures((row,),Err(error)) || (outputs.ensures((row,),Ok(())) &&
            exists|id:String,valid:bool| identity.ensures((row,),(id,valid)) &&
                if !valid {error@ == "E_CONSUMPTION_SCHEMA: evidence test identity"@}
                else {error@ == "E_CONSUMPTION_SCHEMA: duplicate chain"@ &&
                    exists|k:String| prior.contains_key(k) && k@==id@})))
}

/// A malformed header prevents any admission. Validate fields, bindings and
/// evidence before inserting each row. Never return a partially valid index.
fn index_contract<T,F:Fn(&T)->Result<(),String>,O:Fn(&T)->Result<(),String>,E:Fn(&T)->(String,bool)>(
    schema:&str,chains:Vec<T>,fields:F,outputs:O,identity:E)->(out:Result<Index<T>,String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        forall|row:&T| fields.requires((row,)) && outputs.requires((row,)) && identity.requires((row,)),
    ensures if schema@ != "chrono-internal-causal-consumption/v1"@ || chains.len()==0 {
        out matches Err(e) && e@ == "E_CONSUMPTION_SCHEMA: unsupported or empty contract"@
    } else {
        exists|ids:Seq<String>| #[trigger] admitted(chains@,ids,fields,outputs,identity) && match out {
            Ok(entries)=>ids.len()==chains.len() && entries@==indexed(chains@,ids),
            Err(e)=>ids.len()<chains.len() &&
                rejected(&chains@[ids.len() as int],indexed(chains@,ids),fields,outputs,identity,e),
        }
    },
{
    if !contract_header(schema,chains.len()) {
        return Err("E_CONSUMPTION_SCHEMA: unsupported or empty contract".to_string());
    }
    let mut entries=Index::new();
    let count=chains.len();
    let mut iter=chains.into_iter();
    let ghost mut ids:Seq<String>=Seq::empty();
    assert(admitted(chains@,ids,fields,outputs,identity));
    for _index in 0..count
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(&entries),
            schema@ == "chrono-internal-causal-consumption/v1"@,0 < count==chains.len(),
            forall|row:&T| fields.requires((row,)) && outputs.requires((row,)) && identity.requires((row,)),
            iter.remaining()==chains@.skip(_index as int),ids.len()==_index,
            admitted(chains@,ids,fields,outputs,identity),entries@==indexed(chains@,ids),
            forall|j:int| 0 <= j < _index ==> entries@.contains_key(#[trigger] ids[j]),
    {
        let row=iter.next().unwrap();
        assert(row==chains@[_index as int]);
        fields(&row)?;
        outputs(&row)?;
        let (id,valid)=identity(&row);
        let ghost prior=entries;
        if let Err(reason)=register_chain(&mut entries,id,row,valid) {
            return Err(reason.to_string());
        }
        proof {
            assert(!has_key(&prior,&id));
            assert forall|j:int| 0 <= j < _index implies (#[trigger] ids[j])@ != id@ by {
                assert(prior@.contains_key(ids[j]));
            }
            let previous=ids;
            ids=ids.push(id);
            assert(ids.drop_last() =~= previous);
            assert(ids.last()==id);
            assert(admitted(chains@,ids,fields,outputs,identity));
            assert(iter.remaining() =~= chains@.skip(_index+1));
        }
    }
    Ok(entries)
}

/// An unadopted endpoint has no registration lookup. For an adopted endpoint
/// return the requested path together with the actual resolver result.
fn adopted_configuration<'a,T,F:FnOnce(&'a str)->Result<T,String>>(
    count:usize,config:Option<&'a str>,resolve:F)
    -> (out:Result<Option<(&'a str,T)>,String>)
    requires count > 0 ==> (config matches Some(p) ==> resolve.requires((p,))),
    ensures if count == 0 {out == Ok(None)} else {
        match config {
            None => out matches Err(e) && e@ == "E_CONSUMPTION: registration_config required for adopted contract"@,
            Some(path) => match out {
                Err(e) => resolve.ensures((path,),Err(e)),
                Ok(Some((p,value))) => p == path && resolve.ensures((path,),Ok(value)),
                Ok(None) => false,
            },
        }
    },
{
    if count == 0 {return Ok(None);}
    let Some(path) = config else {
        return Err("E_CONSUMPTION: registration_config required for adopted contract".to_string());
    };
    Ok(Some((path,resolve(path)?)))
}

/// Both passes use the same reader. Expand only from the first cache and
/// give the second pass that cache together with the entire expanded set.
fn load_documents<T,L:Fn(T,Names)->T,E:FnOnce(&T)->Names>(
    endpoint:T,initial:Names,load:L,expand:E) -> (out:T)
    requires load.requires((endpoint,initial)),
        forall|first:T| load.ensures((endpoint,initial),first) ==> expand.requires((&first,)),
        forall|first:T,paths:Names| load.ensures((endpoint,initial),first) &&
            expand.ensures((&first,),paths) ==> load.requires((first,paths)),
    ensures exists|first:T,paths:Names| load.ensures((endpoint,initial),first) &&
        expand.ensures((&first,),paths) && load.ensures((first,paths),out),
{
    let first=load(endpoint,initial);
    let paths=expand(&first);
    load(first,paths)
}

enum ScopeIssue { Schema, Declarations, Contract(String) }

fn open_scope<D,T,L:FnOnce()->Option<D>,C:FnOnce()->Result<T,String>>(
    adopted:bool,schema:Option<&str>,lookup:L,contract:C)->(out:Result<(D,T),ScopeIssue>)
    requires lookup.requires(()),contract.requires(()),
    ensures if adopted && !(schema matches Some(s) && s@ == "chrono-ci-check/v3"@) {
        out==Err(ScopeIssue::Schema)
    } else {
        (lookup.ensures((),None) && out==Err(ScopeIssue::Declarations)) ||
        (exists|d:D| #[trigger] lookup.ensures((),Some(d)) && match out {
            Ok((found,value))=>found==d && contract.ensures((),Ok(value)),
            Err(ScopeIssue::Contract(e))=>contract.ensures((),Err(e)),
            _=>false,
        })
    },
{
    if !scoped_profile(adopted,schema) {return Err(ScopeIssue::Schema);}
    let Some(d)=lookup() else {return Err(ScopeIssue::Declarations);};
    match contract() {
        Ok(value)=>Ok((d,value)),
        Err(e)=>Err(ScopeIssue::Contract(e)),
    }
}

fn configuration_paths(requested:&str,effective:String,profile:&str)->(paths:Names)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
    ensures vstd::std_specs::btree::btree_set_inv(&paths),
        forall|p:Seq<char>| #[trigger] paths.deep_view().contains(p) <==>
            p==requested@ || p==effective@ || p==profile@,
{
    let mut paths=Names::new();
    paths.insert(requested.to_string());
    paths.insert(effective);
    paths.insert(profile.to_string());
    paths
}

#[cfg(verus_keep_ghost)]
type CacheState<T> = (Index<T>,Index<String>);

#[verifier::prophetic]
spec fn observation<T,F:Fn(&String)->Result<T,String>>(before:CacheState<T>,path:&String,
    read:F,after:CacheState<T>)->bool {
    if has_key(&before.0,path) || has_key(&before.1,path) {
        after.0@==before.0@ && after.1@==before.1@
    } else {
        (exists|v:T| read.ensures((path,),Ok(v)) &&
            after.0@==before.0@.insert(*path,v) && after.1@==before.1@) ||
        (exists|e:String| read.ensures((path,),Err(e)) &&
            after.0@==before.0@ && after.1@==before.1@.insert(*path,e))
    }
}

/// Both passes process the full ordered set. An unavailable document is
/// cached just like a successful observation, and does not end the pass.
fn cache_pass<T,F:Fn(&String)->Result<T,String>>(
    documents:&mut Index<T>,unavailable:&mut Index<String>,paths:&Names,read:F)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(old(documents)),
        vstd::std_specs::btree::btree_map_inv(old(unavailable)),
        vstd::std_specs::btree::btree_set_inv(paths),
        forall|p:&String| read.requires((p,)),
    ensures vstd::std_specs::btree::btree_map_inv(final(documents)),
        vstd::std_specs::btree::btree_map_inv(final(unavailable)),
        exists|order:Seq<&String>,states:Seq<CacheState<T>>|
            order.unref().to_set()==paths@ && #[trigger] vstd::std_specs::btree::increasing_seq(order) &&
            order.len()==paths.len() && states.len()==order.len()+1 &&
            states[0]==(*old(documents),*old(unavailable)) &&
            #[trigger] states.last()==(*final(documents),*final(unavailable)) &&
            forall|j:int| 0 <= j < order.len() ==> observation(states[j],order[j],read,states[j+1]),
{
    let mut iter=paths.iter();
    let ghost order=iter.remaining();
    let ghost mut states=seq![(*documents,*unavailable)];
    let mut i=0;
    while i < paths.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(documents),
            vstd::std_specs::btree::btree_map_inv(unavailable),
            forall|p:&String| read.requires((p,)),
            order.unref().to_set()==paths@,vstd::std_specs::btree::increasing_seq(order),
            i <= order.len()==paths.len(),iter.remaining()==order.skip(i as int),
            states.len()==i+1,states[0]==(*old(documents),*old(unavailable)),
            states.last()==(*documents,*unavailable),
            forall|j:int| 0 <= j < i ==> observation(states[j],order[j],read,states[j+1]),
        decreases paths.len()-i,
    {
        let path=iter.next().unwrap();
        assert(path==order[i as int]);
        let fetch=|| -> (out:Result<T,String>) ensures read.ensures((path,),out), {read(path)};
        cache_document(documents,unavailable,path,fetch);
        proof {
            assert(observation(states.last(),path,read,(*documents,*unavailable)));
            states=states.push((*documents,*unavailable));
        }
        i+=1;
        assert(iter.remaining() =~= order.skip(i as int));
    }
}

/// Keep the first observation across the two passes, including a failed read.
fn cache_document<T,F:FnOnce()->Result<T,String>>(
    documents:&mut Index<T>,unavailable:&mut Index<String>,path:&String,read:F)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(old(documents)),
        vstd::std_specs::btree::btree_map_inv(old(unavailable)),
        !has_key(old(documents),path) && !has_key(old(unavailable),path) ==> read.requires(()),
    ensures vstd::std_specs::btree::btree_map_inv(final(documents)),
        vstd::std_specs::btree::btree_map_inv(final(unavailable)),
        if has_key(old(documents),path) || has_key(old(unavailable),path) {
            final(documents)@ == old(documents)@ && final(unavailable)@ == old(unavailable)@
        } else {
            (exists|v:T| read.ensures((),Ok(v)) && final(documents)@ == old(documents)@.insert(*path,v)
                && final(unavailable)@ == old(unavailable)@) ||
            (exists|e:String| read.ensures((),Err(e)) && final(unavailable)@ == old(unavailable)@.insert(*path,e)
                && final(documents)@ == old(documents)@)
        },
{
    if documents.contains_key(path) || unavailable.contains_key(path) {return;}
    match read() {
        Ok(v)=>{documents.insert(path.clone(),v);}
        Err(e)=>{unavailable.insert(path.clone(),e);}
    }
}

#[verifier::prophetic]
spec fn directory_match<D:FnOnce()->bool>(directory:Option<&str>,expected:Option<&str>,raw:D,same:bool)
    -> bool {
    match (directory,expected) {
        (Some(a),Some(b))=>same == (a@ == b@),
        (None,None)=>raw.ensures((),same),
        _=>!same,
    }
}

/// Only two non-string directory values require native JSON equality.
/// A caller lookup only matters after the consumer declares both purposes.
fn startup_unit<'a,D:FnOnce()->bool,U:FnOnce(&'a str)->bool>(
    schema:bool,need:Option<&str>,usage:Option<&str>,directory:Option<&str>,expected:Option<&str>,
    raw:D,unit:Option<&'a str>,present:U)
    -> (out:Result<&'a str,&'static str>)
    requires directory.is_none() && expected.is_none() ==> raw.requires(()),
        unit matches Some(s) ==> present.requires((s,)),
    ensures if !schema {out == Err("unsupported startup/units schema")}
        else if !(need matches Some(n) && n@ != ""@) || !(usage matches Some(u) && u@ != ""@) {
            out == Err("expected nonempty string")
        } else {
            (directory_match(directory,expected,raw,false) && out == Err("startup output directory mismatch")) ||
            (directory_match(directory,expected,raw,true) && match unit {
                None=>out == Err("internal unit caller required"),
                Some(name)=>(present.ensures((name,),true) && out == Ok(name)) ||
                    (present.ensures((name,),false) && out == Err("dangling unit caller")),
            })
        },
{
    if !schema {return Err("unsupported startup/units schema");}
    if !matches!(need,Some(s) if s != "") || !matches!(usage,Some(s) if s != "") {
        return Err("expected nonempty string");
    }
    let same = match (directory,expected) {
        (Some(a),Some(b))=>equal_text(a,b),
        (None,None)=>raw(),
        _=>false,
    };
    if !same {return Err("startup output directory mismatch");}
    let Some(name) = unit else {return Err("internal unit caller required");};
    if !present(name) {return Err("dangling unit caller");}
    Ok(name)
}

spec fn includes_name(rows:Seq<Option<&str>>,name:Seq<char>) -> bool {
    exists|i:int| 0 <= i < rows.len() && (#[trigger] rows[i] matches Some(s) && s@ == name)
}

fn add_names(out:&mut Names,rows:&[Option<&str>])
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(out)),
    ensures vstd::std_specs::btree::btree_set_inv(final(out)),
        forall|n:Seq<char>| #[trigger] final(out).deep_view().contains(n) <==>
            old(out).deep_view().contains(n) || includes_name(rows@,n),
{
    for i in 0..rows.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(out),
            forall|n:Seq<char>| #[trigger] out.deep_view().contains(n) <==>
                old(out).deep_view().contains(n) ||
                exists|j:int| 0 <= j < i && (#[trigger] rows@[j] matches Some(s) && s@ == n),
    {
        if let Some(s)=rows[i] {out.insert(s.to_string());}
    }
}

/// Keep the endpoint's own configuration paths and only the profiles of this consumer.
fn referenced_paths(out:&mut Names,row:&PathRefs)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(out)),
    ensures vstd::std_specs::btree::btree_set_inv(final(out)),
        forall|n:Seq<char>| #[trigger] final(out).deep_view().contains(n) <==>
            old(out).deep_view().contains(n) || refers_to(row,n),
{
    out.insert(row.units.to_string());
    out.insert(row.startup.to_string());
    if let Some(p)=row.preparation {out.insert(p.to_string());}
    if let Some(p)=row.check {out.insert(p.to_string());}
    add_names(out,&row.profiles);
}

fn referenced_operations(out:&mut Names,producer:&str,caller:&str,evidence:&str,
    preparation:Option<(&str,&str)>,outputs:&[(&str,&str)],declared:&[Option<&str>])
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(out)),
    ensures vstd::std_specs::btree::btree_set_inv(final(out)),
        forall|n:Seq<char>| #[trigger] final(out).deep_view().contains(n) <==>
            old(out).deep_view().contains(n) || n == producer@ || n == caller@ || n == evidence@ ||
            (preparation matches Some(p) && (n == p.0@ || n == p.1@)) || includes_name(declared@,n) ||
            exists|i:int| 0 <= i < outputs.len() && (outputs@[i].0@ == n || outputs@[i].1@ == n),
{
    out.insert(producer.to_string());
    out.insert(caller.to_string());
    out.insert(evidence.to_string());
    if let Some((op,verifier))=preparation {
        out.insert(op.to_string());
        out.insert(verifier.to_string());
    }
    add_names(out,declared);
    let ghost initial=out.deep_view();
    for i in 0..outputs.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(out),
            forall|n:Seq<char>| #[trigger] out.deep_view().contains(n) <==> initial.contains(n) ||
                exists|j:int| 0 <= j < i && (outputs@[j].0@ == n || outputs@[j].1@ == n),
    {
        let (from,to)=outputs[i];
        out.insert(from.to_string());
        out.insert(to.to_string());
    }
}

spec fn path_hit(path:Seq<char>,paths:Set<Seq<char>>,nodes:Set<Seq<char>>) -> bool {
    paths.contains(path) || nodes.contains("file:"@ + path)
}

spec fn path_overlap(inputs:&Names, paths:&Names, nodes:&Names)->bool {
    exists|key:String| inputs@.contains(key) && path_hit(key@,paths.deep_view(),nodes.deep_view())
}

fn touches_paths(inputs:&Names,paths:&Names,nodes:&Names) -> (hit:bool)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(inputs),
        vstd::std_specs::btree::btree_set_inv(paths),vstd::std_specs::btree::btree_set_inv(nodes),
    ensures hit == path_overlap(inputs,paths,nodes),
{
    let mut iter=inputs.iter();
    let ghost all=iter.remaining();
    let mut i=0;
    while i < inputs.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(paths),vstd::std_specs::btree::btree_set_inv(nodes),
            all.unref().to_set()==inputs@,i <= all.len()==inputs.len(),iter.remaining()==all.skip(i as int),
            forall|j:int| 0 <= j < i ==> !path_hit(all[j]@,paths.deep_view(),nodes.deep_view()),
        decreases inputs.len()-i,
    {
        let path=iter.next().unwrap();
        assert(all.unref()[i as int]==*path);
        assert(inputs@.contains(*path));
        if paths.contains(path) {return true;}
        let mut node="file:".to_string();
        node.push_str(path);
        if nodes.contains(&node) {return true;}
        i+=1;
        assert(iter.remaining() =~= all.skip(i as int));
    }
    assert forall|key:String| #[trigger] inputs@.contains(key) implies
        !path_hit(key@,paths.deep_view(),nodes.deep_view()) by {
        let j=choose|j:int| 0 <= j < all.len() && all.unref()[j]==key;
        assert(*all[j]==key);
    }
    false
}

/// Test input paths and resolve operation owners against the same expanded set.
fn impact<'a,F:FnOnce(&Names)->Vec<&'a String>>(inputs:&mut Names,row:&PathRefs,
    paths:&Names,nodes:&Names,evidence:&String,owners:F)->(hit:bool)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(inputs)),
        vstd::std_specs::btree::btree_set_inv(paths),vstd::std_specs::btree::btree_set_inv(nodes),
        forall|expanded:&Names| owners.requires((expanded,)),
    ensures forall|n:Seq<char>| #[trigger] final(inputs).deep_view().contains(n) <==>
            old(inputs).deep_view().contains(n) || refers_to(row,n),
        if path_overlap(final(inputs),paths,nodes) || nodes.deep_view().contains(evidence@) {hit}
        else {exists|values:Vec<&'a String>| #[trigger] owners.ensures((final(inputs),),values) &&
            hit == exists|i:int| 0 <= i < values.len() && nodes.deep_view().contains(values@[i]@)},
{
    referenced_paths(inputs,row);
    let owner=|| -> (found:bool)
        ensures exists|values:Vec<&'a String>| #[trigger] owners.ensures((&*inputs,),values) &&
            found == exists|i:int| 0 <= i < values.len() && nodes.deep_view().contains(values@[i]@),
    {
        let values=owners(inputs);
        touches_owner(&values,nodes)
    };
    affected_chain(touches_paths(inputs,paths,nodes),owner,nodes.contains(evidence))
}

fn touches_owner(owners:&[&String],nodes:&Names) -> (hit:bool)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(nodes),
    ensures hit == exists|i:int| 0 <= i < owners.len() && nodes.deep_view().contains(owners@[i]@),
{
    for i in 0..owners.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(nodes),
            forall|j:int| 0 <= j < i ==> !nodes.deep_view().contains(owners@[j]@),
    {
        if nodes.contains(owners[i]) {return true;}
    }
    false
}

// ID, two endpoint declarations, the candidate's evidence test, and structural equality.
type ChainRow<'a,T> = (&'a String,Option<&'a T>,Option<(&'a T,&'a String)>,bool);
type ChainIds<'a> = std::collections::BTreeSet<&'a String>;

spec fn names_id<T>(entries:&Index<T>,name:Seq<char>)->bool {
    exists|key:String| #[trigger] entries@.contains_key(key) && key@ == name
}

fn include_ids<'a,T>(ids:&mut ChainIds<'a>,endpoint:&'a Index<T>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::std_specs::btree::btree_map_inv(endpoint),
        vstd::laws_cmp::obeys_cmp::<&String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<&String>(),
        vstd::std_specs::btree::btree_set_inv(old(ids)),
    ensures vstd::std_specs::btree::btree_set_inv(final(ids)),
        forall|n:Seq<char>| #[trigger] final(ids).deep_view().contains(n) <==>
            old(ids).deep_view().contains(n) || names_id(endpoint,n),
{
    let mut keys=endpoint.keys();
    let ghost all=keys.remaining();
    let mut i=0;
    while i < endpoint.len()
        invariant vstd::laws_cmp::obeys_cmp::<&String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<&String>(),
            vstd::std_specs::btree::btree_set_inv(ids),
            all.unref().to_set()==endpoint@.dom(),i <= all.len()==endpoint.len(),
            keys.remaining()==all.skip(i as int),
            forall|n:Seq<char>| #[trigger] ids.deep_view().contains(n) <==>
                old(ids).deep_view().contains(n) || exists|j:int| 0 <= j < i && (#[trigger] all[j])@ == n,
        decreases endpoint.len()-i,
    {
        let key=keys.next().unwrap();
        assert(key==all[i as int]);
        ids.insert(key);
        i+=1;
        assert(keys.remaining() =~= all.skip(i as int));
    }
    assert forall|n:Seq<char>| names_id(endpoint,n) <==>
        (exists|j:int| 0 <= j < all.len() && (#[trigger] all[j])@ == n) by {
        if names_id(endpoint,n) {
            let k=choose|k:String| endpoint@.contains_key(k) && k@==n;
            let j=choose|j:int| 0 <= j < all.len() && all.unref()[j]==k;
            assert(*all[j]==k);
        } else if exists|j:int| 0 <= j < all.len() && (#[trigger] all[j])@ == n {
            let j=choose|j:int| 0 <= j < all.len() && all[j]@==n;
            assert(all.unref()[j]==*all[j]);
            assert(endpoint@.contains_key(*all[j]));
        }
    }
}

/// Pair both endpoints at every ID, including removals and additions. The
/// native projection supplies structural equality and the current test.
fn delta_rows<'a,T,P:Fn(&'a Index<T>,&'a Index<T>,&'a String)->(Option<&'a T>,Option<(&'a T,&'a String)>,bool)>(
    before:&'a Index<T>,after:&'a Index<T>,pair:P)->(rows:Vec<ChainRow<'a,T>>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),
        vstd::std_specs::btree::btree_map_inv(before),vstd::std_specs::btree::btree_map_inv(after),
        vstd::laws_cmp::obeys_cmp::<&String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<&String>(),
        forall|k:&'a String| pair.requires((before,after,k)),
    ensures vstd::std_specs::btree::increasing_seq(rows@.map_values(|r:ChainRow<T>| &r.0)),
        forall|n:Seq<char>| names_id(before,n) || names_id(after,n) <==>
            (exists|i:int| 0 <= i < rows.len() && (#[trigger] rows@[i]).0@ == n),
        forall|i:int| 0 <= i < rows.len() ==> pair.ensures((before,after,rows@[i].0),(rows@[i].1,rows@[i].2,rows@[i].3)),
{
    let mut ids=ChainIds::new();
    include_ids(&mut ids,before);
    include_ids(&mut ids,after);
    let mut iter=ids.iter();
    let ghost all=iter.remaining();
    let mut rows=Vec::with_capacity(ids.len());
    let mut i=0;
    while i < ids.len()
        invariant i <= all.len()==ids.len(),rows.len()==i,iter.remaining()==all.skip(i as int),
            all.unref().to_set()==ids@,vstd::std_specs::btree::increasing_seq(all),
            forall|k:&'a String| pair.requires((before,after,k)),
            forall|j:int| 0 <= j < i ==> (#[trigger] rows@[j]).0==*all[j] &&
                pair.ensures((before,after,rows@[j].0),(rows@[j].1,rows@[j].2,rows@[j].3)),
        decreases ids.len()-i,
    {
        let id=*iter.next().unwrap();
        assert(id==*all[i as int]);
        let (a,b,same)=pair(before,after,id);
        rows.push((id,a,b,same));
        i+=1;
        assert(iter.remaining() =~= all.skip(i as int));
    }
    assert(rows@.map_values(|r:ChainRow<T>| &r.0) =~= all);
    assert forall|n:Seq<char>| #[trigger] names_id(before,n) || names_id(after,n) <==>
        (exists|j:int| 0 <= j < rows.len() && (#[trigger] rows@[j]).0@==n) by {
        assert(ids.deep_view().contains(n) == (names_id(before,n)||names_id(after,n)));
        if ids.deep_view().contains(n) {
            let k=choose|k:&String| ids@.contains(k) && k@==n;
            let j=choose|j:int| 0 <= j < all.len() && all.unref()[j]==k;
            assert(rows@[j].0==k);
        } else if exists|j:int| 0 <= j < rows.len() && (#[trigger] rows@[j]).0@==n {
            let j=choose|j:int| 0 <= j < rows.len() && rows@[j].0@==n;
            assert(all.unref()[j]==rows@[j].0);
            assert(ids@.contains(rows@[j].0));
        }
    }
    rows
}

enum ChainIssue { Lookup(String), Retired, Rejected(String) }

#[verifier::prophetic]
spec fn chain_outcome<'a,T,F:Fn(ChainRow<'a,T>)->Result<bool,String>,V:Fn(&'a T)->Result<(),String>>(
    row:ChainRow<'a,T>,pick:F,validate:V,out:Result<Option<&'a String>,ChainIssue>) -> bool {
    (out matches Err(ChainIssue::Lookup(e)) && pick.ensures((row,),Err(e))) ||
    (out == Ok(None) && pick.ensures((row,),Ok(false))) ||
    (pick.ensures((row,),Ok(true)) && match row.2 {
        None => out == Err(ChainIssue::Retired),
        Some((chain,test)) => (out == Ok(Some(test)) && exists|v:()| validate.ensures((chain,),Ok(v))) ||
            (out matches Err(ChainIssue::Rejected(e)) && validate.ensures((chain,),Err(e))),
    })
}

fn chain_verdict<'a,T,F:Fn(ChainRow<'a,T>)->Result<bool,String>,V:Fn(&'a T)->Result<(),String>>(
    row:ChainRow<'a,T>,pick:&F,validate:&V) -> (out:Result<Option<&'a String>,ChainIssue>)
    requires pick.requires((row,)), row.2 matches Some((c,_)) ==> validate.requires((c,)),
    ensures chain_outcome(row,*pick,*validate,out),
{
    let selected=match pick(row) {
        Ok(v)=>v, Err(e)=>return Err(ChainIssue::Lookup(e)),
    };
    match selected_chain(selected,row.2) {
        Err(())=>Err(ChainIssue::Retired),
        Ok(None)=>Ok(None),
        Ok(Some((c,test)))=>match validate(c) {
            Err(e)=>Err(ChainIssue::Rejected(e)),
            Ok(_value)=>{assert(validate.ensures((c,),Ok(_value))); Ok(Some(test))},
        }
    }
}

#[cfg(verus_keep_ghost)]
type Accumulated = (Set<Seq<char>>,Set<Seq<char>>,Set<Seq<char>>);

spec fn prefix_sets<'a,T>(rows:Seq<ChainRow<'a,T>>,seen:Seq<Option<&'a String>>,
    initial:Accumulated) -> Accumulated
    recommends seen.len() <= rows.len(),
    decreases seen.len(),
{
    if seen.len()==0 { initial }
    else {
        let (checked,history,required)=prefix_sets(rows,seen.drop_last(),initial);
        let id=rows[seen.len()-1].0@;
        match seen.last() {
            None => (checked,history.insert(id),required),
            Some(test) => (checked.insert(id),history,required.insert(test@)),
        }
    }
}

/// The result sets contain exactly the successful prefix, even when the next
/// chain fails. Multiple declarations can require the same test.
fn check_chains<'a,T,F:Fn(ChainRow<'a,T>)->Result<bool,String>,V:Fn(&'a T)->Result<(),String>>(
    rows:&[ChainRow<'a,T>],pick:F,validate:V,checked:&mut Names,history:&mut Names,required:&mut Names)
    -> (out:Result<(),(&'a String,ChainIssue)>)
    requires
        vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(old(checked)),vstd::std_specs::btree::btree_set_inv(old(history)),
        vstd::std_specs::btree::btree_set_inv(old(required)),
        forall|i:int| 0 <= i < rows.len() ==> pick.requires((rows@[i],)),
        forall|c:&'a T| validate.requires((c,)),
    ensures exists|seen:Seq<Option<&'a String>>| seen.len() <= rows.len() &&
        #[trigger] prefix_sets(rows@,seen,(old(checked).deep_view(),old(history).deep_view(),old(required).deep_view()))
            == (final(checked).deep_view(),final(history).deep_view(),final(required).deep_view()) &&
        (forall|i:int| 0 <= i < seen.len() ==> chain_outcome(rows@[i],pick,validate,Ok(seen[i]))) &&
        match out {
            Ok(())=>seen.len()==rows.len(),
            Err((id,e))=>seen.len()<rows.len() && id==rows@[seen.len() as int].0 &&
                chain_outcome(rows@[seen.len() as int],pick,validate,Err(e)),
        },
{
    let ghost mut seen:Seq<Option<&String>>=Seq::empty();
    for i in 0..rows.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(checked),vstd::std_specs::btree::btree_set_inv(history),
            vstd::std_specs::btree::btree_set_inv(required),
            forall|k:int| 0 <= k < rows.len() ==> pick.requires((rows@[k],)),
            forall|c:&'a T| validate.requires((c,)),
            seen.len()==i,
            forall|j:int| 0 <= j < i ==> chain_outcome(rows@[j],pick,validate,Ok(seen[j])),
            prefix_sets(rows@,seen,(old(checked).deep_view(),old(history).deep_view(),old(required).deep_view()))
                == (checked.deep_view(),history.deep_view(),required.deep_view()),
    {
        let row=rows[i];
        let verdict=match chain_verdict(row,&pick,&validate) {
            Ok(v)=>v,
            Err(e)=>return Err((row.0,e)),
        };
        let ghost earlier=seen;
        match verdict {
            None=>{history.insert(row.0.clone());}
            Some(test)=>{
                checked.insert(row.0.clone());
                required.insert(test.clone());
            }
        }
        proof {
            seen=seen.push(verdict);
            assert(seen.last()==verdict);
            assert(seen.drop_last() =~= earlier);
        }
    }
    Ok(())
}

enum DocumentIssue { Unregistered, Missing }

#[verifier::prophetic]
spec fn other_path<'a,T,F:Fn(&'a T)->Option<&'a str>>(row:&'a T,field:F,path:&str)->bool {
    exists|s:Option<&str>| field.ensures((row,),s) && !(s matches Some(p) && p@==path@)
}

/// A cached document or read error is relevant only if the endpoint registers the path.
fn registered_document<'a,T,V,F:Fn(&'a T)->Option<&'a str>,D:FnOnce()->Option<&'a V>>(
    rows:&'a [T],path:&str,field:F,read:D) -> (out:Result<&'a V,DocumentIssue>)
    requires forall|i:int| 0 <= i < rows.len() ==> field.requires((&rows@[i],)),
        read.requires(()),
    ensures match out {
        Err(DocumentIssue::Unregistered)=>forall|i:int| 0 <= i < rows.len() ==>
            other_path(&rows@[i],field,path),
        _=>(exists|i:int,p:&str| 0 <= i < rows.len() && field.ensures((&rows@[i],),Some(p)) && p@==path@)
            && match out {
                Ok(v)=>read.ensures((),Some(v)),
                Err(_)=>read.ensures((),None),
            },
    },
{
    for i in 0..rows.len()
        invariant forall|k:int| 0 <= k < rows.len() ==> field.requires((&rows@[k],)),
            read.requires(()),
            forall|j:int| 0 <= j < i ==> other_path(&rows@[j],field,path),
    {
        let name=field(&rows[i]);
        if let Some(p)=name {
            if equal_text(p,path) {
                return match read() {
                    None=>Err(DocumentIssue::Missing),
                    Some(v)=>Ok(v),
                };
            }
        }
        assert(field.ensures((&rows@[i as int],),name));
        assert(other_path(&rows@[i as int],field,path));
    }
    Err(DocumentIssue::Unregistered)
}

enum TestIssue<'a> { Missing, Name, Lookup(String), Dangling(&'a str) }

#[verifier::prophetic]
spec fn test_link<'a,F:Fn(&'a str)->Result<bool,String>>(
    name:Option<&'a str>, lookup:&F, issue:Option<TestIssue<'a>>,
) -> bool {
    match name {
        Some(s) if s@ != ""@ => match issue {
            None => lookup.ensures((s,),Ok(true)),
            Some(TestIssue::Lookup(e)) => lookup.ensures((s,),Err(e)),
            Some(TestIssue::Dangling(t)) => t == s && lookup.ensures((s,),Ok(false)),
            _ => false,
        },
        _ => issue == Some(TestIssue::Name),
    }
}

/// A current startup consumer must name at least one test. Preserve the first
/// bad name, unavailable declaration or missing plan before checking evidence.
fn current_unit_tests<'a,F:Fn(&'a str)->Result<bool,String>>(
    tests:&[Option<&'a str>], lookup:F,
) -> (out:Result<(),TestIssue<'a>>)
    requires forall|s:&str| lookup.requires((s,)),
    ensures if tests.len() == 0 { out == Err(TestIssue::Missing) } else { match out {
        Ok(()) => forall|i:int| 0 <= i < tests.len() ==> test_link(tests@[i],&lookup,None),
        Err(e) => exists|i:int| 0 <= i < tests.len() && test_link(tests@[i],&lookup,Some(e))
            && forall|j:int| 0 <= j < i ==> test_link(tests@[j],&lookup,None),
    } },
{
    if tests.len() == 0 { return Err(TestIssue::Missing); }
    for i in 0..tests.len()
        invariant tests.len() > 0, forall|s:&str| lookup.requires((s,)),
            forall|j:int| 0 <= j < i ==> test_link(tests@[j],&lookup,None),
    {
        let issue = match tests[i] {
            Some(s) => if equal_text(s,"") { Some(TestIssue::Name) } else {
                match lookup(s) {
                    Ok(true) => None,
                    Ok(false) => Some(TestIssue::Dangling(s)),
                    Err(e) => Some(TestIssue::Lookup(e)),
                }
            },
            _ => Some(TestIssue::Name),
        };
        assert(test_link(tests@[i as int],&lookup,issue));
        if let Some(e) = issue { return Err(e); }
    }
    Ok(())
}

/// Read the candidate only after the optional historical endpoint is available.
fn load_endpoints<'a,T,E,F:Fn(&'a str)->Result<T,E>>(base:Option<&'a str>, candidate:&'a str, load:F)
    -> (out:Result<(Option<T>,T),E>)
    requires forall|b:&str| base == Some(b) ==> load.requires((b,)),
        base.is_none() ==> load.requires((candidate,)),
        forall|b:&str,t:T| base == Some(b) && load.ensures((b,),Ok(t)) ==> load.requires((candidate,)),
    ensures match out {
        Ok((old,new)) => load.ensures((candidate,),Ok(new)) &&
            match base { None => old == None, Some(b) => old matches Some(t) && load.ensures((b,),Ok(t)) },
        Err(e) => match base { None => load.ensures((candidate,),Err(e)), Some(b) =>
            load.ensures((b,),Err(e)) || (load.ensures((candidate,),Err(e)) &&
                exists|t:T| load.ensures((b,),Ok(t))) },
    },
{
    let previous = match base { Some(b) => Some(load(b)?), None => None };
    let current = load(candidate)?;
    Ok((previous,current))
}

/// Only a confirmed absence at the admitted base can stand for no profile.
pub fn endpoint_profile<T,E,F:FnOnce()->Result<bool,E>>(
    read:Result<T,E>, oid:&str, base:Option<&str>, present:F,
) -> (out:Result<Option<T>,E>)
    requires read is Err && (base matches Some(b) && oid@ == b@) ==> present.requires(()),
    ensures match read {
        Ok(doc) => out == Ok(Some(doc)),
        Err(e) => if base matches Some(b) && oid@ == b@ {
            (present.ensures((),Ok(true)) && out == Err(e)) ||
            (present.ensures((),Ok(false)) && out == Ok(None)) ||
            (out matches Err(cause) && present.ensures((),Err(cause)))
        } else { out == Err(e) },
    },
{
    match read {
        Ok(doc) => Ok(Some(doc)),
        Err(e) => if missing_base_profile(oid,base,present)? { Ok(None) } else { Err(e) },
    }
}

spec fn claims_source(outputs: Seq<&[u8]>, source: Seq<u8>) -> bool {
    exists|j:int| 0 <= j < outputs.len() && artifact_match((#[trigger] outputs[j])@,source,true)
}

fn covers_source(outputs:&[&[u8]], source:&[u8]) -> (matches:bool)
    ensures matches == claims_source(outputs@,source@),
{
    for i in 0..outputs.len()
        invariant forall|j:int| 0 <= j < i ==> !artifact_match((#[trigger] outputs@[j])@,source@,true),
    {
        if artifact_matches(outputs[i],source,true) { return true; }
    }
    false
}

/// Count operation rows, even if one row declares several matching directories.
fn producer_count(claims:&[Vec<&[u8]>], source:&[u8]) -> (count:usize)
    ensures count == claims@.filter(|row:Vec<&[u8]>| claims_source(row@,source@)).len(),
{
    let ghost covers = |row:Vec<&[u8]>| claims_source(row@,source@);
    let mut count=0usize;
    for i in 0..claims.len()
        invariant covers == (|row:Vec<&[u8]>| claims_source(row@,source@)),
            count <= i, count == claims@.take(i as int).filter(covers).len(),
    {
        proof {
            assert(claims@.take(i+1) =~= claims@.take(i as int).push(claims@[i as int]));
            claims@.take(i as int).lemma_filter_push(claims@[i as int],covers);
        }
        if covers_source(&claims[i],source) { count+=1; }
    }
    assert(claims@.take(claims.len() as int) =~= claims@);
    count
}

pub(crate) open spec fn same_arguments(actual:Seq<String>,expected:Seq<String>) -> bool {
    actual.len() == expected.len() &&
        forall|i:int| 0 <= i < actual.len() ==> actual[i]@ == expected[i]@
}

fn exact_args(actual:&[String],expected:&[String]) -> (same:bool)
    ensures same == same_arguments(actual@,expected@),
{
    if actual.len()!=expected.len() { return false; }
    for i in 0..actual.len()
        invariant actual.len()==expected.len(),
            forall|j:int| 0 <= j < i ==> actual@[j]@ == expected@[j]@,
    {
        if !equal_text(&actual[i],&expected[i]) {return false;}
    }
    true
}

fn matching_path(actual:Option<&str>,expected:&str) -> (same:bool)
    ensures same == (actual matches Some(path) && path@ == expected@),
{
    match actual { Some(path)=>equal_text(path,expected),None=>false }
}

fn sole_method<T>(methods:Option<&[T]>) -> (out:Option<&T>)
    ensures out == match methods {
        Some(rows) if rows.len()==1 => Some(&rows@[0]),
        _ => None,
    },
{
    if let Some(rows)=methods {
        if rows.len()==1 {return Some(&rows[0]);}
    }
    None
}

type ToolRow<'a,T> = (Option<&'a str>,&'a T);

spec fn tool_matches<T>(row:ToolRow<T>,id:&str)->bool {
    row.0 matches Some(name) && name@ == id@
}

fn first_tool<T>(tools:&[ToolRow<T>],id:&str,start:usize)->(index:Option<usize>)
    requires start <= tools.len(),
    ensures match index {
        Some(i)=>start <= i < tools.len() && tool_matches(tools@[i as int],id) &&
            forall|j:int| start <= j < i ==> !tool_matches(tools@[j],id),
        None=>forall|j:int| start <= j < tools.len() ==> !tool_matches(tools@[j],id),
    },
{
    for i in start..tools.len()
        invariant start <= i, forall|j:int| start <= j < i ==> !tool_matches(tools@[j],id),
    {
        if matching_path(tools[i].0,id) {return Some(i);}
    }
    None
}

/// Invocation and preparation require a unique tool. Canonical participation
/// uses the first declaration, even when another declaration has the same ID.
fn startup_tool<'a,T>(tools:&[ToolRow<'a,T>],id:&str,unique:bool)->(out:Option<&'a T>)
    ensures
        (out == None && forall|j:int| 0 <= j < tools.len() ==> !tool_matches(tools@[j],id)) ||
        (exists|i:int| 0 <= i < tools.len() && tool_matches(tools@[i],id) &&
            (forall|j:int| 0 <= j < i ==> !tool_matches(tools@[j],id)) &&
            out == if unique && (exists|j:int| i < j < tools.len() && tool_matches(tools@[j],id)) {
                None
            } else {Some(tools@[i].1)}),
{
    let i=first_tool(tools,id,0)?;
    if unique && first_tool(tools,id,i+1).is_some() {return None;}
    Some(tools[i].1)
}

fn sole_owner(owners:Option<&[String]>, expected:&str) -> (ok:bool)
    ensures ok == (owners matches Some(v) && v.len()==1 && v@[0]@ == expected@),
{
    match owners { Some(v)=>v.len()==1 && equal_text(&v[0],expected),None=>false }
}

pub(crate) open spec fn listed(names:Seq<&str>, name:&str) -> bool {
    exists|i:int| 0 <= i < names.len() && (#[trigger] names[i])@ == name@
}

/// Reject a missing or empty list before reading the check or preparation config.
pub(crate) fn consumer_profiles<T>(profiles:Option<&[T]>) -> (out:Result<&[T],&'static str>)
    ensures match profiles {
        Some(rows) if rows.len()>0 => out==Ok(rows),
        _ => out==Err("missing consumer profiles"),
    },
{
    match profiles {
        Some(rows) if rows.len()>0 => Ok(rows),
        _ => Err("missing consumer profiles"),
    }
}

/// In declaration order, resolve each consumer before checking membership.
/// The first refusal prevents reading the verification prerequisites.
pub(crate) fn preparation_consumers<'a,F:Fn(&'a str)->Result<(),String>>(
    names:&[&'a str],operations:&[&str],resolve:F,
) -> (out:Result<(),String>)
    requires forall|name:&'a str| resolve.requires((name,)),
    ensures match out {
        Ok(()) => forall|i:int| 0<=i<names.len() ==>
            resolve.ensures((names@[i],),Ok(())) && listed(operations@,names@[i]),
        Err(e) => exists|i:int| 0<=i<names.len() &&
            (forall|j:int| 0<=j<i ==> resolve.ensures((names@[j],),Ok(())) && listed(operations@,names@[j])) &&
            (resolve.ensures((names@[i],),Err(e)) ||
            (resolve.ensures((names@[i],),Ok(())) && !listed(operations@,names@[i]) &&
                e@=="data output consumer is not a preparation operation"@)),
    },
{
    for i in 0..names.len()
        invariant forall|name:&'a str| resolve.requires((name,)),
            forall|j:int| 0<=j<i ==> resolve.ensures((names@[j],),Ok(())) && listed(operations@,names@[j]),
    {
        resolve(names[i])?;
        if !has_name(operations,names[i]) {
            return Err("data output consumer is not a preparation operation".to_string());
        }
    }
    Ok(())
}

/// Without preparation use the unit's own command. Otherwise the requested
/// invocation must match before consulting its declared verification step.
pub(crate) fn verification_input<'a,P,C,
    L:FnOnce(&'a P)->Result<(C,Vec<String>),String>,
    V:FnOnce(&'a P,C,&Vec<String>)->Result<(bool,Vec<String>),String>>(
    preparation:Option<&'a P>,original:Vec<String>,load:L,verify:V,
) -> (out:Result<Vec<String>,String>)
    requires forall|p:&'a P| preparation==Some(p) ==> load.requires((p,)),
        forall|p:&'a P,c:C,args:Vec<String>| preparation==Some(p) &&
            #[trigger] load.ensures((p,),Ok((c,args))) && same_arguments(args@,original@)
            ==> verify.requires((p,c,&original)),
    ensures match preparation {
        None => out==Ok(original),
        Some(p) => (out matches Err(e) && load.ensures((p,),Err(e))) ||
            exists|c:C,args:Vec<String>| #[trigger] load.ensures((p,),Ok((c,args))) &&
                if !same_arguments(args@,original@) {
                    out matches Err(e) && e@=="unit preparation invocation mismatch"@
                } else {
                    (out matches Err(e) && verify.ensures((p,c,&original),Err(e))) ||
                    (exists|ok:bool,cmd:Vec<String>| #[trigger] verify.ensures((p,c,&original),Ok((ok,cmd))) &&
                        if ok {out==Ok(cmd)} else {
                            out matches Err(e) && e@=="unit preparation must invoke its declared verification prerequisite"@
                        })
                },
    },
{
    let p=match preparation {Some(p)=>p,None=>return Ok(original)};
    let (context,args)=load(p)?;
    if !exact_args(&args,&original) {
        return Err("unit preparation invocation mismatch".to_string());
    }
    let (ok,cmd)=verify(p,context,&original)?;
    if !ok {
        return Err("unit preparation must invoke its declared verification prerequisite".to_string());
    }
    Ok(cmd)
}

/// The same ordered roles govern both output admission and missing tool errors.
pub(crate) fn startup_roles<'a>(generator:Option<&'a str>,judge:Option<&'a str>,cache:Option<&'a str>)
    -> (out:[Option<&'a str>;3])
    ensures out@[0]==generator, out@[1]==judge, out@[2]==cache,
{
    [generator,judge,cache]
}

#[verifier::prophetic]
pub(crate) open spec fn profile_step<'a,T:'a,U:'a,C,S,
    L:Fn(&'a T)->Result<(&'a [U],C),String>,A:Fn(S,&C,&'a U)->Result<S,String>>(
    profile:&'a T,load:&L,add:&A,state:S,out:Result<S,String>)->bool
{
    (out matches Err(e) && load.ensures((profile,),Err(e))) ||
    exists|rows:&'a [U],ctx:C| #[trigger] load.ensures((profile,),Ok((rows,ctx))) &&
        row_result(rows@,state,&ctx,add,out)
}

#[verifier::prophetic]
pub(crate) open spec fn profile_prefix<'a,T:'a,U:'a,C,S,
    L:Fn(&'a T)->Result<(&'a [U],C),String>,A:Fn(S,&C,&'a U)->Result<S,String>>(
    profiles:Seq<T>,load:&L,add:&A,start:S,states:Seq<S>)->bool
{
    1 <= states.len() <= profiles.len()+1 && states[0]==start &&
        forall|j:int| 0<=j<states.len()-1 ==>
            profile_step(&profiles[j],load,add,#[trigger] states[j],Ok(states[j+1]))
}

/// A profile can extend only the complete state from preceding profiles.
/// Load errors and row errors keep the same first diagnostic.
pub(crate) fn install_profiles<'a,T,U:'a,C,S,
    L:Fn(&'a T)->Result<(&'a [U],C),String>,A:Fn(S,&C,&'a U)->Result<S,String>>(
    profiles:&'a [T],start:S,load:L,add:A,
) -> (out:Result<S,String>)
    requires forall|p:&'a T| load.requires((p,)),
        forall|s:S,c:&C,r:&'a U| add.requires((s,c,r)),
    ensures match out {
        Ok(state)=>exists|s:Seq<S>| #[trigger] profile_prefix(profiles@,&load,&add,start,s) &&
            s.len()==profiles.len()+1 && s.last()==state,
        Err(e)=>exists|s:Seq<S>| #[trigger] profile_prefix(profiles@,&load,&add,start,s) &&
            s.len()<=profiles.len() && profile_step(&profiles@[s.len()-1],&load,&add,s.last(),Err(e)),
    },
{
    let mut state=start;
    let ghost mut states=seq![start];
    for i in 0..profiles.len()
        invariant forall|p:&'a T| load.requires((p,)),
            forall|s:S,c:&C,r:&'a U| add.requires((s,c,r)),
            states.len()==i+1, states.last()==state,
            profile_prefix(profiles@,&load,&add,start,states),
    {
        let ghost prior=state;
        let applied=match load(&profiles[i]) {
            Err(e)=>Err(e),
            Ok((rows,ctx))=>fold_rows(rows,state,&ctx,&add),
        };
        assert(profile_step(&profiles@[i as int],&load,&add,prior,applied));
        state=applied?;
        proof {
            let old_states=states;
            states=states.push(state);
            assert forall|j:int| 0<=j<states.len()-1 implies
                #[trigger] profile_step(&profiles@[j],&load,&add,states[j],Ok(states[j+1])) by {
                if j<i {
                    assert(profile_step(&profiles@[j],&load,&add,old_states[j],Ok(old_states[j+1])));
                } else { assert(j==i); }
            }
        }
    }
    Ok(state)
}

fn has_name(names:&[&str], name:&str) -> (found:bool)
    ensures found == listed(names@,name),
{
    for i in 0..names.len()
        invariant forall|j:int| 0 <= j < i ==> (#[trigger] names@[j])@ != name@,
    {
        if equal_text(names[i],name) { return true; }
    }
    false
}

/// Both inputs are the ordered keys, not counts of install declarations.
fn same_names(actual:&[&str],expected:&[&str]) -> (same:bool)
    ensures same == (actual.len() == expected.len() &&
        forall|j:int| 0 <= j < actual.len() ==> actual@[j]@ == expected@[j]@),
{
    if actual.len()!=expected.len() {return false;}
    for i in 0..actual.len()
        invariant actual.len()==expected.len(),
            forall|j:int| 0 <= j < i ==> actual@[j]@ == expected@[j]@,
    {
        if !equal_text(actual[i],expected[i]) {return false;}
    }
    true
}

#[verifier::prophetic]
spec fn resolved<'a,T,F:Fn(&'a T)->Result<&'a str,String>>(op:&'a T,resolve:&F)->bool {
    exists|id:&str| resolve.ensures((op,),Ok(id))
}

/// A bad schema wins over any array error. Resolve every producing method
/// in order before requiring the nonempty installation list.
fn profile_installations<'a,T,U,F:Fn(&'a T)->Result<&'a str,String>>(
    schema:Option<&str>,operations:Option<&'a [T]>,install:Option<&'a [U]>,resolve:F)
    -> (out:Result<(Vec<&'a str>,&'a [U]),String>)
    requires forall|op:&'a T| resolve.requires((op,)),
    ensures if !(schema matches Some(s) && s@ == "chrono-bootstrap/v1"@) {
        out matches Err(e) && e@ == "unsupported bootstrap profile"@
    } else {match operations {
        Some(ops) if ops.len() > 0 => match out {
            Err(e) => (exists|i:int| 0 <= i < ops.len() && resolve.ensures((&ops@[i],),Err(e)) &&
                forall|j:int| 0 <= j < i ==> resolved(&ops@[j],&resolve)) ||
                (e@ == "missing installed outputs"@ && !(install matches Some(v) && v.len() > 0) &&
                    forall|j:int| 0 <= j < ops.len() ==> resolved(&ops@[j],&resolve)),
            Ok((ids,rows)) => install == Some(rows) && rows.len() > 0 && ids.len() == ops.len() &&
                forall|i:int| 0 <= i < ops.len() ==> resolve.ensures((&ops@[i],),Ok(ids@[i])),
        },
        _ => out matches Err(e) && e@ == "missing producing operations"@,
    }},
{
    if !matches!(schema,Some(s) if s == "chrono-bootstrap/v1") {
        return Err("unsupported bootstrap profile".to_string());
    }
    let ops=match operations {
        Some(v) if v.len() > 0=>v,
        _=>return Err("missing producing operations".to_string()),
    };
    let mut ids=Vec::with_capacity(ops.len());
    for i in 0..ops.len()
        invariant operations == Some(ops), ops.len() > 0, ids.len() == i,
            schema matches Some(s) && s@ == "chrono-bootstrap/v1"@,
            forall|op:&'a T| resolve.requires((op,)),
            forall|j:int| 0 <= j < i ==> resolve.ensures((&ops@[j],),Ok(ids@[j])),
            forall|j:int| 0 <= j < i ==> resolved(&ops@[j],&resolve),
    {
        let id=resolve(&ops[i])?;
        assert(resolve.ensures((&ops@[i as int],),Ok(id)));
        assert(resolved(&ops@[i as int],&resolve));
        ids.push(id);
    }
    match install {
        Some(rows) if rows.len() > 0=>Ok((ids,rows)),
        _=>Err("missing installed outputs".to_string()),
    }
}

fn verification_profile<'a,F:FnOnce(&'a str)->Option<bool>>(
    produce:&[String], verify:&'a [String], profiles:&[&str], build:F,
) -> (ok:bool)
    requires forall|s:&str| build.requires((s,)),
    ensures if same_command(produce@,verify@) && verify@[4]@ == "verify"@ {
        exists|id:&str| id@ == verify@[5]@ && if listed(profiles@,id) {
            exists|value:Option<bool>| build.ensures((id,),value) && ok == (value == Some(true))
        } else { !ok }
    } else { !ok },
{
    if !verification_command(produce,verify) { return false; }
    let id=verify[5].as_str();
    if !has_name(profiles,id) {return false;}
    build(id)==Some(true)
}

type Installed<'a> = std::collections::BTreeSet<&'a str>;

spec fn is_role(roles:Seq<Option<&str>>,name:&str) -> bool {
    exists|i:int| 0 <= i < roles.len() && (#[trigger] roles[i] matches Some(s) && s@ == name@)
}

fn role_path(roles:&[Option<&str>],name:&str) -> (found:bool)
    ensures found == is_role(roles@,name),
{
    for i in 0..roles.len()
        invariant forall|j:int| 0 <= j < i ==> !(#[trigger] roles@[j] matches Some(s) && s@ == name@),
    {
        if let Some(s)=roles[i] { if equal_text(s,name) { return true; } }
    }
    false
}

enum InstallIssue { Duplicate, Producer, Claim, Unregistered }

/// Record both paths even on a collision. Only declared, bound data bypasses
/// executable checks. A failed row stops the caller before subsequent installs.
fn record_install<'a>(installed:&mut Installed<'a>,sources:&mut Installed<'a>,data:&mut Installed<'a>,
    source:&'a str,dest:&'a str,producer:Option<&str>,operations:&[&str],claims:&[Vec<&[u8]>],
    runner:Option<&str>,roles:&[Option<&str>],programs:&[&str]) -> (out:Result<(),InstallIssue>)
    requires vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
        vstd::std_specs::btree::btree_set_inv(old(installed)),
        vstd::std_specs::btree::btree_set_inv(old(sources)),
        vstd::std_specs::btree::btree_set_inv(old(data)),
    ensures vstd::std_specs::btree::btree_set_inv(final(installed)),
        vstd::std_specs::btree::btree_set_inv(final(sources)),vstd::std_specs::btree::btree_set_inv(final(data)),
        final(installed).deep_view() == old(installed).deep_view().insert(dest@),
        final(sources).deep_view() == old(sources).deep_view().insert(source@),
        final(data).deep_view() == if out is Ok && producer is Some {
            old(data).deep_view().insert(dest@)
        } else {old(data).deep_view()},
        out == if old(installed).deep_view().contains(dest@) || old(sources).deep_view().contains(source@) {
            Err(InstallIssue::Duplicate)
        } else if let Some(id)=producer {
            if listed(operations@,id) { Ok(()) } else { Err(InstallIssue::Producer) }
        } else if claims@.filter(|row:Vec<&[u8]>| claims_source(row@,source.spec_bytes())).len() != 1 {
            Err(InstallIssue::Claim)
        } else if (runner matches Some(r) && r@ == dest@) || is_role(roles@,dest) || listed(programs@,dest) {
            Ok(())
        } else { Err(InstallIssue::Unregistered) },
{
    let fresh=installed.insert(dest);
    let unique=sources.insert(source);
    proof {
        broadcast use vstd::laws_cmp::lemma_ref_obeys_cmp_spec;
        reveal(vstd::laws_cmp::obeys_cmp_ord);
        assert(fresh == !old(installed).deep_view().contains(dest@));
        assert(unique == !old(sources).deep_view().contains(source@));
    }
    if !unique_output(fresh,unique) { return Err(InstallIssue::Duplicate); }
    if let Some(id)=producer {
        if !has_name(operations,id) {return Err(InstallIssue::Producer);}
        data.insert(dest);
        return Ok(());
    }
    let role=|| -> (hit:bool)
        ensures hit == ((runner matches Some(r) && r@ == dest@) || is_role(roles@,dest)),
    {
        (match runner { Some(r)=>equal_text(r,dest),None=>false }) || role_path(roles,dest)
    };
    let registered=|| -> (hit:bool) ensures hit == listed(programs@,dest), {has_name(programs,dest)};
    match installed_tool(producer_count(claims,source.as_bytes()),role,registered) {
        Ok(())=>Ok(()),
        Err(ToolError::Claim)=>Err(InstallIssue::Claim),
        Err(ToolError::Unregistered)=>Err(InstallIssue::Unregistered),
    }
}

spec fn role_issue(installed:Set<Seq<char>>,role:Option<&str>) -> Option<Option<&str>> {
    match role {
        Some(path) if path@ != ""@ => if installed.contains(path@) {None} else {Some(Some(path))},
        _ => Some(None),
    }
}

fn require_installed<'a>(installed:&Installed<'a>,roles:&[Option<&'a str>]) -> (out:Result<(),Option<&'a str>>)
    requires vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
        vstd::std_specs::btree::btree_set_inv(installed),
    ensures match out {
        Ok(())=>forall|i:int| 0 <= i < roles.len() ==> role_issue(installed.deep_view(),roles@[i]) == None,
        Err(e)=>exists|i:int| 0 <= i < roles.len() && role_issue(installed.deep_view(),roles@[i]) == Some(e)
            && forall|j:int| 0 <= j < i ==> role_issue(installed.deep_view(),roles@[j]) == None,
    },
{
    for i in 0..roles.len()
        invariant vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
            vstd::std_specs::btree::btree_set_inv(installed),
            forall|j:int| 0 <= j < i ==> role_issue(installed.deep_view(),roles@[j]) == None,
    {
        let issue=match roles[i] {
            None=>Some(None),
            Some(path)=>if equal_text(path,"") {Some(None)} else if !installed.contains(&path) {Some(Some(path))} else {None},
        };
        assert(issue==role_issue(installed.deep_view(),roles@[i as int]));
        if let Some(e)=issue {return Err(e);}
    }
    Ok(())
}

pub enum ToolError { Claim, Unregistered }

pub fn installed_tool<R:FnOnce()->bool,T:FnOnce()->bool>(
    producers:usize, role:R, registered:T,
) -> (out:Result<(),ToolError>)
    requires producers == 1 ==> role.requires(()),
        producers == 1 && role.ensures((),false) ==> registered.requires(()),
    ensures if producers != 1 { out == Err(ToolError::Claim) } else {
        (role.ensures((),true) && out == Ok(())) ||
        (role.ensures((),false) && ((registered.ensures((),true) && out == Ok(())) ||
            (registered.ensures((),false) && out == Err(ToolError::Unregistered))))
    },
{
    if producers != 1 { return Err(ToolError::Claim); }
    if role() || registered() { Ok(()) } else { Err(ToolError::Unregistered) }
}

pub fn canonical_runner<F:FnOnce()->Result<Vec<String>,String>>(
    installed:bool, matches:bool, runner:&str, argv:F,
) -> (out:Result<bool,String>)
    requires installed && matches ==> argv.requires(()),
    ensures if !installed || !matches { out == Ok(false) } else {
        (out matches Err(e) && argv.ensures((),Err(e))) ||
        (exists|a:Vec<String>| argv.ensures((),Ok(a)) &&
            out == Ok(a.len() == 2 && a@[0]@ == runner@ && a@[1]@ == "check"@))
    },
{
    if !installed || !matches { return Ok(false); }
    let a = argv()?;
    Ok(a.len() == 2 && a[0].as_str() == runner && a[1].as_str() == "check")
}

pub fn affected_chain<F: FnOnce() -> bool>(path: bool, owner: F, evidence: bool) -> (selected: bool)
    requires !path ==> owner.requires(()),
    ensures if path || evidence { selected } else { owner.ensures((), selected) },
{
    path || owner() || evidence
}

pub fn selected_chain<T>(selected: bool, current: Option<T>) -> (chain: Result<Option<T>, ()>)
    ensures chain == if !selected { Ok(None) } else if current.is_none() { Err(()) } else { Ok(current) },
{
    if !selected { Ok(None) } else if current.is_some() { Ok(current) } else { Err(()) }
}

pub fn evidence_binding<E,F: FnOnce() -> Result<bool,E>>(owner: bool, plan: F, outputs: bool)
    -> (ok: Result<bool,E>)
    requires owner ==> plan.requires(()),
    ensures if !owner { ok == Ok(false) } else {
        match ok {
            Err(e) => plan.ensures((), Err(e)),
            Ok(accepted) => (plan.ensures((), Ok(true)) && accepted == outputs)
                || (plan.ensures((), Ok(false)) && !accepted),
        }
    },
{
    if !owner { return Ok(false); }
    match plan() { Err(e) => Err(e), Ok(present) => Ok(present && outputs) }
}

pub fn missing_base_profile<E,F: FnOnce() -> Result<bool,E>>(oid: &str, base: Option<&str>, present: F)
    -> (allowed: Result<bool,E>)
    requires (base matches Some(b) && oid@ == b@) ==> present.requires(()),
    ensures if base matches Some(b) && oid@ == b@ {
        match allowed { Ok(value) => present.ensures((), Ok(!value)), Err(e) => present.ensures((), Err(e)) }
    } else { allowed == Ok(false) },
{
    if !matches!(base, Some(b) if oid == b) { return Ok(false); }
    match present() { Ok(value) => Ok(!value), Err(e) => Err(e) }
}

pub fn contract_header(schema: &str, chains: usize) -> (ok: bool)
    ensures ok == (schema@ == "chrono-internal-causal-consumption/v1"@ && chains > 0),
{
    schema == "chrono-internal-causal-consumption/v1" && chains > 0
}

pub fn scoped_profile(adopted: bool, schema: Option<&str>) -> (ok: bool)
    ensures ok == (!adopted || (schema matches Some(s) && s@ == "chrono-ci-check/v3"@)),
{
    !adopted || matches!(schema, Some(s) if s == "chrono-ci-check/v3")
}

pub fn data_binding(producer: &str, consumer: &str, prepared: bool) -> (ok: bool)
    ensures ok == (prepared && producer@ != ""@ && consumer@ != ""@),
{
    prepared && producer != "" && consumer != ""
}

type OutputFields<'a> = (&'a str,&'a str,&'a str);

#[verifier::prophetic]
spec fn valid_output<'a,F:Fn(&'a str)->Result<(),String>>(
    row:OutputFields<'a>,prepared:bool,relative:&F)->bool {
    relative.ensures((row.0,),Ok(())) && prepared && row.1@ != ""@ && row.2@ != ""@
}

/// Check each path before its binding. A later invalid path cannot mask
/// an earlier missing producer, consumer or preparation.
fn check_outputs<'a,F:Fn(&'a str)->Result<(),String>>(
    rows:&[OutputFields<'a>],prepared:bool,relative:F) -> (out:Result<(),String>)
    requires forall|p:&'a str| relative.requires((p,)),
    ensures match out {
        Ok(())=>forall|i:int| 0 <= i < rows.len() ==> valid_output(rows@[i],prepared,&relative),
        Err(e)=>exists|i:int| 0 <= i < rows.len() &&
            (forall|j:int| 0 <= j < i ==> valid_output(rows@[j],prepared,&relative)) &&
            (relative.ensures((rows@[i].0,),Err(e)) ||
             (relative.ensures((rows@[i].0,),Ok(())) &&
                (!prepared || rows@[i].1@ == ""@ || rows@[i].2@ == ""@) &&
                e@ == "E_CONSUMPTION_SCHEMA: data output requires producer and preparation consumer"@)),
    },
{
    for i in 0..rows.len()
        invariant forall|p:&'a str| relative.requires((p,)),
            forall|j:int| 0 <= j < i ==> valid_output(rows@[j],prepared,&relative),
    {
        let (path,producer,consumer)=rows[i];
        relative(path)?;
        if !data_binding(producer,consumer,prepared) {
            return Err("E_CONSUMPTION_SCHEMA: data output requires producer and preparation consumer".to_string());
        }
    }
    Ok(())
}

pub fn evidence_id(bytes: &[u8]) -> (ok: bool)
    ensures ok == (bytes.len() > 5 && bytes@[0] == 116 && bytes@[1] == 101
        && bytes@[2] == 115 && bytes@[3] == 116 && bytes@[4] == 58),
{
    bytes.len() > 5 && bytes[0] == b't' && bytes[1] == b'e' && bytes[2] == b's'
        && bytes[3] == b't' && bytes[4] == b':'
}

pub fn unique_output(destination: bool, source: bool) -> (ok: bool)
    ensures ok == (destination && source),
{
    destination && source
}

/// A change selects immediately. Otherwise propagate the first lookup failure and
/// consult the second endpoint only when the first did not select the chain.
pub fn chain_selected<E, A: FnOnce() -> Result<bool,E>, B: FnOnce() -> Result<bool,E>>(
    baseline: bool, unchanged: bool, previous: A, current: B) -> (selected: Result<bool,E>)
    requires baseline && unchanged ==> previous.requires(()),
        baseline && unchanged && previous.ensures((), Ok(false)) ==> current.requires(()),
    ensures if !baseline || !unchanged { selected == Ok(true) } else {
        (previous.ensures((), selected) && selected != Ok(false))
        || (previous.ensures((), Ok(false)) && current.ensures((), selected))
    },
{
    if !baseline || !unchanged { return Ok(true); }
    match previous() { Ok(false) => current(), other => other }
}

pub fn startup_schema(units: Option<&str>, shared: Option<&str>, startup: Option<&str>) -> (ok: bool)
    ensures ok == ((units matches Some(s) && s@ == "chrono-github-units/v1"@)
        && (shared matches Some(s) && s@ == "chrono-shared-startup/v1"@)
        && (startup matches Some(s) && s@ == "chrono-host-startup/v1"@)),
{
    matches!(units, Some(s) if s == "chrono-github-units/v1")
        && matches!(shared, Some(s) if s == "chrono-shared-startup/v1")
        && matches!(startup, Some(s) if s == "chrono-host-startup/v1")
}

pub open spec fn same_command(left: Seq<String>, right: Seq<String>) -> bool {
    left.len() == 5 && right.len() == 6 && forall|i:int| 0 <= i < 4 ==> left[i]@ == right[i]@
}

fn common_command(left: &[String], right: &[String]) -> (ok: bool)
    ensures ok == same_command(left@, right@),
{
    if left.len() != 5 || right.len() != 6 { return false; }
    let mut i = 0usize;
    while i < 4
        invariant left.len() == 5, right.len() == 6, i <= 4,
            forall|j:int| 0 <= j < i ==> left@[j]@ == right@[j]@,
        decreases 4 - i,
    {
        if left[i].as_str() != right[i].as_str() { return false; }
        i += 1;
    }
    true
}

pub fn startup_commands(produce: &[String], install: &[String], startup: &str, consumer: &str) -> (ok: bool)
    ensures ok == (same_command(produce@, install@) && produce@[2]@ == "."@ && produce@[3]@ == startup@
        && produce@[4]@ == "produce"@ && install@[4]@ == "install"@ && install@[5]@ == consumer@),
{
    common_command(produce, install) && produce[2].as_str() == "." && produce[3].as_str() == startup
        && produce[4].as_str() == "produce" && install[4].as_str() == "install" && install[5].as_str() == consumer
}

pub fn verification_command(produce: &[String], verify: &[String]) -> (ok: bool)
    ensures ok == (same_command(produce@, verify@) && verify@[4]@ == "verify"@),
{
    common_command(produce, verify) && verify[4].as_str() == "verify"
}


/// Return the already admitted declarations for this exact commit.
pub fn scoped_declarations<'a, T>(
    oid: &str, candidate_oid: &str, candidate: &'a T, base: Option<(&str, &'a T)>,
) -> (declarations: Option<&'a T>)
    ensures declarations == if oid@ == candidate_oid@ { Some(candidate) }
        else { match base {
            Some((base_oid, value)) if oid@ == base_oid@ => Some(value),
            _ => None,
        } },
{
    if equal_text(oid, candidate_oid) { return Some(candidate); }
    match base {
        Some((base_oid, value)) if equal_text(oid, base_oid) => Some(value),
        _ => None,
    }
}

#[verifier::inline]
pub open spec fn preparation(
    command: Seq<&str>, program: Seq<char>, script: Seq<char>, config: Seq<char>,
    schema: Seq<char>, prerequisites: Seq<&str>, verifier: Seq<char>,
    executor: Seq<char>, verifier_program: Seq<char>, projects: Seq<char>, expected_projects: Seq<char>,
) -> bool {
    command.len() == 4
        && command[0]@ == program && command[1]@ == script
        && command[2]@ == "."@ && command[3]@ == config
        && schema == "chrono-bootstrap/v1"@
        && prerequisites.len() == 1 && prerequisites[0]@ == verifier
        && executor == verifier_program && projects == expected_projects
}

pub fn matches_preparation(
    command: &Vec<&str>, program: &str, script: &str, config: &str,
    schema: &str, prerequisites: &Vec<&str>, verifier: &str,
    executor: &str, verifier_program: &str, projects: &str, expected_projects: &str,
) -> (matches: bool)
    ensures matches == preparation(command@, program@, script@, config@,
        schema@, prerequisites@, verifier@, executor@, verifier_program@, projects@, expected_projects@),
{
    command.len() == 4
        && equal_text(command[0], program) && equal_text(command[1], script)
        && equal_text(command[2], ".") && equal_text(command[3], config)
        && equal_text(schema, "chrono-bootstrap/v1")
        && prerequisites.len() == 1 && equal_text(prerequisites[0], verifier)
        && equal_text(executor, verifier_program) && equal_text(projects, expected_projects)
}

}
