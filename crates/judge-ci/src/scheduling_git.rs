//! Original fixed registry endpoints used for full scheduling.
#[cfg(not(verus_keep_ghost))]
use serde::{Deserialize, de::DeserializeOwned};
#[cfg(not(verus_keep_ghost))]
use serde_json::{Value, json};
#[cfg(not(verus_keep_ghost))]
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

#[cfg(not(verus_keep_ghost))]
#[derive(Debug, Deserialize)]
pub(crate) struct Snapshot {
    pub(crate) values: BTreeMap<String, Value>,
    pub(crate) effective_path: String,
    #[serde(default)]
    pub(crate) originals: BTreeMap<String, String>,
}

/// Bind scoped graph consumers to the judge table and check operations of this endpoint.
#[cfg(not(verus_keep_ghost))]
// verus-boundary 6d998749b510e3194ea368cf34a88cc7b5db46cef01ed971a5cb249c57188dcb Project the effective JSON config and look up the judge table requested by check_nodes. Preserve every binding and optional operation.
pub(crate) fn registered_check_nodes(snapshot: &Snapshot) -> Result<Vec<String>, String> {
    let config = snapshot.values.get(&snapshot.effective_path).map(|value| {
        let check = &value["canonical_check"];
        CheckConfig {
            judges: value["registries"]["judges"].as_str(),
            check: check["operation"].as_str(),
            local: check["inputs"]["local"]["operation"].as_str(),
            ci: check["inputs"]["ci"]["operation"].as_str(),
        }
    });
    check_nodes(config, |path| {
        snapshot.values.get(path).map(|document| {
            document["judges"].as_array().map(|bindings| {
                bindings
                    .iter()
                    .map(|binding| binding["id"].as_str())
                    .collect()
            })
        })
    })
}

/// Use the fixed registry snapshot for its configured FILEMAP; for a custom
/// root, request the sibling documents from the same runner endpoint.
#[cfg(not(verus_keep_ghost))]
// verus-boundary d44214046c2d99b89b0bdf66e776cbf41f41b665898c53d50a36d34f0608a5c6 Adapt the registered_filemap_matches result to native snapshot lookup and a fallible document reader.
pub(crate) fn scoped_filemap<T>(
    path: &str,
    registration: Option<&Snapshot>,
    read_sources: impl FnOnce() -> Result<BTreeMap<String, Value>, String>,
    project: impl FnOnce(&BTreeMap<String, Value>) -> Result<T, String>,
) -> Result<T, String> {
    if let Some(snapshot) = registration {
        let configured = snapshot
            .values
            .get(&snapshot.effective_path)
            .and_then(|config| config["registries"]["filemap"].as_str());
        if registered_filemap_matches(configured, path) {
            return project(&snapshot.values);
        }
    }
    project(&read_sources()?)
}

pub(crate) type InventoryTree = std::collections::BTreeMap<String, (String, String)>;

#[cfg(not(verus_keep_ghost))]
#[derive(Debug, Deserialize)]
pub(crate) struct FilemapView {
    pub(crate) filemap: Value,
    pub(crate) projects: Value,
    pub(crate) config: Option<Value>,
    file_origins: Option<BTreeMap<String, FileOrigin>>,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Debug, Deserialize)]
struct FileOrigin {
    path: String,
    pointer: String,
}

#[cfg(not(verus_keep_ghost))]
#[derive(Debug)]
pub(crate) struct FilemapReservations {
    declarations: Value,
    paths: BTreeSet<String>,
    projected_root: Value,
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 6e039da81dd03be3090fe23ab2f1693e02496348bd78716608c62d5b681cc006 Encode the project_view request, decode the registered view and expose origin pointers, native indices and projected rows to origin_paths and generated_rows.
pub(crate) fn project_filemap(
    path: &str,
    projects_path: &str,
    profile_path: Option<&str>,
    documents: &BTreeMap<String, Value>,
    tree: &InventoryTree,
    read: impl FnOnce(&str, &Value) -> Result<FilemapView, String>,
) -> Result<(FilemapView, Option<FilemapReservations>), String> {
    let mut input = json!({"path":path,"projects_path":projects_path,"documents":documents});
    if let Some(profile) = profile_path {
        input["config_path"] = json!(profile);
    }
    let root = documents
        .get(path)
        .map(|root| (root, root.get("reserved_files").is_some()));
    project_view(
        root,
        |operation, with_tree| {
            if with_tree {
                let modes: BTreeMap<_, _> =
                    tree.iter().map(|(file, (mode, _))| (file, mode)).collect();
                input["tree"] = json!(modes);
            }
            read(operation, &input)
        },
        |root, mut view: FilemapView| {
            let origins = projected_origins(
                view.filemap.get("reserved_files").is_some(),
                view.file_origins.take(),
            )?;
            let rows = origins
                .iter()
                .map(|(file, origin)| Origin {
                    file,
                    source: &origin.path,
                    pointer: origin.pointer.as_bytes(),
                })
                .collect::<Vec<_>>();
            let paths = origin_paths(&rows, path, tree, |bytes| {
                std::str::from_utf8(bytes)
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok())
                    .and_then(|i| root["reserved_files"].get(i))
                    .is_some()
            })
            .map_err(|file| {
                format!("E_FILEMAP_RESERVATION: invalid reservation origin for {file}")
            })?;

            let mut projected_root = root.clone();
            let declarations = projected_root
                .as_object_mut()
                .and_then(|root| root.remove("reserved_files"));
            let (declarations, files, projected_files) = projection_fields(
                declarations,
                projected_root["files"].as_array_mut(),
                view.filemap["files"].as_array(),
            )?;
            let projected = projected_files
                .iter()
                .map(|row| {
                    let path = match &row["path"] {
                        Value::String(s) => Some(s),
                        _ => None,
                    };
                    (path, row)
                })
                .collect::<Vec<_>>();
            files.extend(generated_rows(&projected, &paths).into_iter().cloned());
            Ok((
                view,
                FilemapReservations {
                    declarations,
                    paths,
                    projected_root,
                },
            ))
        },
    )
}

#[cfg(not(verus_keep_ghost))]
impl FilemapReservations {
    // verus-boundary 2e9b4bff051db9b9dcb3253694687b836b067bd5c00c22623ec867d747561076 Write a projected JSON root into the snapshot only at the registered_filemap_matches key.
    pub(crate) fn project_registration(&self, path: &str, registration: &mut Snapshot) {
        let configured =
            registration.values[&registration.effective_path]["registries"]["filemap"].as_str();
        if registered_filemap_matches(configured, path) {
            registration
                .values
                .insert(path.to_owned(), self.projected_root.clone());
        }
    }

    /// A delta involving reserved paths must use declarations already fixed in the base.
    // verus-boundary 72266eafc70c099d6d8885bdbd02591def3803a72aa517352740e1283e536e62 Compare the original JSON declarations and pass both reserved sets and trees to conflicting_reservation. Render the first changed path.
    pub(crate) fn check_delta(
        before: Option<&Self>,
        after: Option<&Self>,
        base: &InventoryTree,
        candidate: &InventoryTree,
    ) -> Result<(), String> {
        let same = before.map(|view| &view.declarations) == after.map(|view| &view.declarations);
        if let Some(path) = conflicting_reservation(
            same,
            before.map(|view| &view.paths),
            after.map(|view| &view.paths),
            base,
            candidate,
        ) {
            return Err(format!(
                "E_FILEMAP_RESERVATION: changed reserved path {path} requires unchanged base declarations"
            ));
        }
        Ok(())
    }
}

#[cfg(not(verus_keep_ghost))]
pub(crate) struct Inputs {
    pub(crate) previous: Snapshot,
    pub(crate) candidate: Snapshot,
    pub(crate) previous_tree: Option<InventoryTree>,
    pub(crate) candidate_tree: Option<InventoryTree>,
    pub(crate) observation: Value,
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary ce8dd6865d96a592233e019af119702cb8dfa710a6a1667a4be1cfd39b470fde Expose the tree and JSON paths to route_projection, then install the projected registration at the returned path.
pub(crate) fn route_documents(
    mut snapshot: Snapshot,
    tree: Option<&InventoryTree>,
    read: impl FnOnce(&str, &Value) -> Result<FilemapView, String>,
) -> Result<BTreeMap<String, Value>, String> {
    let source = tree.map(|tree| {
        let registries = &snapshot.values[&snapshot.effective_path]["registries"];
        (
            tree,
            registries["filemap"].as_str(),
            registries["projects"].as_str(),
        )
    });
    if let Some((path, reservations)) = route_projection(source, |path, projects, tree| {
        project_filemap(path, projects, None, &snapshot.values, tree, read)
            .map(|(_, reservations)| reservations)
    })? {
        reservations.project_registration(&path.to_owned(), &mut snapshot);
    }
    Ok(snapshot.values)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 9a32f9158afe3a9821f3b7ef88c78c756788ccc33c598605c4a71ccf638b80d2 Consume the native ordered Git map with Entry::into_inventory, propagating conversion errors.
pub(crate) fn inventory(entries: BTreeMap<String, Entry>) -> Result<InventoryTree, String> {
    entries
        .into_iter()
        .map(|(path, entry)| {
            let value = entry.into_inventory(&path)?;
            Ok((path, value))
        })
        .collect()
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary d9a1c4b80e1ca941fe310b40166c56b1e1d56d6030ecb75691280438bb7ccf9f Supply the native request result and child wait status to collected_inputs.
pub(crate) fn read(
    root: &Path,
    profile: &str,
    base: &str,
    candidate: &str,
) -> Result<Inputs, String> {
    let mut child = Command::new("chrono-harness")
        .env_remove(chrono_bulk::ENV)
        .current_dir(root)
        .arg("git-facts-v1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("start chrono-harness git-facts-v1: {e}"))?;
    let input = child.stdin.take().unwrap();
    let output = child.stdout.take().unwrap();
    let result = collect(input, BufReader::new(output), profile, base, candidate);
    let status = child
        .wait()
        .map_err(|e| e.to_string())
        .map(|status| (!status.success()).then(|| format!("chrono-harness git-facts-v1 {status}")));
    collected_inputs(result, status)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary e2ee8b058a5e8e3b9bb25ea9efa47bae298276a58e251b57aefc05f4db1af079 Exchange fixed runner frames through both_endpoints, read_if, request_tree and terminal_error. Decode the snapshot and tree entries.
pub(crate) fn collect(
    mut input: impl Write,
    mut output: impl BufRead,
    profile: &str,
    base: &str,
    candidate: &str,
) -> Result<Inputs, String> {
    #[derive(Deserialize)]
    struct Open {
        bound: bool,
    }

    let open: Open = exchange(
        &mut input,
        &mut output,
        json!({"mode":"config","config":profile,"base":base,"candidate":candidate}),
    )?;
    let verify = json!({"op":"verify-config","candidate":candidate});
    exchange::<()>(&mut input, &mut output, verify.clone())?;
    let pipes = RefCell::new((&mut input, &mut output));
    both_endpoints((), (), |endpoint, _| {
        let (input, output) = &mut *pipes.borrow_mut();
        exchange::<String>(
            *input,
            *output,
            json!({"op":"verify-tree","endpoint":endpoint}),
        )
        .map(|_| ())
    })?;
    let (previous, candidate): (Snapshot, Snapshot) = both_endpoints((), (), |endpoint, _| {
        let (input, output) = &mut *pipes.borrow_mut();
        exchange(
            *input,
            *output,
            json!({"op":"registry-snapshot","endpoint":endpoint}),
        )
    })?;
    let (previous_tree, candidate_tree) = both_endpoints(
        &previous,
        &candidate,
        |side, snapshot| -> Result<Option<InventoryTree>, String> {
            let config = snapshot
                .values
                .get(&snapshot.effective_path)
                .ok_or("missing effective registration config")?;
            let reserved = config["registries"]["filemap"]
                .as_str()
                .and_then(|path| snapshot.values.get(path))
                .is_some_and(|root| root.get("reserved_files").is_some());
            read_if(reserved, || {
                let (input, output) = &mut *pipes.borrow_mut();
                let entries: BTreeMap<String, Entry> = request_tree(side, |endpoint, retain| exchange(
                    *input, *output,
                    json!({"op":"tree-entries","endpoint":endpoint,"retain_output_modes":retain}),
                ))?;
                inventory(entries)
            }).transpose()
        },
    )?;
    exchange::<()>(&mut input, &mut output, verify)?;
    let observation: Value = exchange(&mut input, &mut output, json!({"op":"observation"}))?;
    drop(input);
    let trailing = !output.fill_buf().map_err(|e| e.to_string())?.is_empty();
    if let Some(error) = terminal_error(trailing, open.bound, observation.is_null()) {
        return Err(error.into());
    }
    Ok(Inputs {
        previous,
        candidate,
        previous_tree,
        candidate_tree,
        observation,
    })
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary be668438dadcc9ee767b0a985103ca0ab2d5b29474ca8f17d3d7b2ca2982ad96 Encode one JSON Git request, flush the pipe and deserialize one complete_line response.
fn exchange<T: DeserializeOwned>(
    input: &mut impl Write,
    output: &mut impl BufRead,
    request: Value,
) -> Result<T, String> {
    serde_json::to_writer(&mut *input, &request).map_err(|e| e.to_string())?;
    input
        .write_all(b"\n")
        .and_then(|()| input.flush())
        .map_err(|e| e.to_string())?;
    let mut frame = Vec::new();
    output
        .read_until(b'\n', &mut frame)
        .map_err(|e| e.to_string())?;
    if !crate::codec::complete_line(&frame) {
        return Err("E_PROTOCOL: incomplete Git facts response".into());
    }
    serde_json::from_slice::<Result<T, String>>(&frame).map_err(|e| e.to_string())?
}

#[cfg(not(verus_keep_ghost))]
pub struct Connection<I = ChildStdin, O = ChildStdout, C = Child> {
    pub(super) child: C,
    pub(super) wait: fn(&mut C) -> std::io::Result<std::process::ExitStatus>,
    pub(super) input: Option<I>,
    pub(super) output: BufReader<O>,
}
#[cfg(not(verus_keep_ghost))]
impl<I: Write, O: Read, C> Connection<I, O, C> {
    // verus-boundary 1ee4d6fc19547dfd125698d2966dcba5c5ed40c52266f42bdb7b9d66bece84bc Drain and wait for the Git child and translate close_error into its native process diagnostic.
    fn close(&mut self) -> Result<(), String> {
        self.input.take();
        let mut trailing = Vec::new();
        self.output
            .read_to_end(&mut trailing)
            .map_err(|e| e.to_string())?;
        let status = (self.wait)(&mut self.child).map_err(|e| e.to_string())?;
        match close_error(status.success(), trailing.len()) {
            Some(CloseError::Process) => Err(format!("chrono-harness git-facts-v1 {status}")),
            Some(CloseError::Trailing) => Err("E_PROTOCOL: trailing Git facts reply".into()),
            None => Ok(()),
        }
    }
    // verus-boundary 8187b902125c44e82019b31d3f55b1a85ae58860be9f67c905c3a484273e5e89 Borrow live child pipes for one exchange.
    fn call<T: DeserializeOwned>(&mut self, frame: Value) -> Result<T, String> {
        exchange(
            self.input.as_mut().ok_or("Git facts input closed")?,
            &mut self.output,
            frame,
        )
    }
}
#[cfg(not(verus_keep_ghost))]
impl<I, O, C> Drop for Connection<I, O, C> {
    // verus-boundary 9036b60f705090e56361677f9e8c292608e73f705a37fb2c14d241dd70188f40 Close child stdin and reap the OS process during drop.
    fn drop(&mut self) {
        self.input.take();
        let _ = (self.wait)(&mut self.child);
    }
}

#[cfg(not(verus_keep_ghost))]
#[derive(Default)]
pub struct Reader<S = Option<RefCell<Connection>>> {
    pub(super) root: PathBuf,
    pub(super) base: Option<String>,
    pub(super) candidate: String,
    pub(super) connection: S,
}
#[cfg(not(verus_keep_ghost))]
pub type Connected<I, O, C> = Reader<Option<RefCell<Connection<I, O, C>>>>;

#[cfg(not(verus_keep_ghost))]
// verus-boundary b135053f5a4d147853a745caf49c3b3704c9f96ed335731a31982b6b9bc2f338 Spawn the configured Git facts child, transferring its piped stdin and stdout to the connection.
pub(crate) fn spawn_git(
    command: &mut Command,
) -> std::io::Result<(Option<ChildStdin>, ChildStdout, Child)> {
    let mut child = command.spawn()?;
    Ok((child.stdin.take(), child.stdout.take().unwrap(), child))
}

#[cfg(not(verus_keep_ghost))]
impl<I: Write, O: Read, C> Connected<I, O, C> {
    // verus-boundary 7aa4d3ebff4b0a31d73ed7257cbaca647eb35cafc2df7668c50e54162615ddef Supply local canonicalization and PATH lookup to reader_program and connect the configured git-facts-v1 command to the typed pipes.
    pub fn open(
        root: &Path,
        base: Option<&str>,
        candidate: &str,
        header: Value,
        spawn: &dyn Fn(&mut Command) -> std::io::Result<(Option<I>, O, C)>,
        wait: fn(&mut C) -> std::io::Result<std::process::ExitStatus>,
    ) -> Result<(Self, Value), String> {
        let local = root.join(".chrono-harness/bin/chrono-harness");
        // The runner seals this path into the full collection request.
        let program = reader_program(
            local.is_file(),
            || local.canonicalize().map_err(|e| e.to_string()),
            || PathBuf::from("chrono-harness"),
        )?;
        let mut command = Command::new(&program);
        command
            .env_remove(chrono_bulk::ENV)
            .arg("exec-with-descriptors-v1")
            .arg(&program)
            .arg("git-facts-v1")
            .current_dir(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let (input, output, child) =
            spawn(&mut command).map_err(|e| format!("start git-facts-v1: {e}"))?;
        let mut connection = Connection {
            child,
            wait,
            input,
            output: BufReader::new(output),
        };
        let header = connection.call(header)?;
        Ok((
            Self {
                root: root.into(),
                base: base.map(str::to_owned),
                candidate: candidate.into(),
                connection: Some(RefCell::new(connection)),
            },
            header,
        ))
    }
}
#[cfg(not(verus_keep_ghost))]
impl<I: Write, O: Read, C> Reader<Option<RefCell<Connection<I, O, C>>>> {
    // verus-boundary 6fac60b00c06ce46bcf3520bb9267d77094f62ad4f805f6eabb4a2bc0594f69c Compare the root path and borrow the connection admitted by session_for for one typed exchange.
    pub(crate) fn call<T: DeserializeOwned>(&self, root: &Path, frame: Value) -> Result<T, String> {
        session_for(self.root == root, self.connection.as_ref())?
            .borrow_mut()
            .call(frame)
    }
    // verus-boundary 6f0f1b9489628be04956391843922ed966adb07c772c2a63b80aca58e2ce19bc Translate endpoint_name on the native Reader's commit strings to the Git facts error type.
    fn endpoint(&self, oid: &str) -> Result<&'static str, String> {
        endpoint_name(oid, &self.candidate, self.base.as_deref())
            .ok_or_else(|| "E_GIT_FACTS: unexpected commit".into())
    }
    // verus-boundary 2fc7675bff2bf8d8176af4f0a15960f55f77560b5f745ec6ee38c099bd42c5a4 Encode the verify-config frame and decode its unit response.
    pub fn verify_config(&self, root: &Path, candidate: &str) -> Result<(), String> {
        self.call(root, json!({"op":"verify-config","candidate":candidate}))
    }
    // verus-boundary 49034f9191dc79aedf747f1ada459786025f5ecb06b5081dda774bac2b7f745e Send verify-tree with the endpoint_name checked by Reader::endpoint.
    pub fn verify_oid(&self, root: &Path, oid: &str) -> Result<String, String> {
        self.call(
            root,
            json!({"op":"verify-tree","endpoint":self.endpoint(oid)?}),
        )
    }
    // verus-boundary 4bb22d2ecee419f684234ffaba9c32731b7334292de9e8d5d846dbdf2221d51a Fetch the typed registry-at reply from the checked Git endpoint.
    pub(crate) fn registry_snapshot(
        &self,
        root: &Path,
        oid: &str,
        config: &str,
    ) -> Result<Snapshot, String> {
        self.call(
            root,
            json!({"op":"registry-at","endpoint":self.endpoint(oid)?,"config":config}),
        )
    }
    // verus-boundary 5672e05d0b9ce0cd576e48334b41cb16019ec957184511031498173242ac901c Decode the filemap-at documents from the checked Git endpoint.
    pub fn filemap_sources(
        &self,
        root: &Path,
        oid: &str,
        path: &str,
    ) -> Result<BTreeMap<String, Value>, String> {
        #[derive(Deserialize)]
        struct Documents {
            values: BTreeMap<String, Value>,
        }
        let reply: Documents = self.call(
            root,
            json!({"op":"filemap-at","endpoint":self.endpoint(oid)?,"path":path}),
        )?;
        Ok(reply.values)
    }
    // verus-boundary 992f70921c059747c68a8767096610d243fd332af822067e51a93a1f743f1315 Request raw blob bytes for a checked commit and path.
    pub fn blob(&self, root: &Path, oid: &str, path: &str) -> Result<Vec<u8>, String> {
        self.endpoint(oid)?;
        self.call(root, json!({"op":"blob-bytes","commit":oid,"path":path}))
    }
    // verus-boundary 111ffc8dc2e45b5e9cfa5614a06b2c4263f91022cca2fcff36b2f108ba870c60 Send request_tree's endpoint and retain flag through the live Git facts session.
    pub(crate) fn tree(&self, root: &Path, oid: &str) -> Result<BTreeMap<String, Entry>, String> {
        request_tree(self.endpoint(oid)?, |endpoint, retain| {
            self.call(
                root,
                json!({"op":"tree-entries","endpoint":endpoint,"retain_output_modes":retain}),
            )
        })
    }
    // verus-boundary 1dc2ef73fd30b144740c06726483849674853fd3850a672b024eb1219852cdd8 Fetch parent OIDs for a commit checked by Reader::endpoint.
    pub fn parents(&self, root: &Path, oid: &str) -> Result<Vec<String>, String> {
        self.endpoint(oid)?;
        self.call(root, json!({"op":"parents","commit":oid}))
    }
    // verus-boundary da3a05736089028ca0a738dfd1989960b6db6b4f6ac8801811997e92664d1f2b Wire the artifact paths to checkout-excluding and decode its typed result.
    pub fn checkout<T: DeserializeOwned>(
        &self,
        root: &Path,
        artifacts: &[String],
    ) -> Result<T, String> {
        self.call(
            root,
            json!({"op":"checkout-excluding","artifacts":artifacts}),
        )
    }
    // verus-boundary a3d8dc4264782a7c386f14b993cac6cb28b4d0cb744752df71e8396c5fd999a4 Use read_if to observe only an open Git session and encode absence as JSON null.
    pub fn observation(&self) -> Result<Value, String> {
        read_if(self.connection.is_some(), || {
            self.call(&self.root, json!({"op":"observation"}))
        })
        .unwrap_or(Ok(Value::Null))
    }
    // verus-boundary ede20bbbb7820fddff2b5a6d58b448e553208681fbd2ddf993ac70d420442cf4 Pass the owned connection to close_session to drain and join its child.
    pub fn close(self) -> Result<(), String> {
        close_session(self.connection, |connection| {
            connection.into_inner().close()
        })
    }
    // verus-boundary d1848b82f1f388dc9f6b86a8a383ce375bcf1a220fc8ae2ad3315858f6481d73 Observe then close the session and apply closed_observation to preserve shutdown errors.
    pub fn finish(self) -> Result<Value, String> {
        let facts = self.observation();
        closed_observation(facts, self.close())
    }
}

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
pub(crate) struct Entry {
    pub mode: String,
    pub kind: String,
    pub oid: String,
}

#[cfg(not(verus_keep_ghost))]
impl Entry {
    // verus-boundary 3d52fdb4c9737a00baa7062af33029802d38c7bb710e274383d97c4faaaf728e Move native mode and OID after supported_entry or format a path-specific diagnostic.
    pub(crate) fn into_inventory(self, path: &str) -> Result<(String, String), String> {
        if !supported_entry(&self.mode, &self.kind, &self.oid) {
            return Err(format!(
                "unsupported tree entry {path}: {} {} {}",
                self.mode, self.kind, self.oid
            ));
        }
        Ok((self.mode, self.oid))
    }
}

#[cfg(verus_keep_ghost)]
use super::judge_request::{oid_format, valid_oid_bytes};
#[cfg(verus_keep_ghost)]
use super::verified_text::equal_text;
#[cfg(not(verus_keep_ghost))]
use crate::verified_collection::judge_request::valid_oid_bytes;
#[cfg(not(verus_keep_ghost))]
use crate::verified_collection::verified_text::equal_text;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::iter::IteratorSpec;
#[cfg(verus_keep_ghost)]
use vstd::string::StringSliceAdditionalSpecFns;

verus! {
/// Bind the selected registry and preserve both declaration order and duplicates.
fn node(prefix:&str, id:&str) -> (name:String)
    ensures name@ == prefix@ + id@,
{
    let mut name = prefix.to_string();
    name.push_str(id);
    name
}

fn judge_nodes(ids:&[Option<&str>]) -> (out:Result<Vec<String>,String>)
    ensures match out {
        Err(e) => ids@.contains(None) && e@ == "registered judge ID missing"@,
        Ok(nodes) => !ids@.contains(None) && nodes.len() == ids.len()
            && forall|i:int| 0 <= i < ids.len() ==> nodes@[i]@ == "judge:"@ + ids@[i].unwrap()@,
    },
{
    let mut nodes = Vec::new();
    for i in 0..ids.len()
        invariant nodes.len() == i,
            forall|j:int| 0 <= j < i ==> ids@[j].is_some() &&
                nodes@[j]@ == "judge:"@ + ids@[j].unwrap()@,
    {
        let Some(id) = ids[i] else { return Err("registered judge ID missing".to_string()); };
        nodes.push(node("judge:",id));
    }
    assert(!ids@.contains(None));
    Ok(nodes)
}

spec fn with_operation(names:Seq<String>, id:Option<&str>, out:Seq<String>) -> bool {
    match id {
        None => out == names,
        Some(s) => out.len() == names.len()+1 && out.drop_last() == names
            && out.last()@ == "operation:"@ + s@,
    }
}

fn add_operation(nodes:&mut Vec<String>, id:Option<&str>)
    ensures with_operation(old(nodes)@,id,final(nodes)@),
{
    if let Some(s) = id {
        nodes.push(node("operation:",s));
        assert(nodes@.drop_last() =~= old(nodes)@);
    }
}

struct CheckConfig<'a> {
    judges:Option<&'a str>,
    check:Option<&'a str>,
    local:Option<&'a str>,
    ci:Option<&'a str>,
}

type Bindings<'a> = Option<Option<Vec<Option<&'a str>>>>;

spec fn node_result(cfg:CheckConfig, bindings:Bindings, out:Result<Vec<String>,String>) -> bool {
    match bindings {
        None => out matches Err(e) && e@ == "missing registered judge document: "@ + cfg.judges.unwrap()@,
        Some(None) => out matches Err(e) && e@ == "judge bindings missing"@,
        Some(Some(ids)) => match out {
            Err(e) => ids@.contains(None) && e@ == "registered judge ID missing"@,
            Ok(nodes) => !ids@.contains(None) &&
                exists|judges:Seq<String>,check:Seq<String>,local:Seq<String>|
                    judges.len() == ids.len()
                    && (forall|i:int| 0 <= i < ids.len() ==> judges[i]@ == "judge:"@ + ids@[i].unwrap()@)
                    && #[trigger] with_operation(judges,cfg.check,check)
                    && #[trigger] with_operation(check,cfg.local,local)
                    && with_operation(local,cfg.ci,nodes@),
        },
    }
}

fn check_nodes<'a,F:FnOnce(&'a str)->Bindings<'a>>(config:Option<CheckConfig<'a>>, lookup:F)
    -> (out:Result<Vec<String>,String>)
    requires forall|s:&'a str| lookup.requires((s,)),
    ensures match config {
        None => out matches Err(e) && e@ == "missing effective registration config"@,
        Some(c) => match c.judges {
            None => out matches Err(e) && e@ == "missing judge registry path"@,
            Some(path) => exists|bindings:Bindings<'a>| #[trigger] lookup.ensures((path,),bindings)
                && node_result(c,bindings,out),
        },
    },
{
    let Some(c) = config else { return Err("missing effective registration config".to_string()); };
    let Some(path) = c.judges else { return Err("missing judge registry path".to_string()); };
    let bindings = lookup(path);
    let Some(rows) = bindings else { return Err(node("missing registered judge document: ",path)); };
    let Some(ids) = rows else { return Err("judge bindings missing".to_string()); };
    let mut nodes = judge_nodes(&ids)?;
    let ghost judges = nodes@;
    add_operation(&mut nodes,c.check);
    let ghost check = nodes@;
    add_operation(&mut nodes,c.local);
    let ghost local = nodes@;
    add_operation(&mut nodes,c.ci);
    assert(with_operation(judges,c.check,check) && with_operation(check,c.local,local));
    Ok(nodes)
}

/// Both full scheduling and the scoped reader request output modes only on the candidate.
fn request_tree<T,E,F:FnOnce(&'static str,bool)->Result<T,E>>(side:&'static str, read:F)
    -> (out:Result<T,E>)
    requires read.requires((side,side@ == "candidate"@)),
    ensures read.ensures((side,side@ == "candidate"@),out),
{
    read(side,side == "candidate")
}

/// A route without a tree already contains the complete registry. With a tree,
/// the projected replacement must be present and use this endpoint's own paths.
fn route_projection<'a,T,R,F:FnOnce(&'a str,&'a str,&'a T)->Result<Option<R>,String>>(
    source:Option<(&'a T,Option<&'a str>,Option<&'a str>)>, project:F,
) -> (out:Result<Option<(&'a str,R)>,String>)
    requires forall|path:&'a str,projects:&'a str,t:&'a T| project.requires((path,projects,t)),
    ensures match source {
        None => out == Ok::<_,String>(None),
        Some((tree,None,_)) => out matches Err(e) && e@ == "missing registered FILEMAP path"@,
        Some((tree,Some(_),None)) => out matches Err(e) && e@ == "missing registered projects path"@,
        Some((tree,Some(path),Some(projects))) => match out {
            Err(e) => project.ensures((path,projects,tree),Err(e))
                || (project.ensures((path,projects,tree),Ok(None)) &&
                    e@ == "missing projected FILEMAP reservations"@),
            Ok(Some((p,r))) => p == path && project.ensures((path,projects,tree),Ok(Some(r))),
            Ok(None) => false,
        },
    },
{
    let Some((tree,path,projects)) = source else { return Ok(None); };
    let Some(path) = path else { return Err("missing registered FILEMAP path".to_string()); };
    let Some(projects) = projects else { return Err("missing registered projects path".to_string()); };
    let Some(result) = project(path,projects,tree)? else {
        return Err("missing projected FILEMAP reservations".to_string());
    };
    Ok(Some((path,result)))
}

/// The registration operation, inclusion of modes, and processing of origins
/// are one decision. Propagate the first failure from the corresponding phase.
fn project_view<R,T,U,F:FnOnce(&'static str,bool)->Result<T,String>,P:FnOnce(R,T)->Result<(T,U),String>>(
    root:Option<(R,bool)>, read:F, finish:P,
) -> (out:Result<(T,Option<U>),String>)
    requires read.requires(("filemap-view-v1",false)),read.requires(("filemap-tree-view-v1",true)),
        forall|r:R,v:T| finish.requires((r,v)),
    ensures if root matches Some((_,true)) {
        let r = root.unwrap().0;
        match out {
            Err(e) => read.ensures(("filemap-tree-view-v1",true),Err(e))
                || exists|v:T| #[trigger] read.ensures(("filemap-tree-view-v1",true),Ok(v))
                    && finish.ensures((r,v),Err(e)),
            Ok((view,Some(res))) => exists|v:T| #[trigger] read.ensures(("filemap-tree-view-v1",true),Ok(v))
                && finish.ensures((r,v),Ok((view,res))),
            _ => false,
        }
    } else { match out {
        Err(e) => read.ensures(("filemap-view-v1",false),Err(e)),
        Ok((view,None)) => read.ensures(("filemap-view-v1",false),Ok(view)),
        _ => false,
    } },
{
    if let Some((root,true)) = root {
        let view = read("filemap-tree-view-v1",true)?;
        let (projected,reservations) = finish(root,view)?;
        Ok((projected,Some(reservations)))
    } else {
        Ok((read("filemap-view-v1",false)?,None))
    }
}

type Paths = std::collections::BTreeSet<String>;

struct Origin<'a> {
    file:&'a String,
    source:&'a str,
    pointer:&'a [u8],
}

spec fn reserved(row:Origin) -> bool {
    let prefix:&[u8] = b"/reserved_files/";
    row.pointer.starts_with(prefix)
}

#[verifier::prophetic]
spec fn origin_answer<'a,F:Fn(&'a [u8])->bool>(row:Origin<'a>,root:&str,tree:&InventoryTree,index:F,ok:bool) -> bool {
    let prefix:&[u8] = b"/reserved_files/";
    if !reserved(row) { ok } else {
        exists|bytes:&'a [u8],found:bool| #[trigger] index.ensures((bytes,),found)
            && bytes@ == row.pointer@.skip(prefix@.len() as int)
            && ok == (row.source@ == root@ && found &&
                tree.deep_view().contains_key(row.file@) &&
                (tree.deep_view()[row.file@].0 == "100644"@ || tree.deep_view()[row.file@].0 == "100755"@))
    }
}

fn origin_paths<'a,F:Fn(&'a [u8])->bool>(rows:&[Origin<'a>],root:&str,tree:&InventoryTree,index:F)
    -> (out:Result<Paths,&'a String>)
    requires forall|bytes:&'a [u8]| index.requires((bytes,)),
        vstd::std_specs::btree::btree_map_inv(tree),
        vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
    ensures match out {
        Err(file) => exists|i:int| 0 <= i < rows.len() && rows@[i].file == file
            && origin_answer(rows@[i],root,tree,index,false)
            && forall|j:int| 0 <= j < i ==> origin_answer(rows@[j],root,tree,index,true),
        Ok(paths) => vstd::std_specs::btree::btree_set_inv(&paths)
            && (forall|j:int| 0 <= j < rows.len() ==> origin_answer(rows@[j],root,tree,index,true))
            && (forall|name:Seq<char>| #[trigger] paths.deep_view().contains(name) <==>
                exists|i:int| 0 <= i < rows.len() && reserved(rows@[i]) && rows@[i].file@ == name),
    },
{
    let mut paths = Paths::new();
    let prefix:&[u8] = b"/reserved_files/";
    for i in 0..rows.len()
        invariant prefix@ == b"/reserved_files/"@,
            vstd::std_specs::btree::btree_map_inv(tree),
            vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(&paths),
            forall|bytes:&'a [u8]| index.requires((bytes,)),
            forall|j:int| 0 <= j < i ==> origin_answer(rows@[j],root,tree,index,true),
            forall|name:Seq<char>| #[trigger] paths.deep_view().contains(name) <==>
                exists|j:int| 0 <= j < i && reserved(rows@[j]) && rows@[j].file@ == name,
    {
        let row = &rows[i];
        if row.pointer.starts_with(prefix) {
            let (_,bytes) = row.pointer.split_at(prefix.len());
            let found = index(bytes);
            let mode = match tree.get(row.file) { Some((m,_)) => Some(m.as_str()), None => None };
            if !valid_origin(row.source,root,found,mode) {
                assert(origin_answer(*row,root,tree,index,false));
                return Err(row.file);
            }
            paths.insert(row.file.clone());
        }
        assert(origin_answer(*row,root,tree,index,true));
    }
    Ok(paths)
}

type Projected<'a,T> = (Option<&'a String>,&'a T);

spec fn generated<T>(row:Projected<T>,paths:Set<Seq<char>>) -> bool {
    row.0 matches Some(file) && paths.contains(file@)
}

/// Registration already combined shards. Only generated rows belong in the
/// literal root. Keep the projected order, including repeated generated rows.
fn generated_rows<'a,T>(rows:&[Projected<'a,T>], paths:&Paths) -> (out:Vec<&'a T>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(paths),
    ensures out@ == rows@.filter(|r:Projected<T>| generated(r,paths.deep_view()))
        .map_values(|r:Projected<T>| r.1),
{
    let mut out = Vec::new();
    let ghost keep = |r:Projected<T>| generated(r,paths.deep_view());
    for i in 0..rows.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(paths),
            keep == (|r:Projected<T>| generated(r,paths.deep_view())),
            out@ == rows@.take(i as int).filter(keep).map_values(|r:Projected<T>| r.1),
    {
        let row = rows[i];
        proof {
            assert(rows@.take(i+1) =~= rows@.take(i as int).push(row));
            rows@.take(i as int).lemma_filter_push(row,keep);
        }
        if let Some(file) = row.0 {
            if paths.contains(file) { out.push(row.1); }
        }
        assert(out@ =~= rows@.take(i+1).filter(keep).map_values(|r:Projected<T>| r.1));
    }
    assert(rows@.take(rows.len() as int) =~= rows@);
    out
}

fn projection_fields<D,T,U>(declarations:Option<D>, literal:Option<T>, projected:Option<U>)
    -> (out:Result<(D,T,U),&'static str>)
    ensures out == match (declarations,literal,projected) {
        (None,_,_) => Err("E_FILEMAP_RESERVATION: missing root declarations"),
        (_,None,_) => Err("E_FILEMAP_RESERVATION: missing root files"),
        (_,_,None) => Err("E_FILEMAP_RESERVATION: missing projected files"),
        (Some(d),Some(t),Some(u)) => Ok((d,t,u)),
    },
{
    let Some(d) = declarations else { return Err("E_FILEMAP_RESERVATION: missing root declarations"); };
    let Some(t) = literal else { return Err("E_FILEMAP_RESERVATION: missing root files"); };
    let Some(u) = projected else { return Err("E_FILEMAP_RESERVATION: missing projected files"); };
    Ok((d,t,u))
}

/// Read the matching endpoint with its own inputs. A base failure stops this phase.
pub fn both_endpoints<A,T,E,F:Fn(&'static str,A)->Result<T,E>>(base:A, candidate:A, read:F)
    -> (out:Result<(T,T),E>)
    requires read.requires(("base",base)), read.requires(("candidate",candidate)),
    ensures match out {
        Ok((before,after)) => read.ensures(("base",base),Ok(before))
            && read.ensures(("candidate",candidate),Ok(after)),
        Err(e) => read.ensures(("base",base),Err(e)) ||
            ((exists|before:T| read.ensures(("base",base),Ok(before)))
                && read.ensures(("candidate",candidate),Err(e))),
    },
{
    let before = read("base",base)?;
    let after = read("candidate",candidate)?;
    Ok((before,after))
}

/// A failed wait is terminal. Otherwise keep a concrete exchange error over a bad exit.
pub fn collected_inputs<T,E>(inputs:Result<T,E>, wait:Result<Option<E>,E>) -> (out:Result<T,E>)
    ensures out == match wait {
        Err(e) => Err(e),
        Ok(status) => match inputs {
            Err(e) => Err(e),
            Ok(v) => match status { Some(e) => Err(e), None => Ok(v) },
        },
    },
{
    let failed = wait?;
    let value = inputs?;
    if let Some(e) = failed { return Err(e); }
    Ok(value)
}

pub fn reader_program<T,E,L:FnOnce()->Result<T,E>,P:FnOnce()->T>(
    installed:bool, local:L, search:P,
) -> (out:Result<T,E>)
    requires installed ==> local.requires(()), !installed ==> search.requires(()),
    ensures if installed { local.ensures((),out) }
        else { out matches Ok(p) && search.ensures((),p) },
{
    if installed { local() } else { Ok(search()) }
}

pub fn session_for<T>(same_root:bool, connection:Option<T>) -> (out:Result<T,&'static str>)
    ensures out == if !same_root { Err("E_GIT_FACTS: unexpected root") }
        else { match connection { None => Err("Git facts session not open"), Some(c) => Ok(c) } },
{
    if !same_root { return Err("E_GIT_FACTS: unexpected root"); }
    match connection { Some(c) => Ok(c), None => Err("Git facts session not open") }
}

pub fn close_session<C,E,F:FnOnce(C)->Result<(),E>>(connection:Option<C>, close:F)
    -> (out:Result<(),E>)
    requires forall|c:C| connection == Some(c) ==> close.requires((c,)),
    ensures match connection { Some(c) => close.ensures((c,),out), None => out == Ok(()) },
{
    if let Some(c) = connection { close(c)?; }
    Ok(())
}

pub fn closed_observation<T,E>(facts:Result<T,E>, closed:Result<(),E>) -> (out:Result<T,E>)
    ensures out == match closed { Ok(()) => facts, Err(e) => Err(e) },
{
    closed?;
    facts
}

pub fn read_if<T,E,F: FnOnce() -> Result<T,E>>(reserved: bool, read: F)
    -> (tree: Option<Result<T,E>>)
    requires reserved ==> read.requires(()),
    ensures match tree { None => !reserved, Some(reply) => reserved && read.ensures((), reply) },
{
    if reserved { Some(read()) } else { None }
}

pub fn projected_origins<T>(unconsumed: bool, origins: Option<T>) -> (result: Result<T,&'static str>)
    ensures result == if unconsumed { Err("E_FILEMAP_RESERVATION: tree view did not consume reserved_files") }
        else { match origins { Some(values) => Ok(values), None => Err("E_FILEMAP_RESERVATION: missing file origins") } },
{
    if unconsumed { return Err("E_FILEMAP_RESERVATION: tree view did not consume reserved_files"); }
    match origins { Some(values) => Ok(values), None => Err("E_FILEMAP_RESERVATION: missing file origins") }
}

pub fn regular_blob_mode(mode: &str) -> (ok: bool)
    ensures ok == (mode@ == "100644"@ || mode@ == "100755"@),
{
    mode == "100644" || mode == "100755"
}

pub fn supported_entry(mode: &str, kind: &str, oid: &str) -> (ok: bool)
    ensures ok == ((kind@ == "blob"@ && (mode@ == "100644"@ || mode@ == "100755"@ || mode@ == "120000"@))
        || (kind@ == "commit"@ && mode@ == "160000"@ && oid_format(oid.spec_bytes()))),
{
    (kind == "blob" && (regular_blob_mode(mode) || mode == "120000"))
        || (kind == "commit" && mode == "160000" && valid_oid_bytes(oid.as_bytes()))
}

pub fn valid_origin(origin: &str, path: &str, indexed: bool, mode: Option<&str>) -> (ok: bool)
    ensures ok == (origin@ == path@ && indexed && (mode matches Some(m) && (m@ == "100644"@ || m@ == "100755"@))),
{
    origin == path && indexed && match mode { Some(m) => regular_blob_mode(m), None => false }
}

pub fn endpoint_name(oid: &str, candidate: &str, base: Option<&str>) -> (side: Option<&'static str>)
    ensures side == if oid@ == candidate@ { Some("candidate") }
        else if base matches Some(b) && oid@ == b@ { Some("base") } else { None },
{
    if oid == candidate { Some("candidate") }
    else { match base { Some(b) if oid == b => Some("base"), _ => None } }
}

spec fn changed(base:&InventoryTree,candidate:&InventoryTree,path:&String) -> bool {
    let a = base.deep_view();
    let b = candidate.deep_view();
    a.contains_key(path@) != b.contains_key(path@) ||
        (a.contains_key(path@) && a[path@] != b[path@])
}

fn tree_change(base:&InventoryTree,candidate:&InventoryTree,path:&String) -> (different:bool)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(base),vstd::std_specs::btree::btree_map_inv(candidate),
    ensures different == changed(base,candidate,path),
{
    match (base.get(path),candidate.get(path)) {
        (None,None) => false,
        (Some(a),Some(b)) => !equal_text(&a.0,&b.0) || !equal_text(&a.1,&b.1),
        _ => true,
    }
}

spec fn first_in<'a>(rows:Seq<&'a String>,base:&InventoryTree,candidate:&InventoryTree,out:Option<&'a String>) -> bool {
    match out {
        None => forall|i:int| 0 <= i < rows.len() ==> !changed(base,candidate,rows[i]),
        Some(p) => exists|i:int| 0 <= i < rows.len() && p == rows[i] && changed(base,candidate,p)
            && forall|j:int| 0 <= j < i ==> !changed(base,candidate,rows[j]),
    }
}

spec fn scanned<'a>(paths:Option<&'a Paths>,base:&InventoryTree,candidate:&InventoryTree,out:Option<&'a String>) -> bool {
    match paths {
        None => out.is_none(),
        Some(set) => exists|rows:Seq<&'a String>| rows.unref().to_set() == set@
            && vstd::std_specs::btree::increasing_seq(rows)
            && #[trigger] first_in(rows,base,candidate,out),
    }
}

fn first_change<'a>(paths:Option<&'a Paths>,base:&InventoryTree,candidate:&InventoryTree)
    -> (out:Option<&'a String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(base),vstd::std_specs::btree::btree_map_inv(candidate),
        paths matches Some(set) ==> vstd::std_specs::btree::btree_set_inv(set),
    ensures scanned(paths,base,candidate,out),
{
    let Some(set) = paths else { return None; };
    let mut iter = set.iter();
    let ghost rows = iter.remaining();
    let mut i = 0;
    while i < set.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(base),vstd::std_specs::btree::btree_map_inv(candidate),
            paths == Some(set), iter.remaining() == rows.skip(i as int), i <= rows.len() == set.len(),
            rows.unref().to_set() == set@, vstd::std_specs::btree::increasing_seq(rows),
            forall|j:int| 0 <= j < i ==> !changed(base,candidate,rows[j]),
        decreases set.len() - i,
    {
        let path = iter.next().unwrap();
        assert(path == rows[i as int]);
        if tree_change(base,candidate,path) {
            assert(first_in(rows,base,candidate,Some(path)));
            return Some(path);
        }
        i += 1;
        assert(iter.remaining() =~= rows.skip(i as int));
    }
    assert(first_in(rows,base,candidate,None));
    None
}

/// A declaration change is allowed only if neither endpoint reserved a changed
/// path. Report the first path of the old set before looking at the new one.
fn conflicting_reservation<'a>(same:bool,before:Option<&'a Paths>,after:Option<&'a Paths>,
    base:&InventoryTree,candidate:&InventoryTree) -> (out:Option<&'a String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(base),vstd::std_specs::btree::btree_map_inv(candidate),
        before matches Some(set) ==> vstd::std_specs::btree::btree_set_inv(set),
        after matches Some(set) ==> vstd::std_specs::btree::btree_set_inv(set),
    ensures if same { out.is_none() } else {
        (out.is_some() && scanned(before,base,candidate,out)) ||
            (scanned(before,base,candidate,None) && scanned(after,base,candidate,out))
    },
{
    if same { return None; }
    if let Some(path) = first_change(before,base,candidate) { return Some(path); }
    first_change(after,base,candidate)
}

pub enum CloseError { Process, Trailing }

/// Process failure takes precedence over unexpected bytes.
pub fn close_error(success: bool, trailing: usize) -> (error: Option<CloseError>)
    ensures error == if !success { Some(CloseError::Process) } else if trailing > 0 { Some(CloseError::Trailing) } else { None },
{
    if !success { Some(CloseError::Process) } else if trailing != 0 { Some(CloseError::Trailing) } else { None }
}

/// Cached documents are valid only for the exact registered root.
pub fn registered_filemap_matches(configured: Option<&str>, path: &str) -> (matches: bool)
    ensures matches == match configured { Some(root) => root@ == path@, None => false },
{
    match configured {
        Some(root) => equal_text(root, path),
        None => false,
    }
}
pub fn terminal_error(trailing: bool, bound: bool, null_facts: bool) -> (error: Option<&'static str>)
    ensures error == if trailing { Some("E_PROTOCOL: trailing Git facts response") }
        else if bound == null_facts { Some("E_GIT_FACTS: session returned a different binding") }
        else { None },
{
    if trailing { Some("E_PROTOCOL: trailing Git facts response") }
    else if bound == null_facts { Some("E_GIT_FACTS: session returned a different binding") }
    else { None }
}
}
