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
pub(crate) fn registered_check_nodes(snapshot: &Snapshot) -> Result<Vec<String>, String> {
    let config = snapshot
        .values
        .get(&snapshot.effective_path)
        .ok_or("missing effective registration config")?;
    let judges_path = config["registries"]["judges"]
        .as_str()
        .ok_or("missing judge registry path")?;
    let judges = snapshot
        .values
        .get(judges_path)
        .ok_or_else(|| format!("missing registered judge document: {judges_path}"))?;
    let mut nodes = Vec::new();
    for binding in judges["judges"]
        .as_array()
        .ok_or("judge bindings missing")?
    {
        let judge = binding["id"]
            .as_str()
            .ok_or("registered judge ID missing")?;
        nodes.push(format!("judge:{judge}"));
    }
    let check = &config["canonical_check"];
    for declaration in [check, &check["inputs"]["local"], &check["inputs"]["ci"]] {
        if let Some(operation) = declaration["operation"].as_str() {
            nodes.push(format!("operation:{operation}"));
        }
    }
    Ok(nodes)
}

/// Use the fixed registry snapshot for its configured FILEMAP; for a custom
/// root, request the sibling documents from the same runner endpoint.
#[cfg(not(verus_keep_ghost))]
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

#[cfg(not(verus_keep_ghost))]
pub(crate) type InventoryTree = BTreeMap<String, (String, String)>;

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
    let Some(root) = documents
        .get(path)
        .filter(|root| root.get("reserved_files").is_some())
    else {
        return Ok((read("filemap-view-v1", &input)?, None));
    };
    let modes: BTreeMap<_, _> = tree.iter().map(|(path, (mode, _))| (path, mode)).collect();
    input["tree"] = json!(modes);
    let mut view = read("filemap-tree-view-v1", &input)?;
    if view.filemap.get("reserved_files").is_some() {
        return Err("E_FILEMAP_RESERVATION: tree view did not consume reserved_files".into());
    }
    let origins = view
        .file_origins
        .take()
        .ok_or("E_FILEMAP_RESERVATION: missing file origins")?;
    let mut paths = BTreeSet::new();
    for (file, origin) in origins {
        if let Some(index) = origin.pointer.strip_prefix("/reserved_files/") {
            if origin.path != path
                || index
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| root["reserved_files"].get(i))
                    .is_none()
                || !tree
                    .get(&file)
                    .is_some_and(|(mode, _)| regular_blob_mode(mode))
            {
                return Err(format!(
                    "E_FILEMAP_RESERVATION: invalid reservation origin for {file}"
                ));
            }
            paths.insert(file);
        }
    }

    // The document endpoints compose shards themselves. Append only generated
    // rows to the root copy, preserving all original literal rows and shards.
    let mut projected_root = root.clone();
    let declarations = projected_root
        .as_object_mut()
        .and_then(|root| root.remove("reserved_files"))
        .ok_or("E_FILEMAP_RESERVATION: missing root declarations")?;
    let files = projected_root["files"]
        .as_array_mut()
        .ok_or("E_FILEMAP_RESERVATION: missing root files")?;
    let projected_files = view.filemap["files"]
        .as_array()
        .ok_or("E_FILEMAP_RESERVATION: missing projected files")?;
    files.extend(
        projected_files
            .iter()
            .filter(|row| {
                row["path"]
                    .as_str()
                    .is_some_and(|file| paths.contains(file))
            })
            .cloned(),
    );
    Ok((
        view,
        Some(FilemapReservations {
            declarations,
            paths,
            projected_root,
        }),
    ))
}

#[cfg(not(verus_keep_ghost))]
impl FilemapReservations {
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
    pub(crate) fn check_delta(
        before: Option<&Self>,
        after: Option<&Self>,
        base: &InventoryTree,
        candidate: &InventoryTree,
    ) -> Result<(), String> {
        if before.map(|view| &view.declarations) == after.map(|view| &view.declarations) {
            return Ok(());
        }
        if let Some(path) = before
            .into_iter()
            .chain(after)
            .flat_map(|view| &view.paths)
            .find(|path| base.get(*path) != candidate.get(*path))
        {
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
pub(crate) fn route_documents(
    mut snapshot: Snapshot,
    tree: Option<&InventoryTree>,
    read: impl FnOnce(&str, &Value) -> Result<FilemapView, String>,
) -> Result<BTreeMap<String, Value>, String> {
    if let Some(tree) = tree {
        let registries = &snapshot.values[&snapshot.effective_path]["registries"];
        let path = registries["filemap"]
            .as_str()
            .ok_or("missing registered FILEMAP path")?
            .to_owned();
        let projects = registries["projects"]
            .as_str()
            .ok_or("missing registered projects path")?;
        let (_, reservations) =
            project_filemap(&path, projects, None, &snapshot.values, tree, read)?;
        reservations
            .ok_or("missing projected FILEMAP reservations")?
            .project_registration(&path, &mut snapshot);
    }
    Ok(snapshot.values)
}

#[cfg(not(verus_keep_ghost))]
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
pub(crate) fn read(
    root: &Path,
    profile: &str,
    base: &str,
    candidate: &str,
) -> Result<Inputs, String> {
    let mut child = Command::new("chrono-harness")
        .current_dir(root)
        .arg("git-facts-v1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("start chrono-harness git-facts-v1: {e}"))?;
    let input = child.stdin.take().unwrap();
    let output = child.stdout.take().unwrap();
    let result = collect(input, BufReader::new(output), profile, base, candidate);
    let status = child.wait().map_err(|e| e.to_string())?;
    let inputs = result?;
    if !status.success() {
        return Err(format!("chrono-harness git-facts-v1 {status}"));
    }
    Ok(inputs)
}

#[cfg(not(verus_keep_ghost))]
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
    for endpoint in ["base", "candidate"] {
        exchange::<String>(
            &mut input,
            &mut output,
            json!({"op":"verify-tree","endpoint":endpoint}),
        )?;
    }
    let mut snapshot = |endpoint| {
        exchange(
            &mut input,
            &mut output,
            json!({"op":"registry-snapshot","endpoint":endpoint}),
        )
    };
    let previous: Snapshot = snapshot("base")?;
    let candidate: Snapshot = snapshot("candidate")?;
    let mut reserved_tree = |side: &str,
                             snapshot: &Snapshot|
     -> Result<Option<InventoryTree>, String> {
        let config = snapshot
            .values
            .get(&snapshot.effective_path)
            .ok_or("missing effective registration config")?;
        let reserved = config["registries"]["filemap"]
            .as_str()
            .and_then(|path| snapshot.values.get(path))
            .is_some_and(|root| root.get("reserved_files").is_some());
        if !reserved {
            return Ok(None);
        }
        let entries: BTreeMap<String, Entry> = exchange(
            &mut input,
            &mut output,
            json!({"op":"tree-entries","endpoint":side,"retain_output_modes":side == "candidate"}),
        )?;
        inventory(entries).map(Some)
    };
    let previous_tree = reserved_tree("base", &previous)?;
    let candidate_tree = reserved_tree("candidate", &candidate)?;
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
struct Connection {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}
#[cfg(not(verus_keep_ghost))]
impl Connection {
    fn close(&mut self) -> Result<(), String> {
        self.input.take();
        let mut trailing = Vec::new();
        self.output
            .read_to_end(&mut trailing)
            .map_err(|e| e.to_string())?;
        let status = self.child.wait().map_err(|e| e.to_string())?;
        if !status.success() {
            return Err(format!("chrono-harness git-facts-v1 {status}"));
        }
        if !trailing.is_empty() {
            return Err("E_PROTOCOL: trailing Git facts reply".into());
        }
        Ok(())
    }
    fn call<T: DeserializeOwned>(&mut self, frame: Value) -> Result<T, String> {
        exchange(
            self.input.as_mut().ok_or("Git facts input closed")?,
            &mut self.output,
            frame,
        )
    }
}
#[cfg(not(verus_keep_ghost))]
impl Drop for Connection {
    fn drop(&mut self) {
        self.input.take();
        let _ = self.child.wait();
    }
}

#[cfg(not(verus_keep_ghost))]
#[derive(Default)]
pub(crate) struct Reader {
    root: PathBuf,
    base: Option<String>,
    candidate: String,
    connection: Option<RefCell<Connection>>,
}
#[cfg(not(verus_keep_ghost))]
impl Reader {
    pub fn open(
        root: &Path,
        base: Option<&str>,
        candidate: &str,
        header: Value,
    ) -> Result<(Self, Value), String> {
        let local = root.join(".chrono-harness/bin/chrono-harness");
        let program = if local.is_file() {
            // The runner seals its executable path into full collection requests.
            // Launch the installed file so the path agrees with the later admission check.
            local.canonicalize().map_err(|e| e.to_string())?
        } else {
            PathBuf::from("chrono-harness")
        };
        let mut command = Command::new(&program);
        command
            .arg("exec-with-descriptors-v1")
            .arg(&program)
            .arg("git-facts-v1")
            .current_dir(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut child = command
            .spawn()
            .map_err(|e| format!("start git-facts-v1: {e}"))?;
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut connection = Connection {
            child,
            input,
            output,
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
    pub(crate) fn call<T: DeserializeOwned>(&self, root: &Path, frame: Value) -> Result<T, String> {
        if self.root != root {
            return Err("E_GIT_FACTS: unexpected root".into());
        }
        self.connection
            .as_ref()
            .ok_or("Git facts session not open")?
            .borrow_mut()
            .call(frame)
    }
    fn endpoint(&self, oid: &str) -> Result<&'static str, String> {
        if oid == self.candidate {
            Ok("candidate")
        } else if Some(oid) == self.base.as_deref() {
            Ok("base")
        } else {
            Err("E_GIT_FACTS: unexpected commit".into())
        }
    }
    pub fn verify_config(&self, root: &Path, candidate: &str) -> Result<(), String> {
        self.call(root, json!({"op":"verify-config","candidate":candidate}))
    }
    pub fn verify_oid(&self, root: &Path, oid: &str) -> Result<String, String> {
        self.call(
            root,
            json!({"op":"verify-tree","endpoint":self.endpoint(oid)?}),
        )
    }
    pub fn registry_snapshot(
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
    pub fn blob(&self, root: &Path, oid: &str, path: &str) -> Result<Vec<u8>, String> {
        self.endpoint(oid)?;
        self.call(root, json!({"op":"blob-bytes","commit":oid,"path":path}))
    }
    pub fn tree(&self, root: &Path, oid: &str) -> Result<BTreeMap<String, Entry>, String> {
        self.call(
            root,
            json!({"op":"tree-entries","endpoint":self.endpoint(oid)?,"retain_output_modes":oid == self.candidate}),
        )
    }
    pub fn parents(&self, root: &Path, oid: &str) -> Result<Vec<String>, String> {
        self.endpoint(oid)?;
        self.call(root, json!({"op":"parents","commit":oid}))
    }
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
    pub fn observation(&self) -> Result<Value, String> {
        match self.connection {
            None => Ok(Value::Null),
            Some(_) => self.call(&self.root, json!({"op":"observation"})),
        }
    }
    pub fn close(self) -> Result<(), String> {
        if let Some(connection) = self.connection {
            connection.into_inner().close()?;
        }
        Ok(())
    }
    pub fn finish(self) -> Result<Value, String> {
        let facts = self.observation();
        self.close()?;
        facts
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
pub(crate) fn regular_blob_mode(mode: &str) -> bool {
    matches!(mode, "100644" | "100755")
}

#[cfg(not(verus_keep_ghost))]
impl Entry {
    pub(crate) fn into_inventory(self, path: &str) -> Result<(String, String), String> {
        let supported = match (self.mode.as_str(), self.kind.as_str()) {
            (mode, "blob") => regular_blob_mode(mode) || mode == "120000",
            ("160000", "commit") => crate::full_oid(&self.oid).is_ok(),
            _ => false,
        };
        if !supported {
            return Err(format!(
                "unsupported tree entry {path}: {} {} {}",
                self.mode, self.kind, self.oid
            ));
        }
        Ok((self.mode, self.oid))
    }
}

#[cfg(verus_keep_ghost)]
use super::verified_text::equal_text;
#[cfg(not(verus_keep_ghost))]
use crate::verified_collection::verified_text::equal_text;
use vstd::prelude::*;
verus! {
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
