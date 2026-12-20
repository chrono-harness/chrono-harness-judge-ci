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
// verus-boundary e34f06e3199b5b0a11186ae73f0f6c8346270a5c5392481482b0e17c4376863f Decode the effective config and judge registry into the scoped graph's wire node names.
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
// verus-boundary 1cd981090e49784b2611502a1bce5c44394d0fe74d39a6f341f7507ed6c7979e Invoke the registered JSON projection and resolve native origin pointers and tree entries through projected_origins and valid_origin.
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
    let origins = projected_origins(
        view.filemap.get("reserved_files").is_some(),
        view.file_origins.take(),
    )?;
    let mut paths = BTreeSet::new();
    for (file, origin) in origins {
        if let Some(index) = origin.pointer.strip_prefix("/reserved_files/") {
            let index_exists = index
                .parse::<usize>()
                .ok()
                .and_then(|i| root["reserved_files"].get(i))
                .is_some();
            let mode = tree.get(&file).map(|(mode, _)| mode.as_str());
            if !valid_origin(&origin.path, path, index_exists, mode) {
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
    // verus-boundary f6182948bea7e2d368a0557faf2664284f90edcbe3b7f808ddf68b1d6cff2d68 Look up changed tree rows over native reservation sets for conflicting_reservation and format the offending path.
    pub(crate) fn check_delta(
        before: Option<&Self>,
        after: Option<&Self>,
        base: &InventoryTree,
        candidate: &InventoryTree,
    ) -> Result<(), String> {
        let same = before.map(|view| &view.declarations) == after.map(|view| &view.declarations);
        let changed = || {
            before
                .into_iter()
                .chain(after)
                .flat_map(|view| &view.paths)
                .find(|path| base.get(*path) != candidate.get(*path))
        };
        if let Some(path) = conflicting_reservation(same, changed) {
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
// verus-boundary ff461c06f812b6de450ab6d6533893a82bb408927fcadaa74a9c5d4b29eeb3ae Load and project optional tree-backed FILEMAP documents through the registered JSON reader.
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
// verus-boundary 7ff943fde0eb66b5822fa7c777245bbd15504d9578eb284933c2c75f017f7a5d Spawn the Git facts subprocess and wait for its exit after consuming collect.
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
// verus-boundary 2488ed2f98a5171700e0d1b87b2c176116f2625c62cfbfc325e3cf0dd382f129 Exchange runner frames over paired streams using reservation_tree for conditional inventory reads and terminal_error to admit the final observation.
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
    let mut reserved_tree =
        |side: &str, snapshot: &Snapshot| -> Result<Option<InventoryTree>, String> {
            let config = snapshot
                .values
                .get(&snapshot.effective_path)
                .ok_or("missing effective registration config")?;
            let reserved = config["registries"]["filemap"]
                .as_str()
                .and_then(|path| snapshot.values.get(path))
                .is_some_and(|root| root.get("reserved_files").is_some());
            reservation_tree(reserved, || {
        let entries: BTreeMap<String, Entry> = exchange(
            &mut input,
            &mut output,
            json!({"op":"tree-entries","endpoint":side,"retain_output_modes":side == "candidate"}),
        )?;
        inventory(entries)
        }).transpose()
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
struct Connection {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}
#[cfg(not(verus_keep_ghost))]
impl Connection {
    // verus-boundary d17ba1a1a92e8b0e4df7c51d7ddfabae26cdda05d8315a511fec1c4be5dbfd1e Drain and wait for the Git child and translate close_error into its native process diagnostic.
    fn close(&mut self) -> Result<(), String> {
        self.input.take();
        let mut trailing = Vec::new();
        self.output
            .read_to_end(&mut trailing)
            .map_err(|e| e.to_string())?;
        let status = self.child.wait().map_err(|e| e.to_string())?;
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
impl Drop for Connection {
    // verus-boundary 71f727d349baa2c82f22ecd80625818434b45ecb45234b494e3b56e0a08f16b4 Close child stdin and reap the OS process during drop.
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
    // verus-boundary 5c12cebb1ed19526d7161e6a151420229e1bcdf1e639b5c0b8ba943e7d09d93d Resolve the installed executable and transfer Git descriptors to the live child session.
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
    // verus-boundary 3cbdf077444f95c6512aa0205333d312d0bc92d02791820b187d1296b011f247 Check the native root Path and borrow the connection for one typed Git exchange.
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
    // verus-boundary 448da36dc06f5dcdb4d2b33984bdaa5d6f958e61ea7d185559dcd46fcb5bda54 Fetch the typed registry-at reply from the checked Git endpoint.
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
    // verus-boundary ca383bcf3ba0015f200e990478eec16c49ca98652b1e23fcb9a191a39c1a6e1c Request tree-entries from a checked endpoint with the candidate output mode flag.
    pub fn tree(&self, root: &Path, oid: &str) -> Result<BTreeMap<String, Entry>, String> {
        self.call(
            root,
            json!({"op":"tree-entries","endpoint":self.endpoint(oid)?,"retain_output_modes":oid == self.candidate}),
        )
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
    // verus-boundary 253917b1a12fd8b2fd8bfe2eab4564ed920ef3de1348d6961d4db034eb75df45 Read the live child observation or encode the disconnected JSON null sentinel.
    pub fn observation(&self) -> Result<Value, String> {
        match self.connection {
            None => Ok(Value::Null),
            Some(_) => self.call(&self.root, json!({"op":"observation"})),
        }
    }
    // verus-boundary ee1a922b28df70a5289bae66e885df7e0b409f61a0f3cc9b91a0c9212dff9aef Consume the optional RefCell and close the Git subprocess.
    pub fn close(self) -> Result<(), String> {
        if let Some(connection) = self.connection {
            connection.into_inner().close()?;
        }
        Ok(())
    }
    // verus-boundary db09e9c1e26d9fd292308fad532192fbe3935437833afd284600947c1bd0611f Read the final JSON observation before closing and reaping its connection.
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
use vstd::string::StringSliceAdditionalSpecFns;

verus! {
pub fn reservation_tree<T,E,F: FnOnce() -> Result<T,E>>(reserved: bool, read: F)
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

pub fn conflicting_reservation<T, F: FnOnce() -> Option<T>>(same: bool, changed: F) -> (conflict: Option<T>)
    requires !same ==> changed.requires(()),
    ensures if same { conflict.is_none() } else { changed.ensures((), conflict) },
{
    if same { None } else { changed() }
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
