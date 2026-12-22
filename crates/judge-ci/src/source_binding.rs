//! CI submits the methods and original receipt to the same fixed candidate Git reader.
#[cfg(verus_keep_ghost)]
use super::{binding_original, verified_text::equal_text};
#[cfg(not(verus_keep_ghost))]
use crate::verified_collection::verified_text::equal_text;
#[cfg(not(verus_keep_ghost))]
use crate::{
    route_wire::{Operation, Receipt},
    scheduling_git::Reader,
    verified_collection::binding_original,
};
#[cfg(not(verus_keep_ghost))]
use serde_json::{Value, json};
#[cfg(not(verus_keep_ghost))]
use std::path::Path;
use vstd::{hash_set::StringHashSet, prelude::*};

verus! {
/// These are the exact methods submitted to the candidate reader.
#[cfg_attr(not(verus_keep_ghost), derive(serde::Serialize))]
pub struct BindingMethod<'a, C> {
    pub operation: &'a str,
    pub argv: &'a [String],
    pub output_contract: Option<&'a C>,
    pub output_limit_bytes: usize,
}

pub open spec fn needs_native(tool: &str, argv: &[String]) -> bool {
    tool@ == "chrono-harness"@ && argv.len() >= 4
        && argv@[0]@ == "native-source-v1"@
        && ((argv.len() == 4 && (argv@[1]@ == "lean-check"@ || argv@[1]@ == "python-unittest"@))
            || (argv.len() == 5 && (argv@[1]@ == "lake-config"@ || argv@[1]@ == "python-case"@))
            || (argv.len() == 6 && argv@[1]@ == "lean-import"@))
}

/// Retain the original stdout for each registered native runner command.
pub fn native_original(tool: &str, argv: &[String]) -> (needed: bool)
    ensures needed == needs_native(tool,argv),
{
    equal_text(tool,"chrono-harness") && argv.len() >= 4 && equal_text(argv[0].as_str(),"native-source-v1")
        && ((argv.len() == 4 && (equal_text(argv[1].as_str(),"lean-check") || equal_text(argv[1].as_str(),"python-unittest")))
            || (argv.len() == 5 && (equal_text(argv[1].as_str(),"lake-config") || equal_text(argv[1].as_str(),"python-case")))
            || (argv.len() == 6 && equal_text(argv[1].as_str(),"lean-import")))
}

pub fn native_outputs(rows: &[(&str,&str,&[String])]) -> (names:StringHashSet)
    ensures names.well_formed(), forall|name: Seq<char>| #[trigger] names@.contains(name)
        <==> exists|j:int| 0 <= j < rows.len() && rows@[j].0@ == name
            && needs_native(rows@[j].1,rows@[j].2),
{
    let mut names = StringHashSet::new();
    for i in 0..rows.len()
        invariant names.well_formed(), forall|name: Seq<char>| #[trigger] names@.contains(name)
            <==> exists|j:int| 0 <= j < i && rows@[j].0@ == name
                && needs_native(rows@[j].1,rows@[j].2),
    {
        let (name,tool,argv) = rows[i];
        if native_original(tool,argv) { names.insert(name.to_string()); }
    }
    names
}

pub fn compiler_required(compiled:&StringHashSet, operation:&str) -> (yes:bool)
    requires compiled.well_formed(),
    ensures yes == compiled@.contains(operation@),
{
    compiled.contains(operation)
}

pub fn output_original<'a,T>(compiled:&StringHashSet, native:&StringHashSet, operation:&str,
    state:&str, original:Option<(T,&'a [u8])>) -> (out:Option<(T,&'a [u8])>)
    requires compiled.well_formed(), native.well_formed(),
    ensures match (original,out) {
        (None,None) => true,
        (Some((receipt,bytes)),Some((identity,sent))) => identity == receipt &&
            if state@ == "passed"@ && (compiled@.contains(operation@) || native@.contains(operation@))
            { sent == bytes } else { sent.len() == 0 },
        _ => false,
    },
{
    binding_original(state,compiler_required(compiled,operation) || native.contains(operation),original)
}

pub fn compiler_outputs<C, E>(prepared: Result<(), E>, methods: &[BindingMethod<C>])
    -> (result: Result<StringHashSet, E>)
    ensures match prepared {
        Err(e) => result == Err::<StringHashSet,E>(e),
        Ok(()) => result matches Ok(names) && names.well_formed() && forall|name: Seq<char>| #[trigger] names@.contains(name)
            <==> exists|j: int| 0 <= j < methods.len()
                && methods@[j].operation@ == name && methods@[j].output_contract.is_some(),
    },
{
    if let Err(e) = prepared { return Err(e); }
    let mut names = StringHashSet::new();
    let mut i = 0usize;
    while i < methods.len()
        invariant i <= methods.len(), names.well_formed(),
            forall|name: Seq<char>| #[trigger] names@.contains(name)
            <==> exists|j: int| 0 <= j < i
                && methods@[j].operation@ == name && methods@[j].output_contract.is_some(),
        decreases methods.len() - i,
    {
        let row = &methods[i];
        if row.output_contract.is_some() { names.insert(row.operation.to_string()); }
        i += 1;
    }
    Ok(names)
}
}

#[cfg(not(verus_keep_ghost))]
pub(super) struct Binding<'a> {
    reader: &'a Reader,
    root: &'a Path,
    compiler_outputs: StringHashSet,
    native_outputs: StringHashSet,
}

#[cfg(not(verus_keep_ghost))]
impl<'a> Binding<'a> {
    // verus-boundary 5b5cdb570edaadabaee6ba3b54868df82ba286890c0220cb0fac5eb3bbfa8e3b Submit registered methods and project their commands into compiler_outputs and native_outputs after reader preparation.
    pub fn prepare(
        reader: &'a Reader,
        root: &'a Path,
        operations: &[Operation],
        registry: &Value,
    ) -> Result<Self, String> {
        let methods: Vec<_> = operations
            .iter()
            .map(|step| BindingMethod {
                operation: step.method.operation.as_str(),
                argv: &step.method.argv,
                output_contract: step.method.output_contract.as_ref(),
                output_limit_bytes: step.output_limit_bytes,
            })
            .collect();
        let prepared = reader.call::<()>(
            root,
            json!({"op":"prepare-output-binding","methods":methods,"registry":registry}),
        );
        let compiler_outputs = compiler_outputs(prepared, &methods)?;
        let native_outputs = native_outputs(
            &operations
                .iter()
                .map(|step| {
                    (
                        step.method.operation.as_str(),
                        step.method.tool.as_str(),
                        step.method.argv.as_slice(),
                    )
                })
                .collect::<Vec<_>>(),
        );
        Ok(Self {
            native_outputs,
            reader,
            root,
            compiler_outputs,
        })
    }

    // verus-boundary d2205d90b7965363767e60b0b921289c183b687ceee471f6ade47035bd67fef8 Use compiler_required for the proof coverage decision separately from native stdout retention.
    pub fn requires_compiler_output(&self, operation: &str) -> bool {
        compiler_required(&self.compiler_outputs, operation)
    }

    // verus-boundary eb1e063d2ac5335a96205fbdfbc0bba1353a02c7646592df7aa70759d6f7ba31 Serialize the receipt selected by output_original and submit its argv, exit and artifacts to the fixed reader.
    pub fn check(
        &self,
        state: &str,
        operation: &str,
        receipt: Option<&Receipt>,
    ) -> Result<(), String> {
        let original = output_original(
            &self.compiler_outputs,
            &self.native_outputs,
            operation,
            state,
            receipt.map(|r| (r, r.process.stdout_bytes.as_slice())),
        )
        .map(|(r, stdout)| {
            json!({
                "operation": r.operation, "argv": r.process.argv, "stdout": stdout,
                "exit": r.process.exit_code, "failed": r.process.failure.is_some(),
                "dependency": r.compiler_dependency, "artifact": r.compiler_artifact
            })
        });
        self.reader.call(self.root,json!({"op":"bind-operation-output","state":state,"operation":operation,"original":original}))
    }
}
