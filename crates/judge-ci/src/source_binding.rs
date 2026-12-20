//! CI submits the methods and original receipt to the same fixed candidate Git reader.
#[cfg(verus_keep_ghost)]
use super::verified_text::equal_text;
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

/// Retain the original stdout for each registered native runner command.
pub fn native_original(tool: &str, argv: &[String]) -> (needed: bool)
    ensures needed == (tool@ == "chrono-harness"@ && argv.len() >= 4
        && argv@[0]@ == "native-source-v1"@
        && ((argv.len() == 4 && (argv@[1]@ == "lean-check"@ || argv@[1]@ == "python-unittest"@))
            || (argv.len() == 5 && (argv@[1]@ == "lake-config"@ || argv@[1]@ == "python-case"@))
            || (argv.len() == 6 && argv@[1]@ == "lean-import"@))),
{
    equal_text(tool,"chrono-harness") && argv.len() >= 4 && equal_text(argv[0].as_str(),"native-source-v1")
        && ((argv.len() == 4 && (equal_text(argv[1].as_str(),"lean-check") || equal_text(argv[1].as_str(),"python-unittest")))
            || (argv.len() == 5 && (equal_text(argv[1].as_str(),"lake-config") || equal_text(argv[1].as_str(),"python-case")))
            || (argv.len() == 6 && equal_text(argv[1].as_str(),"lean-import")))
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
    native_outputs: std::collections::BTreeSet<String>,
}

#[cfg(not(verus_keep_ghost))]
impl<'a> Binding<'a> {
    // verus-boundary dc967991a1a701d24ee1d9eceaf0f69542bcfeff50ee3f31cd2785d0ca483b8f Project native methods for compiler_outputs and native_original after asking the reader to prepare bindings.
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
        let native_outputs = operations
            .iter()
            .filter(|step| native_original(&step.method.tool, &step.method.argv))
            .map(|step| step.method.operation.clone())
            .collect();
        Ok(Self {
            native_outputs,
            reader,
            root,
            compiler_outputs,
        })
    }

    // verus-boundary 06d70d435c37d962e681e79fe17d853cc1ca4f42b36860cc58b4b75ce7256741 Expose the operation lookup in the StringHashSet returned by compiler_outputs.
    pub fn requires_compiler_output(&self, operation: &str) -> bool {
        self.compiler_outputs.contains(operation)
    }

    // verus-boundary 55865359229edd0cf973873915b6c6b88fbc5656083770dc558ed728024eee7b Encode binding_original and the native compiler artifacts for the runner's bind-operation-output exchange.
    pub fn check(
        &self,
        state: &str,
        operation: &str,
        receipt: Option<&Receipt>,
    ) -> Result<(), String> {
        let original = binding_original(
            state,
            self.requires_compiler_output(operation) || self.native_outputs.contains(operation),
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
