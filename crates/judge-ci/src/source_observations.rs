#[cfg(not(verus_keep_ghost))]
use serde::Deserialize;
#[cfg(not(verus_keep_ghost))]
use serde_json::{Value, json};

#[cfg(not(verus_keep_ghost))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reply {
    previous: Value,
    candidate: String,
    error: Value,
    git_facts: Value,
}

/// The reader can continue after the query, including the final clean-tree check.
#[cfg(not(verus_keep_ghost))]
#[derive(Default)]
pub struct GitEvidence {
    pub opening: Value,
    external: Vec<(usize, Vec<Value>)>,
}

#[cfg(not(verus_keep_ghost))]
impl GitEvidence {
    // verus-boundary c5cdfb4c4efcff715bec5630719e13e44fbf8890baf13ebb2cc77da113e55297 Splice JSON process arrays in next_insertion order before final_facts, assuming an append-only bound reader.
    pub fn finish(mut self, mut facts: Value) -> Value {
        while let Some((at, rows)) = next_insertion(&mut self.external) {
            // One append-only caller reader is used from inventory to publication.
            facts["processes"]
                .as_array_mut()
                .expect("bound Git reader")
                .splice(at..at, rows);
        }
        let absent = facts.is_null();
        final_facts(absent, self.opening, facts)
    }

    // verus-boundary 6071487880513fcc87fa33c33e1d56e6203d9b98c8cf05b1af1fa42ed1f4fa45 Supply accept_source with previous endpoint equality, error decoding and the collector for the same reply.
    pub(crate) fn admit(
        &mut self,
        previous: Option<&str>,
        candidate: &str,
        binding: &Value,
        offset: Option<usize>,
        reply: Reply,
    ) -> Result<(), String> {
        accept_source(
            reply.previous == json!(previous),
            &reply.candidate,
            candidate,
            || serde_json::from_value(reply.error).map_err(|error| error.to_string()),
            || self.record(binding, offset, reply.git_facts),
        )
    }

    // verus-boundary aa12024cbb3588851564591d1103146fa784ddec6165f35870d1f08db5cf02bb Extract native process arrays and pass their binding and offset to record_external.
    pub fn record(
        &mut self,
        binding: &Value,
        offset: Option<usize>,
        mut extra: Value,
    ) -> Result<(), String> {
        let absent = extra.is_null();
        let rows = match extra
            .as_object_mut()
            .and_then(|fields| fields.remove("processes"))
        {
            Some(Value::Array(rows)) => Some(rows),
            _ => None,
        };
        record_external(&mut self.external, absent, rows, &extra == binding, offset)
            .map_err(String::from)
    }
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 5831f53dad1e27e8d75aaa059c81dee30ed17bcc9a1956850c719f86eb597868 Project JSON fields other than processes and pass the original process count to binding_offset.
pub(crate) fn binding(facts: &Value) -> Result<(Value, Option<usize>), String> {
    let binding = facts
        .as_object()
        .map(|fields| {
            Value::Object(
                fields
                    .iter()
                    .filter(|(key, _)| *key != "processes")
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect(),
            )
        })
        .unwrap_or(Value::Null);
    let offset = binding_offset(
        !binding.is_null(),
        facts["processes"].as_array().map(Vec::len),
    )?;
    Ok((binding, offset))
}

use vstd::prelude::*;
verus! {
/// A remote rejection is authoritative only after its coordinates and facts are accepted.
pub fn accept_source<D:FnOnce()->Result<Option<String>,String>,R:FnOnce()->Result<(),String>>(
    previous:bool, actual:&str, expected:&str, decode:D, record:R,
) -> (out:Result<(),String>)
    requires previous && actual@ == expected@ ==> decode.requires(()),
        forall|e:Option<String>| previous && actual@ == expected@ && decode.ensures((),Ok(e))
            ==> record.requires(()),
    ensures if !previous || actual@ != expected@ {
        out matches Err(e) && e@ == "E_PLAN_BINDING: source plan returned different endpoints"@
    } else {
        (out matches Err(e) && decode.ensures((),Err(e))) ||
        (exists|remote:Option<String>| decode.ensures((),Ok(remote)) &&
            ((out matches Err(e) && record.ensures((),Err(e))) ||
             (record.ensures((),Ok(())) && out == match remote {
                 Some(message) => Err(message), None => Ok(()),
             })))
    },
{
    if !matching_endpoints(previous, actual, expected) {
        return Err("E_PLAN_BINDING: source plan returned different endpoints".to_string());
    }
    let remote = decode()?;
    record()?;
    match remote { Some(message) => Err(message), None => Ok(()) }
}

pub fn record_external<T>(pending:&mut Vec<(usize,T)>, absent:bool,
    rows:Option<T>, same:bool, offset:Option<usize>) -> (out:Result<(),&'static str>)
    ensures if absent { out == Ok(()) && final(pending)@ == old(pending)@ }
    else { match out {
        Ok(()) => same && (rows matches Some(values) && offset matches Some(at)
            && final(pending)@ == old(pending)@.push((at,values))),
        Err(e) => final(pending)@ == old(pending)@ &&
            if rows.is_none() { e == "E_GIT_FACTS: missing external Git processes" }
            else if !same { e == "E_GIT_FACTS: external command observed a different Git binding" }
            else { offset.is_none() && e == "E_GIT_FACTS: unexpected bound external Git reader" },
    } },
{
    if !absent { pending.push(external_rows(rows,same,offset)?); }
    Ok(())
}

/// Insert the latest batch first so earlier entries keep their original offsets.
pub fn next_insertion<T>(pending:&mut Vec<(usize,T)>) -> (row:Option<(usize,T)>)
    ensures if old(pending)@.len() == 0 {
        row.is_none() && final(pending)@.len() == 0
    } else {
        row == Some(old(pending)@.last()) && final(pending)@ == old(pending)@.drop_last()
    },
{
    pending.pop()
}

pub fn binding_offset(bound: bool, count: Option<usize>) -> (offset: Result<Option<usize>, &'static str>)
    ensures offset == if !bound { Ok(None) } else if count.is_some() { Ok(count) }
        else { Err("E_GIT_FACTS: missing caller processes") },
{
    if !bound { Ok(None) }
    else if count.is_none() { Err("E_GIT_FACTS: missing caller processes") }
    else { Ok(count) }
}

pub fn final_facts<T>(absent: bool, opening: T, observed: T) -> (facts: T)
    ensures facts == if absent { opening } else { observed },
{
    if absent { opening } else { observed }
}

pub fn matching_endpoints(previous: bool, actual: &str, expected: &str) -> (ok: bool)
    ensures ok == (previous && actual@ == expected@),
{
    previous && actual == expected
}

pub fn external_rows<T>(rows: Option<T>, same_binding: bool, offset: Option<usize>)
    -> (accepted: Result<(usize,T), &'static str>)
    ensures accepted == match rows {
        None => Err("E_GIT_FACTS: missing external Git processes"),
        Some(values) => if !same_binding { Err("E_GIT_FACTS: external command observed a different Git binding") }
            else { match offset { Some(at) => Ok((at,values)), None => Err("E_GIT_FACTS: unexpected bound external Git reader") } },
    },
{
    let Some(values) = rows else { return Err("E_GIT_FACTS: missing external Git processes"); };
    if !same_binding { return Err("E_GIT_FACTS: external command observed a different Git binding"); }
    match offset { Some(at) => Ok((at,values)), None => Err("E_GIT_FACTS: unexpected bound external Git reader") }
}
}
