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
    // verus-boundary d7fb6763cf654a1b8eb645c0969938341d378b0afffdbec6deea3944cfa6be24 Move the append-only reader's JSON array into merge_processes and return its rows in the observation selected by final_facts.
    pub fn finish(self, mut facts: Value) -> Value {
        let reader = facts
            .get_mut("processes")
            .and_then(Value::as_array_mut)
            .map(std::mem::take);
        if let Some(rows) = merge_processes(reader, self.external) {
            facts["processes"] = Value::Array(rows);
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
// verus-boundary 0915ffd32866e8756c3b56616cbf744dfbe39a1918706e348a8568e240d6590f Present unique JSON fields and their array views to project_binding and encode the remaining fields as an object.
pub(crate) fn binding(facts: &Value) -> Result<(Value, Option<usize>), String> {
    let fields = facts.as_object().map(|map| {
        map.iter()
            .map(|(key, value)| (key, value, value.as_array()))
            .collect()
    });
    let (fields, offset) = project_binding(fields)?;
    let binding = fields
        .map(|fields| {
            Value::Object(
                fields
                    .into_iter()
                    .map(|(key, value, _)| (key.clone(), value.clone()))
                    .collect(),
            )
        })
        .unwrap_or(Value::Null);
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

/// The offsets refer to the same append-only caller history. Insert the last
/// observation first, so even ties retain the original query order.
pub open spec fn history<T>(reader:Seq<T>, batches:Seq<(usize,Vec<T>)>) -> Seq<T>
    decreases batches.len(),
{
    if batches.len() == 0 { reader }
    else {
        let (at, rows) = batches.last();
        history(reader.take(at as int) + rows@ + reader.skip(at as int), batches.drop_last())
    }
}

pub fn merge_processes<T>(reader:Option<Vec<T>>, mut batches:Vec<(usize,Vec<T>)>)
    -> (merged:Option<Vec<T>>)
    requires batches.len() > 0 ==> reader.is_some(),
        forall|i:int| 0 <= i < batches.len() ==> (#[trigger] batches@[i]).0 <= reader.unwrap().len(),
    ensures match reader {
        None => merged.is_none(),
        Some(rows) => merged matches Some(out) && out@ == history(rows@,batches@),
    },
{
    if batches.len() == 0 { return reader; }
    let mut rows = reader.expect("bound Git reader");
    let ghost result = history(rows@,batches@);
    while batches.len() > 0
        invariant result == history(rows@,batches@),
            forall|i:int| 0 <= i < batches.len() ==> (#[trigger] batches@[i]).0 <= rows.len(),
        decreases batches.len(),
    {
        let ghost before = rows@;
        let ghost pending = batches@;
        let (at, mut batch) = next_insertion(&mut batches).unwrap();
        let ghost added = batch@;
        assert(pending[pending.len()-1].0 <= before.len());
        if !batch.is_empty() {
            let mut tail = rows.split_off(at);
            rows.append(&mut batch);
            rows.append(&mut tail);
        }
        assert(rows@ =~= before.take(at as int) + added + before.skip(at as int));
        assert forall|i:int| 0 <= i < batches.len() implies (#[trigger] batches@[i]).0 <= rows.len() by {
            assert(batches@[i] == pending[i]);
        }
    }
    Some(rows)
}

type Field<'a,T> = (&'a String,&'a T,Option<&'a Vec<T>>);

/// The JSON adapter supplies unique keys and the array view of the same value.
/// Remove only the top-level process field. Its original length is the offset.
pub fn project_binding<'a,T>(fields:Option<Vec<Field<'a,T>>>)
    -> (out:Result<(Option<Vec<Field<'a,T>>>,Option<usize>), &'static str>)
    ensures match fields {
        None => out == Ok((None,None)),
        Some(input) => match out {
            Ok((Some(rest),Some(n))) => exists|i:int| 0 <= i < input.len() &&
                (#[trigger] input@[i]).0@ == "processes"@ &&
                (input@[i].2 matches Some(rows) && n == rows.len()) &&
                rest@ == input@.remove(i),
            Err(e) => e == "E_GIT_FACTS: missing caller processes" &&
                forall|i:int| 0 <= i < input.len() && (#[trigger] input@[i]).0@ == "processes"@
                    ==> input@[i].2.is_none(),
            _ => false,
        },
    },
{
    let Some(mut rows) = fields else { return Ok((None,binding_offset(false,None)?)); };
    let ghost original = rows@;
    let len = rows.len();
    for i in 0..len
        invariant fields.is_some(), fields.unwrap()@ == original,
            rows@ == original, rows.len() == len,
            forall|j:int| 0 <= j < i ==> (#[trigger] rows@[j]).0@ != "processes"@ ||
                rows@[j].2.is_none(),
    {
        if rows[i].0.as_str() == "processes" {
            if let Some(values) = rows[i].2 {
                rows.remove(i);
                assert(original[i as int].2 == Some(values));
                assert(rows@ =~= original.remove(i as int));
                return Ok((Some(rows),binding_offset(true,Some(values.len()))?));
            }
        }
    }
    Ok((Some(rows),binding_offset(true,None)?))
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
