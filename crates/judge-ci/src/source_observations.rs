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
pub(crate) struct GitEvidence {
    pub opening: Value,
    external: Vec<(usize, Vec<Value>)>,
}

#[cfg(not(verus_keep_ghost))]
impl GitEvidence {
    // verus-boundary 533a37c9caace3e39a33f7d69d4a1518f1a8e2852bca02d8b1d94355601e340d Splice native JSON process arrays at the retained offsets in reverse order before final_facts.
    pub fn finish(self, mut facts: Value) -> Value {
        for (at, rows) in self.external.into_iter().rev() {
            // One append-only caller reader is used from inventory to publication.
            facts["processes"]
                .as_array_mut()
                .expect("bound Git reader")
                .splice(at..at, rows);
        }
        let absent = facts.is_null();
        final_facts(absent, self.opening, facts)
    }

    // verus-boundary 378e14d9a6cef2bcc5b4c9d3214e69cce572608ea633117bff9a360c51612698 Compare the previous JSON endpoint and use matching_endpoints before recording the decoded facts and propagating the remote error.
    pub fn admit(
        &mut self,
        previous: Option<&str>,
        candidate: &str,
        binding: &Value,
        offset: Option<usize>,
        reply: Reply,
    ) -> Result<(), String> {
        if !matching_endpoints(
            reply.previous == json!(previous),
            &reply.candidate,
            candidate,
        ) {
            return Err("E_PLAN_BINDING: source plan returned different endpoints".into());
        }
        let error: Option<String> =
            serde_json::from_value(reply.error).map_err(|error| error.to_string())?;
        self.record(binding, offset, reply.git_facts)?;
        error.map_or(Ok(()), Err)
    }

    // verus-boundary 45590ace38983ad8976575490d5e89bc2296b3b3399c1a87d4d40c7cd73f00dd Remove processes from the JSON binding and store the offset and rows admitted by external_rows.
    pub fn record(
        &mut self,
        binding: &Value,
        offset: Option<usize>,
        mut extra: Value,
    ) -> Result<(), String> {
        if !extra.is_null() {
            let more = extra
                .as_object_mut()
                .and_then(|binding| binding.remove("processes"));
            let rows = match more {
                Some(Value::Array(rows)) => Some(rows),
                _ => None,
            };
            let (offset, rows) = external_rows(rows, &extra == binding, offset)?;
            self.external.push((offset, rows));
        }
        Ok(())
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
