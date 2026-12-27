//! Offline verification of explicit unit reports. Business operations are never executed here.
#[cfg(not(verus_keep_ghost))]
use super::*;
#[cfg(not(verus_keep_ghost))]
use crate::route_wire::Method;
#[cfg(not(verus_keep_ghost))]
use crate::route_wire::{Execution, Receipt};
#[cfg(not(verus_keep_ghost))]
use crate::{
    originals::{self, ArtifactTransport, Manifest, Original, PreparedCheck, ReportReference},
    route_wire::ProcessResult,
    wire::Scope,
};
#[cfg(not(verus_keep_ghost))]
use std::io::Read;

#[cfg(verus_keep_ghost)]
use super::{
    result_types::{CheckResult, Status},
    unit_protocol::SCOPED_PROTOCOL,
    verified_text::equal_text,
};
#[cfg(not(verus_keep_ghost))]
use crate::{units::SCOPED_PROTOCOL, verified_collection::verified_text::equal_text};
#[cfg(verus_keep_ghost)]
use std::collections::BTreeSet;
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
use vstd::std_specs::iter::IteratorSpec;
#[cfg(verus_keep_ghost)]
use vstd::string::StringSliceAdditionalSpecFns;

#[cfg(verus_keep_ghost)]
use super as collection_policy;
#[cfg(verus_keep_ghost)]
use super::original_sizes::ReportInput;
#[cfg(not(verus_keep_ghost))]
use crate::originals::ReportInput;
#[cfg(not(verus_keep_ghost))]
use crate::verified_collection as collection_policy;
use collection_policy::request_wire::{Scope as PreparedScope, scope_matches};

verus! {
/// A missing mandatory unit rejects the entire inventory before the first
/// report read. Preserve the first error from a complete inventory's consumer.
pub fn consume_inventory<T,R,F: FnOnce() -> R>(missing: &[T], inspect: F)
    -> (result: Option<R>)
    requires missing.len() == 0 ==> inspect.requires(()),
    ensures match result {
        Some(reply) => missing.len() == 0 && inspect.ensures((), reply),
        None => missing.len() > 0,
    },
{
    if missing.len() != 0 { None } else { Some(inspect()) }
}

/// Do not call the reader with an ambiguous or unencoded process envelope.
pub fn expand_record<T, F: FnOnce() -> Result<T,String>>(duplicate: bool, encoded: bool, expand: F)
    -> (out: Result<T,String>)
    requires !duplicate && encoded ==> expand.requires(()),
    ensures if duplicate { out matches Err(e) && e@ == "unit execution has duplicate process evidence"@ }
        else if !encoded { out matches Err(e) && e@ == "unit execution process encoding required"@ }
        else { expand.ensures((), out) },
{
    match collection_policy::receipt_error(duplicate, encoded) {
        Some(error) => Err(error.to_string()),
        None => expand(),
    }
}

/// Expansion is exhaustive even when a row fails. Report row errors only
/// after the session closes and the route reply has been checked.
pub fn expand_batch<T,E,F:Fn(usize)->Result<T,E>>(count: usize, expand: F)
    -> (out: Vec<Result<T,E>>)
    requires forall|i:usize| i < count ==> expand.requires((i,)),
    ensures out.len() == count,
        forall|i:usize| i < count ==> expand.ensures((i,),out@[i as int]),
{
    let mut out = Vec::with_capacity(count);
    for i in 0..count
        invariant out.len() == i, forall|j:usize| j < count ==> expand.requires((j,)),
            forall|j:usize| j < i ==> expand.ensures((j,),out@[j as int]),
    {
        out.push(expand(i));
    }
    out
}

pub open spec fn supplied_prefix<T,E>(ops: Seq<&str>, receipts: Seq<Result<T,E>>, n: nat)
    -> Seq<(&str,&T)>
    decreases n,
{
    if n == 0 { Seq::empty() }
    else {
        let prior = supplied_prefix(ops,receipts,(n-1) as nat);
        match receipts[n-1] {
            Ok(r) => prior.push((ops[n-1],&r)),
            Err(_) => prior,
        }
    }
}

/// Keep the operation at its original index, including after failed expansions.
pub fn supplied_receipts<'a,T,E>(ops: &[&'a str], rows: &'a [Result<T,E>])
    -> (out: Vec<(&'a str,&'a T)>)
    requires ops.len() == rows.len(),
    ensures out@ == supplied_prefix(ops@,rows@,rows.len() as nat),
{
    let mut out = Vec::new();
    for i in 0..rows.len()
        invariant ops.len() == rows.len(),
            out@ == supplied_prefix(ops@,rows@,i as nat),
    {
        if let Ok(receipt) = &rows[i] {
            out.push((ops[i],receipt));
        }
        assert(out@ == supplied_prefix(ops@,rows@,(i+1) as nat));
    }
    out
}

/// Consume a routed diagnostic at most once, in the caller's operation order.
pub fn take_error(checks: &mut std::collections::BTreeMap<String, Option<String>>,
    operation: &String) -> (out: Option<String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(old(checks)),
    ensures vstd::std_specs::btree::btree_map_inv(final(checks)),
        final(checks).deep_view() == old(checks).deep_view().remove(operation@),
        out.deep_view() == if old(checks).deep_view().contains_key(operation@) {
            old(checks).deep_view()[operation@]
        } else { None },
{
    match checks.remove(operation) { Some(reason) => reason, None => None }
}

/// Every preceding check must have succeeded at the point of rejection.
pub fn verify_in_order<E, F: Fn(usize) -> Option<E>>(count: usize, check: F)
    -> (out: Result<(), (usize,E)>)
    requires forall|i:usize| i < count ==> check.requires((i,)),
    ensures match out {
        Ok(()) => forall|i:usize| i < count ==> check.ensures((i,), None),
        Err((i,e)) => i < count && check.ensures((i,), Some(e))
            && forall|j:usize| j < i ==> check.ensures((j,), None),
    },
{
    for i in 0..count
        invariant forall|j:usize| j < count ==> check.requires((j,)),
            forall|j:usize| j < i ==> check.ensures((j,), None),
    {
        let reply = check(i);
        if let Some(e) = reply {
            return Err((i,e));
        }
    }
    Ok(())
}

/// Preserve an earlier rejection before consulting the next source.
pub fn after_success<T,E,F: FnOnce() -> Result<T,E>>(prior: Result<(),E>, next: F)
    -> (out: Result<T,E>)
    requires prior is Ok ==> next.requires(()),
    ensures match prior { Err(e) => out == Err(e), Ok(()) => next.ensures((), out) },
{
    prior?;
    next()
}

pub fn bind_receipt<'a,T,E, A: FnOnce() -> Option<E>, B: FnOnce(&'a T) -> Result<(),E>>(
    expanded: Result<&'a T,E>, replay: A, bind: B) -> (result: Result<(),E>)
    requires expanded.is_ok() ==> replay.requires(()),
        forall|r:&T| expanded == Ok(r) && replay.ensures((), None) ==> bind.requires((r,)),
    ensures match expanded {
        Err(e) => result == Err(e),
        Ok(receipt) => (replay.ensures((), None) && bind.ensures((receipt,), result))
            || (result matches Err(e) && replay.ensures((), Some(e))),
    },
{
    let receipt = match expanded { Err(e) => return Err(e), Ok(r) => r };
    if let Some(error) = replay() { return Err(error); }
    bind(receipt)
}

/// Reject a missing or ambiguous tool before inspecting its version process.
pub fn unique_declaration<F:Fn(usize)->bool>(count: usize, matches_id: F)
    -> (out: Option<usize>)
    requires forall|i:usize| i < count ==> matches_id.requires((i,)),
    ensures match out {
        Some(k) => k < count && matches_id.ensures((k,),true)
            && forall|j:usize| j < count && j != k ==> matches_id.ensures((j,),false),
        None => (forall|j:usize| j < count ==> matches_id.ensures((j,), false))
            || (exists|a:usize,b:usize| a < b < count && matches_id.ensures((a,),true)
                && matches_id.ensures((b,),true)),
    },
{
    let mut found: Option<usize> = None;
    for i in 0..count
        invariant forall|j:usize| j < count ==> matches_id.requires((j,)),
            found matches Some(k) ==> k < i && matches_id.ensures((k,),true),
            forall|j:usize| j < i && found != Some(j) ==> #[trigger] matches_id.ensures((j,),false),
    {
        if matches_id(i) {
            if let Some(_k) = found {
                assert(matches_id.ensures((_k,),true));
                return None;
            }
            found = Some(i);
        }
    }
    found
}

/// Do not consult the routing service for an unbound producer or environment.
pub fn unit_order<T,E:FnOnce()->Result<(),String>,O:FnOnce()->Result<T,String>>(
    same_root:bool, environment:E, order:O,
) -> (out:Result<T,String>)
    requires same_root ==> environment.requires(()),
        same_root && environment.ensures((),Ok(())) ==> order.requires(()),
    ensures if !same_root { out matches Err(e) && e@ == "unit plan binding mismatch"@ }
        else { (out matches Err(e) && environment.ensures((),Err(e))) ||
            (environment.ensures((),Ok(())) && order.ensures((),out)) },
{
    if !same_root { return Err("unit plan binding mismatch".to_string()); }
    environment()?;
    order()
}

pub fn same_execution_plan<A: FnOnce() -> bool, B: FnOnce() -> bool>(scheduling: bool, selected: A, ordered: B)
    -> (ok: bool)
    requires scheduling ==> selected.requires(()),
        scheduling && selected.ensures((), true) ==> ordered.requires(()),
    ensures if !scheduling { !ok } else {
        (!ok && selected.ensures((), false)) || (selected.ensures((), true) && ordered.ensures((), ok))
    },
{
    scheduling && selected() && ordered()
}

type Literal<'a> = (&'a String,Option<&'a str>);

spec fn literal_holds(actual:Map<Seq<char>,Seq<char>>,row:Literal) -> bool {
    row.1 matches Some(value) && actual.contains_pair(row.0@,value@)
}

fn literals_match(actual:&std::collections::BTreeMap<String,String>,expected:&[Literal]) -> (ok:bool)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(actual),
    ensures ok == (forall|i:int| 0 <= i < expected.len() ==> literal_holds(actual.deep_view(),expected@[i])),
{
    for i in 0..expected.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(actual),
            forall|j:int| 0 <= j < i ==> literal_holds(actual.deep_view(),expected@[j]),
    {
        let (key,wanted)=expected[i];
        let valid = match (actual.get(key),wanted) {
            (Some(value),Some(target)) => equal_text(value,target),
            _ => false,
        };
        assert(valid == literal_holds(actual.deep_view(),expected@[i as int]));
        if !valid {return false;}
    }
    true
}

spec fn names(rows:Seq<Literal>) -> Set<Seq<char>> {
    rows.map_values(|row:Literal| row.0@).to_set()
}

spec fn inherited_names(entries:Seq<Option<&str>>) -> Set<Seq<char>> {
    entries.filter(|entry:Option<&str>| entry.is_some())
        .map_values(|entry:Option<&str>| entry.unwrap()@).to_set()
}

/// Only strings in an explicit inheritance array grant a key. Literal keys
/// are allowed regardless of inheritance and are checked first.
fn permitted_keys<'a>(actual:&std::collections::BTreeMap<String,String>, literals:&[Literal<'a>], entries:&[Option<&'a str>]) -> (ok:bool)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::std_specs::btree::btree_map_inv(actual),
        vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
    ensures ok == (forall|k:String| #[trigger] actual@.contains_key(k) ==>
        names(literals@).contains(k@) || inherited_names(entries@).contains(k@)),
{
    let mut allowed = BTreeSet::new();
    assert(allowed.deep_view() =~= names(literals@.take(0)));
    for i in 0..literals.len()
        invariant vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
            vstd::std_specs::btree::btree_set_inv(&allowed),
            allowed.deep_view() == names(literals@.take(i as int)),
    {
        let key = literals[i].0.as_str();
        allowed.insert(key);
        proof {
            let keys = literals@.take(i as int).map_values(|row:Literal| row.0@);
            assert(literals@.take(i+1).map_values(|row:Literal| row.0@) =~= keys.push(key@));
            extend_names(keys,key@);
        }
    }
    assert(literals@.take(literals.len() as int) =~= literals@);
    let ghost granted = |entry:Option<&str>| entry.is_some();
    assert(inherited_names(entries@.take(0)) =~= Set::<Seq<char>>::empty());
    for i in 0..entries.len()
        invariant vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
            vstd::std_specs::btree::btree_set_inv(&allowed),
            granted == (|entry:Option<&str>| entry.is_some()),
            allowed.deep_view() == names(literals@).union(inherited_names(entries@.take(i as int))),
    {
        let entry = entries[i];
        proof {
            let prior = entries@.take(i as int);
            assert(entries@.take(i+1) =~= prior.push(entry));
            prior.lemma_filter_push(entry,granted);
            if let Some(key) = entry {
                let keys = prior.filter(granted).map_values(|v:Option<&str>| v.unwrap()@);
                assert(entries@.take(i+1).filter(granted).map_values(|v:Option<&str>| v.unwrap()@)
                    =~= keys.push(key@));
                extend_names(keys,key@);
            }
        }
        if let Some(key) = entry { allowed.insert(key); }
        assert(allowed.deep_view() =~= names(literals@).union(inherited_names(entries@.take(i+1))));
    }
    assert(entries@.take(entries.len() as int) =~= entries@);
    let mut keys = actual.keys();
    let ghost all = keys.remaining();
    let mut i = 0;
    while i < actual.len()
        invariant vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
            vstd::std_specs::btree::btree_set_inv(&allowed),
            allowed.deep_view() == names(literals@).union(inherited_names(entries@)),
            all.unref().to_set() == actual@.dom(), i <= all.len() == actual.len(),
            keys.remaining() == all.skip(i as int),
            forall|j:int| 0 <= j < i ==> allowed.deep_view().contains(all[j]@),
        decreases actual.len() - i,
    {
        let key = keys.next().unwrap();
        let found = allowed.contains(&key.as_str());
        assert(found == allowed.deep_view().contains(key@)) by {
            broadcast use vstd::laws_cmp::lemma_ref_obeys_cmp_spec;
            reveal(vstd::laws_cmp::obeys_cmp_ord);
        }
        if !found {
            assert(all.unref()[i as int] == *key);
            assert(actual@.contains_key(*key));
            return false;
        }
        i += 1;
        assert(keys.remaining() =~= all.skip(i as int));
    }
    assert forall|key:String| #[trigger] actual@.contains_key(key) implies allowed.deep_view().contains(key@) by {
        let j = choose|j:int| 0 <= j < all.len() && all.unref()[j] == key;
        assert(*all[j] == key);
    }
    true
}

fn replay_environment(actual:&std::collections::BTreeMap<String,String>,
    values:Option<&[Literal]>, inherit:Option<&[Option<&str>]>) -> (out:Result<(),&'static str>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(actual),
        vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
    ensures out == match values {
        None => Err("environment literals missing"),
        Some(rows) => if exists|i:int| 0 <= i < rows.len() && !literal_holds(actual.deep_view(),rows@[i]) {
            Err("unit environment differs from registered literal values")
        } else if inherit matches Some(entries) && (exists|k:String| #[trigger] actual@.contains_key(k)
            && !names(rows@).contains(k@) && !inherited_names(entries@).contains(k@)) {
            Err("unit environment contains unregistered inherited input")
        } else { Ok(()) },
    },
{
    let Some(rows) = values else { return Err("environment literals missing"); };
    if !literals_match(actual,rows) {
        return Err("unit environment differs from registered literal values");
    }
    if let Some(entries) = inherit {
        if !permitted_keys(actual,rows,entries) {
            return Err("unit environment contains unregistered inherited input");
        }
    }
    Ok(())
}

pub fn preparation_error(prepared: bool, transported: bool, separate_response: bool, retained: bool)
    -> (error: Option<&'static str>)
    ensures error == if !prepared && transported { Some("native short report missing original preparation") }
        else if retained && separate_response { Some("retained-stream report cannot contain a separate response") }
        else { None },
{
    if !prepared && transported { return Some("native short report missing original preparation"); }
    if retained && separate_response { return Some("retained-stream report cannot contain a separate response"); }
    None
}

pub fn original_failure(status: Status, rows: &Vec<CheckResult>) -> (failure: Option<Option<usize>>)
    ensures match failure {
        None => status == Status::Passed,
        Some(None) => status != Status::Passed && !collection_policy::report_failure(rows@),
        Some(Some(i)) => status != Status::Passed && i < rows.len() &&
            (rows@[i as int].status == Status::Failed || rows@[i as int].status == Status::Blocked)
            && forall|j:int| 0 <= j < i ==> rows@[j].status != Status::Failed && rows@[j].status != Status::Blocked,
    },
{
    if matches!(status, Status::Passed) { None } else { Some(collection_policy::first_failure(rows)) }
}

/// A non-file has no admissible length. Allow one extra byte to detect growth.
pub enum FileRejection { NotRegular, TooLarge }

pub fn file_read_cap(regular: bool, size: u64, limit: u64) -> (out: Result<u64,FileRejection>)
    ensures out == if !regular { Err(FileRejection::NotRegular) }
        else if size > limit { Err(FileRejection::TooLarge) }
        else { Ok(if limit == u64::MAX { limit } else { (limit + 1) as u64 }) },
{
    if !regular { return Err(FileRejection::NotRegular); }
    if !collection_policy::original_size_allowed(size,limit) { return Err(FileRejection::TooLarge); }
    Ok(collection_policy::original_read_cap(limit))
}

/// Only the exact admitted bytes may reach restoration, after checking the transport.
pub fn restore_input<'a,T,F:FnOnce()->bool,G:FnOnce(&'a [u8])->Result<T,String>>(
    bytes: &'a [u8], observed: &str, declared: &str, mismatch: String, allowed: F, restore: G,
) -> (out: Result<T,String>)
    requires observed@ == declared@ ==> allowed.requires(()),
        observed@ == declared@ && allowed.ensures((),true) ==> restore.requires((bytes,)),
    ensures if observed@ != declared@ { out == Err(mismatch) }
        else { (allowed.ensures((),false) && (out matches Err(e)
            && e@ == "original evidence transport is not a declared artifact"@))
            || (allowed.ensures((),true) && restore.ensures((bytes,),out)) },
{
    let Some(raw) = collection_policy::admitted_report(bytes,observed,declared) else {
        return Err(mismatch);
    };
    if !allowed() { return Err("original evidence transport is not a declared artifact".to_string()); }
    restore(raw)
}

pub fn environment_mode(label: Option<&str>, prepared: bool, commitment: bool, candidates: bool)
    -> (out: Result<bool,&'static str>)
    ensures out == match label {
        None => if commitment || candidates { Err("unit environment representation missing") }
            else { Ok(false) },
        Some(name) => if !prepared && name@ == "sha256"@ { Ok(true) }
            else { Err("unsupported unit environment representation") },
    },
{
    match identity_environment(label,prepared) {
        None => Err("unsupported unit environment representation"),
        Some(false) if commitment || candidates => Err("unit environment representation missing"),
        Some(mode) => Ok(mode),
    }
}

fn committed_program<P:FnOnce()->bool,F:FnOnce()->Result<bool,String>>(
    environment:&std::collections::BTreeMap<String,String>, program:&str, candidates:bool, same_path:P, search:F,
) -> (out:Result<bool,String>)
    requires same_path.requires(()), search.requires(()),
        vstd::laws_cmp::obeys_cmp::<String>(), vstd::std_specs::btree::btree_map_inv(environment),
    ensures if exists|v:String| #[trigger] environment@.values().contains(v) && !digest_text(v@) {
        out matches Err(e) && e@ == "invalid unit environment identity"@
    } else if program.spec_bytes().contains(47u8) {
        if candidates { out == Ok::<bool,String>(false) }
        else { out matches Ok(ok) && same_path.ensures((),ok) }
    } else { search.ensures((),out) },
{
    if !valid_identities(environment) { return Err("invalid unit environment identity".to_string()); }
    if program.as_bytes().contains(&b'/') { return Ok(!candidates && same_path()); }
    search()
}

fn valid_identities(env:&std::collections::BTreeMap<String,String>) -> (ok:bool)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::std_specs::btree::btree_map_inv(env),
    ensures ok == (forall|v:String| #[trigger] env@.values().contains(v) ==> digest_text(v@)),
{
    let mut values = env.values();
    let ghost all = values.remaining();
    let mut i = 0;
    while i < env.len()
        invariant all.unref().to_set() == env@.values(), i <= all.len() == env.len(),
            values.remaining() == all.skip(i as int),
            forall|j:int| 0 <= j < i ==> digest_text(all[j]@),
        decreases env.len() - i,
    {
        let value = values.next().unwrap();
        if !digest(value.as_str()) {
            assert(all.unref()[i as int] == *value);
            assert(env@.values().contains(*value));
            return false;
        }
        i += 1;
        assert(values.remaining() =~= all.skip(i as int));
    }
    assert forall|v:String| #[trigger] env@.values().contains(v) implies digest_text(v@) by {
        let j = choose|j:int| 0 <= j < all.len() && all.unref()[j] == v;
        assert(*all[j] == v);
    }
    true
}

fn valid_candidates(rows:&[String]) -> (valid:bool)
    ensures valid == (forall|i:int| 0 <= i < rows.len() ==> digest_text(rows@[i]@)),
{
    for i in 0..rows.len()
        invariant forall|j:int| 0 <= j < i ==> digest_text(rows@[j]@),
    {
        if !digest(rows[i].as_str()) {
            assert(!digest_text(rows@[i as int]@));
            return false;
        }
    }
    true
}

fn listed(rows:&[String], value:&str) -> (found:bool)
    ensures found == (exists|i:int| 0 <= i < rows.len() && rows@[i]@ == value@),
{
    for i in 0..rows.len()
        invariant forall|j:int| 0 <= j < i ==> rows@[j]@ != value@,
    {
        if equal_text(rows[i].as_str(),value) {
            assert(rows@[i as int]@ == value@);
            return true;
        }
    }
    false
}

/// Decode the list before testing eligibility. Even a matching executable
/// cannot compensate for another malformed candidate identity.
fn candidate_match<H:FnOnce()->Result<String,String>>(
    candidates:Option<Vec<String>>, path:bool, absolute:bool, name:bool, hash:H,
) -> (out:Result<bool,String>)
    requires hash.requires(()),
    ensures match candidates {
        None => out matches Err(e) && e@ == "unit program candidate identities missing"@,
        Some(rows) => if !path || !absolute || !name ||
            (exists|i:int| 0 <= i < rows.len() && !digest_text(rows@[i]@)) {
            out == Ok::<bool,String>(false)
        } else { (out matches Err(e) && hash.ensures((),Err(e))) ||
            (exists|value:String| #[trigger] hash.ensures((),Ok(value))
                && out == Ok::<bool,String>(exists|i:int| 0 <= i < rows.len() && rows@[i]@ == value@)) },
    },
{
    let Some(rows) = candidates else {
        return Err("unit program candidate identities missing".to_string());
    };
    if !path || !absolute || !name || !valid_candidates(&rows) { return Ok(false); }
    let value = hash()?;
    Ok(listed(&rows,value.as_str()))
}

spec fn accepted_command(found:Result<bool,String>, argv:&[String], exe:&str, args:&[String],
    out:Result<(),String>) -> bool {
    match found {
        Err(e) => out == Err(e),
        Ok(matched) => if matched && argv_matches(argv,exe,args@) { out == Ok::<(),String>(()) }
            else { out matches Err(e) && e@ == "unit judge command differs from profile"@ },
    }
}

/// The label chooses exactly one source of program identity. In particular,
/// missing PATH on the producer must never select this collector's PATH.
fn producer_command<P:FnOnce(&str)->Result<bool,String>,C:FnOnce()->Result<bool,String>>(
    label:Option<Option<&str>>,prepared:bool,commitment:bool,candidates:bool,path:Option<&str>,
    plain:P,committed:C,argv:&[String],exe:&str,args:&[String],
) -> (out:Result<(),String>)
    requires forall|s:&str| plain.requires((s,)), committed.requires(()),
    ensures match label {
        Some(None) => out matches Err(e) && e@ == "unit environment representation must be a string"@,
        Some(Some(name)) => if prepared || name@ != "sha256"@ {
            out matches Err(e) && e@ == "unsupported unit environment representation"@
        } else { exists|r:Result<bool,String>| #[trigger] committed.ensures((),r) && accepted_command(r,argv,exe,args,out) },
        None => if commitment || candidates {
            out matches Err(e) && e@ == "unit environment representation missing"@
        } else { exists|search:&str,r:Result<bool,String>| #[trigger] plain.ensures((search,),r)
            && search@ == (match path { Some(value) => value@, None => ""@ })
            && accepted_command(r,argv,exe,args,out) },
    },
{
    let kind = match label {
        Some(None) => return Err("unit environment representation must be a string".to_string()),
        Some(Some(name)) => Some(name),
        None => None,
    };
    let found = match environment_mode(kind,prepared,commitment,candidates) {
        Err(e) => return Err(e.to_string()),
        Ok(false) => plain(match path { Some(value) => value, None => "" })?,
        Ok(true) => committed()?,
    };
    if found && command_line(argv,exe,args) { Ok(()) }
    else { Err("unit judge command differs from profile".to_string()) }
}

pub fn stored_report_error(schema: Option<&str>, expected: &str, path: Option<&str>, declared: &str)
    -> (error: Option<&'static str>)
    ensures error == if !(schema matches Some(v) && v@ == expected@) { Some("unit transport failed") }
        else if !(path matches Some(v) && v@ == declared@) { Some("original report path mismatch") }
        else { None },
{
    if !matches!(schema, Some(v) if v == expected) { Some("unit transport failed") }
    else if !matches!(path, Some(v) if v == declared) { Some("original report path mismatch") }
    else { None }
}

pub open spec fn budget_left(limit: u64, consumed: int) -> int {
    if consumed >= limit { 0int } else { limit - consumed }
}

pub fn remaining_limit(limit: u64, consumed: u64) -> (left: u64)
    ensures left == budget_left(limit, consumed as int),
{
    if consumed >= limit { 0 } else { limit - consumed }
}

pub fn restore_stream<E>(remaining: &mut u64, reply: Result<Vec<u8>,E>) -> (out: Result<Vec<u8>,E>)
    ensures out == reply,
        *final(remaining) == match reply {
            Err(_) => *old(remaining),
            Ok(raw) => budget_left(*old(remaining), raw.len() as int) as u64,
        },
{
    let raw = reply?;
    *remaining = remaining_limit(*remaining, raw.len() as u64);
    Ok(raw)
}

/// Preserve the exact resolved path alongside the bytes read under this budget.
/// Resolution failure cannot start a read or be replaced by a read error.
fn read_resolved<F:FnOnce(&String,u64)->Result<Vec<u8>,String>>(
    resolved: Result<String,String>, limit: u64, read: F,
) -> (out: Result<(String,Vec<u8>),String>)
    requires resolved is Ok ==> read.requires((&resolved.unwrap(),limit)),
    ensures match resolved {
        Err(e) => out == Err(e),
        Ok(path) => match out {
            Err(e) => read.ensures((&path,limit),Err(e)),
            Ok((used,raw)) => used == path && read.ensures((&path,limit),Ok(raw)),
        },
    },
{
    let path = resolved?;
    let bytes = read(&path,limit)?;
    Ok((path,bytes))
}

/// A reference is a locator. Charge the referenced report, never the locator.
fn load_report<T,P,F:FnOnce(T,u64)->Result<(T,P,Vec<u8>),String>>(
    retained: bool, published: T, inline: &[u8], limit: u64, load: F,
) -> (out: Result<(T,Option<P>,u64),String>)
    requires retained ==> load.requires((published,limit)),
    ensures if retained {
        exists|reply:Result<(T,P,Vec<u8>),String>| #[trigger] load.ensures((published,limit),reply) &&
            match reply {
                Err(e) => out == Err(e),
                Ok((report,path,raw)) =>
                    out == Ok((report,Some(path),budget_left(limit,raw.len() as int) as u64)),
        }
    } else {
        out == Ok((published,None,budget_left(limit,inline.len() as int) as u64))
    },
{
    if !retained {
        return Ok((published,None,remaining_limit(limit,inline.len() as u64)));
    }
    let reply = load(published,limit);
    let (report,path,raw) = reply?;
    Ok((report,Some(path),remaining_limit(limit,raw.len() as u64)))
}

/// Both stream requests observe the current balance. A failed read consumes nothing.
fn read_stream<E,F:FnOnce(u64)->Result<Vec<u8>,E>>(remaining: &mut u64, read: F)
    -> (out: Result<Vec<u8>,E>)
    requires read.requires((*old(remaining),)),
    ensures read.ensures((*old(remaining),),out),
        match out {
            Err(_) => *final(remaining) == *old(remaining),
            Ok(raw) => *final(remaining) == budget_left(*old(remaining),raw.len() as int),
        },
{
    let reply = read(*remaining);
    restore_stream(remaining,reply)
}

/// Check a supplied binding before considering any competing report error.
fn admit_preparation<'a,B,F:FnOnce(&'a B,u64)->Result<Option<PreparedScope>,String>>(
    binding: Option<&'a B>, scope: &Option<PreparedScope>, transported: bool,
    separate: bool, retained: bool, validate: F,
) -> (out: Result<(),String>)
    requires forall|b:&'a B| binding == Some(b) ==> validate.requires((b,67108864u64)),
    ensures match binding {
        None => if transported {
            out matches Err(e) && e@ == "native short report missing original preparation"@
        } else { response_admitted(retained,separate,out) },
        Some(b) => exists|result:Result<Option<PreparedScope>,String>|
            #[trigger] validate.ensures((b,67108864u64),result) && match result {
                Err(e) => out == Err(e),
                Ok(observed) => if !collection_policy::request_wire::scopes_equal(&observed,scope) {
                    out matches Err(e) && e@ == "original preparation scope differs from collected unit"@
                } else { response_admitted(retained,separate,out) },
            },
    },
{
    if let Some(b) = binding {
        let observed = validate(b,64 * 1024 * 1024)?;
        if !scope_matches(&observed,scope) {
            return Err("original preparation scope differs from collected unit".to_string());
        }
    }
    match preparation_error(binding.is_some(),transported,separate,retained) {
        None => Ok(()),
        Some(reason) => Err(reason.to_string()),
    }
}

spec fn response_admitted(retained: bool, separate: bool, out: Result<(),String>) -> bool {
    if retained && separate {
        out matches Err(e) && e@ == "retained-stream report cannot contain a separate response"@
    } else { out == Ok(()) }
}

fn restore_process<T,F:FnOnce(u64)->Result<(T,u64),String>,I:FnOnce()->Result<T,String>>(
    retained: bool, remaining: u64, restore: F, inline: I,
) -> (out: Result<(T,u64),String>)
    requires if retained { restore.requires((remaining,)) } else { inline.requires(()) },
    ensures if retained { restore.ensures((remaining,),out) } else {
        match out {
            Err(e) => inline.ensures((),Err(e)),
            Ok((process,left)) => inline.ensures((),Ok(process)) && left == remaining,
        }
    },
{
    if retained { restore(remaining) } else { Ok((inline()?,remaining)) }
}

pub fn restore_reference<T,F: FnOnce()->Result<T,String>>(schema: &str, load: F)
    -> (out: Result<T,String>)
    requires schema@ == "chrono-check-reference/v1"@ ==> load.requires(()),
    ensures if schema@ != "chrono-check-reference/v1"@ {
        out matches Err(e) && e@ == "unit report reference schema mismatch"@
    } else { load.ensures((),out) },
{
    if !equal_text(schema,"chrono-check-reference/v1") {
        return Err("unit report reference schema mismatch".to_string());
    }
    load()
}

pub fn report_source<'a,T>(retained: bool, decoded: &'a T, inline: &'a T) -> (source: &'a T)
    ensures source == if retained { decoded } else { inline },
{
    if retained { decoded } else { inline }
}

pub fn preparation_matches(base: bool, actual: &str, candidate: &str, profile: &str,
    expected: &str, scope: bool) -> (ok: bool)
    ensures ok == (base && actual@ == candidate@ && profile@ == expected@ && scope),
{
    base && actual == candidate && profile == expected && scope
}

pub struct OriginalBinding<'a> {
    pub protocol: &'a str,
    pub scope: bool,
    pub base: bool,
    pub candidate: &'a str,
    pub expected: &'a str,
    pub initial: bool,
    pub initial_expected: bool,
    pub profile: &'a str,
    pub profile_expected: &'a str,
    pub config: &'a str,
    pub digest: &'a str,
    pub runner: Option<&'a str>,
    pub expected_runner: &'a str,
    pub producer: &'a str,
    pub judge: &'a str,
    pub stdin: &'a str,
    pub request: &'a str,
    pub response: bool,
    pub cwd: bool,
    pub failure: bool,
}

impl<'a> OriginalBinding<'a> {
    pub fn matches(&self) -> (ok: bool)
        ensures ok == (self.protocol@ == "chrono-ci-judge/v2"@ && self.scope && self.base && self.candidate@ == self.expected@
            && self.initial == self.initial_expected && self.profile@ == self.profile_expected@ && self.config@ == self.digest@
            && (self.runner matches Some(r) && r@ == self.expected_runner@) && self.producer@ == self.judge@
            && self.stdin@ == self.request@ && self.response && self.cwd && !self.failure),
    {
        self.protocol == SCOPED_PROTOCOL && preparation_matches(self.base, self.candidate, self.expected, self.profile, self.profile_expected, self.scope)
            && self.initial == self.initial_expected && self.config == self.digest && matches!(self.runner, Some(r) if r == self.expected_runner)
            && self.producer == self.judge && self.stdin == self.request && self.response && self.cwd && !self.failure
    }
}

pub struct Partition {
    pub schema: bool,
    pub base: bool,
    pub candidate: bool,
    pub scope: bool,
    pub owned: bool,
    pub global: bool,
    pub required: bool,
    pub other: bool,
    pub excluded: bool,
    pub unblocked: bool,
}

impl Partition {
    pub open spec fn accepted(&self) -> bool {
        self.schema && self.base && self.candidate && self.scope && self.owned && self.global
            && self.required && self.other && self.excluded && self.unblocked
    }

    pub fn matches(&self) -> (ok: bool)
        ensures ok == self.accepted(),
    {
        self.schema && self.base && self.candidate && self.scope && self.owned && self.global && self.required && self.other && self.excluded && self.unblocked
    }
}

pub(crate) enum UnitDecision<I> {
    Retained(Option<usize>),
    Verified(I),
}

/// A failure is evidence in its own right. Only a passed original with the
/// correct obligation partition may supply a plan to the replay consumer.
pub(crate) fn inspect_unit<O,I,
    F: FnOnce() -> Result<(Partition,O),String>,
    R: FnOnce(O,&Vec<CheckResult>) -> Result<I,String>>(
    status: Status, rows: &Vec<CheckResult>, partition: F, replay: R,
) -> (out: Result<UnitDecision<I>,String>)
    requires status == Status::Passed ==> partition.requires(()),
        forall|b:Partition,o:O| status == Status::Passed &&
            #[trigger] partition.ensures((),Ok((b,o))) && b.accepted()
            ==> replay.requires((o,rows)),
    ensures if status != Status::Passed {
        match out {
            Ok(UnitDecision::Retained(None)) => !collection_policy::report_failure(rows@),
            Ok(UnitDecision::Retained(Some(i))) => i < rows.len() &&
                (rows@[i as int].status == Status::Failed || rows@[i as int].status == Status::Blocked)
                && forall|j:int| 0 <= j < i ==> rows@[j].status != Status::Failed && rows@[j].status != Status::Blocked,
            _ => false,
        }
    } else {
        (out matches Err(e) && partition.ensures((),Err(e))) ||
        exists|b:Partition,o:O| #[trigger] partition.ensures((),Ok((b,o))) &&
            if !b.accepted() {
                out matches Err(e) && e@ == "unit obligation partition differs from current global plan"@
            } else {
                match out {
                    Err(e) => replay.ensures((o,rows),Err(e)),
                    Ok(UnitDecision::Verified(id)) => replay.ensures((o,rows),Ok(id)),
                    _ => false,
                }
            }
    },
{
    if let Some(index) = original_failure(status,rows) {
        return Ok(UnitDecision::Retained(index));
    }
    let (binding,owned) = partition()?;
    if !binding.matches() {
        return Err("unit obligation partition differs from current global plan".to_string());
    }
    let identity = replay(owned,rows)?;
    Ok(UnitDecision::Verified(identity))
}

/// Use the very same routing reply and plan in both replay stages. A
/// rejected order, plan or tool must not authorize any receipt expansion.
pub(crate) fn replay_ordered<P,O,
    A: FnOnce(&P,&O) -> bool,
    T: FnOnce(&P,&O) -> Result<(),String>,
    R: FnOnce(&P,&O,&Vec<CheckResult>) -> Result<(),String>>(
    plan: &P, rows: &Vec<CheckResult>, routed: Result<O,String>,
    aligned: A, tools: T, receipts: R,
) -> (out: Result<(),String>)
    requires forall|o:O| routed == Ok(o) ==> aligned.requires((plan,&o)),
        forall|o:O| routed == Ok(o) && aligned.ensures((plan,&o),true)
            ==> tools.requires((plan,&o)),
        forall|o:O| routed == Ok(o) && aligned.ensures((plan,&o),true)
            && tools.ensures((plan,&o),Ok(())) ==> receipts.requires((plan,&o,rows)),
    ensures match routed {
        Err(e) => out == Err(e),
        Ok(o) => (aligned.ensures((plan,&o),false) && (out matches Err(e) &&
            e@ == "unit execution plan differs from registered operations/order/bounds"@)) ||
            (aligned.ensures((plan,&o),true) && (
                (out matches Err(e) && tools.ensures((plan,&o),Err(e))) ||
                (tools.ensures((plan,&o),Ok(())) && receipts.ensures((plan,&o,rows),out)))),
    },
{
    let ordered = routed?;
    if !aligned(plan,&ordered) {
        return Err("unit execution plan differs from registered operations/order/bounds".to_string());
    }
    tools(plan,&ordered)?;
    receipts(plan,&ordered,rows)
}

spec fn argv_matches(recorded:&[String], executable:&str, args:Seq<String>) -> bool {
    recorded.len() == args.len() + 1 && recorded@[0]@ == executable@
        && forall|i:int| 0 <= i < args.len() ==> recorded@[i+1]@ == args[i]@
}

/// Both producer and version processes must name the actual executable first.
fn command_line(recorded:&[String], executable:&str, args:&[String]) -> (ok:bool)
    ensures ok == argv_matches(recorded,executable,args@),
{
    if recorded.len() == 0 || recorded.len()-1 != args.len()
        || !equal_text(recorded[0].as_str(),executable) { return false; }
    for i in 0..args.len()
        invariant recorded.len() == args.len()+1, recorded@[0]@ == executable@,
            forall|j:int| 0 <= j < i ==> recorded@[j+1]@ == args@[j]@,
    {
        if !equal_text(recorded[i+1].as_str(),args[i].as_str()) {
            assert(recorded@[i+1]@ != args@[i as int]@);
            return false;
        }
    }
    true
}

struct VersionBinding<'a> {
    program: &'a str,
    declared: Option<&'a str>,
    actual: &'a str,
    digest: &'a str,
    path: bool,
    absolute: bool,
    argv: &'a [String],
    executable: &'a str,
    root: bool,
    environment: bool,
    stdin: &'a str,
    empty: &'a str,
}

impl<'a> VersionBinding<'a> {
    spec fn bound(&self, declared:&str, args:Seq<String>) -> bool {
        self.program@ == declared@ && self.actual@ == self.digest@ && self.path && self.absolute
            && argv_matches(self.argv,self.executable,args)
            && self.root && self.environment && self.stdin@ == self.empty@
    }

    /// Decode arguments only for an intact process. Reject a bad binding
    /// before its probe status or any optional feature replay.
    fn replay<A:FnOnce()->Result<Vec<String>,String>, F:FnOnce()->Result<(),String>>(
        &self, process:Result<(),String>, arguments:A, features:F,
    ) -> (out:Result<(),String>)
        requires process.is_ok() ==> arguments.requires(()), features.requires(()),
        ensures match process {
            Err(e) => out == Err(e),
            Ok(()) => (out matches Err(e) && arguments.ensures((),Err(e))) ||
                (exists|args:Vec<String>| #[trigger] arguments.ensures((),Ok(args)) &&
                    match self.declared {
                        None => out matches Err(e) && e@ == "tool program"@,
                        Some(name) => if self.bound(name,args@) { features.ensures((),out) }
                            else { out matches Err(e) && e@ == "unit tool version/binding mismatch"@ },
                    }),
        },
    {
        process?;
        let args = arguments()?;
        let Some(declared) = self.declared else { return Err("tool program".to_string()); };
        if self.program != declared || self.actual != self.digest || !self.path || !self.absolute
            || !command_line(self.argv,self.executable,&args)
            || !self.root || !self.environment || self.stdin != self.empty {
            return Err("unit tool version/binding mismatch".to_string());
        }
        features()
    }
}

/// Choose the collector's validation contract from the actual preparation and report label.
pub fn identity_environment(label: Option<&str>, prepared: bool) -> (mode: Option<bool>)
    ensures mode == match label {
        None => Some(false),
        Some(value) => if !prepared && value@ == "sha256"@ { Some(true) } else { None },
    },
{
    match label {
        None => Some(false),
        Some(value) if !prepared && equal_text(value,"sha256") => Some(true),
        Some(_) => None,
    }
}

/// Bind the original reply to the expected scoped protocol, request and evidence.
pub fn response_header(protocol: &str, reported: &str, expected: &str, count: usize, evidence: bool)
    -> (valid: bool)
    ensures valid == (protocol@ == "chrono-ci-judge/v2"@ && reported@ == expected@ && count > 0 && evidence),
{
    equal_text(protocol, SCOPED_PROTOCOL) && equal_text(reported, expected) && count > 0 && evidence
}

pub open spec fn row_problem(row: &CheckResult, new_id: bool) -> Option<&'static str> {
    if row.id@ == ""@ || row.cause@ == ""@ || !new_id {
        Some("invalid/duplicate judge result")
    } else { match (row.status, row.exit_code) {
        (Status::Passed, Some(code)) if code != 0 => Some("passed result has failing exit"),
        (Status::Failed, Some(0)) => Some("failed result has successful exit"),
        (Status::NotRequired, Some(_)) => Some("not-required result must have null exit_code"),
        _ => None,
    } }
}

pub fn row_error(row: &CheckResult, new_id: bool) -> (error: Option<&'static str>)
    ensures error == row_problem(row, new_id),
{
    if !new_id || equal_text(row.id.as_str(), "") || equal_text(row.cause.as_str(), "") {
        return Some("invalid/duplicate judge result");
    }
    match (row.status, row.exit_code) {
        (Status::Passed, Some(code)) if code != 0 => Some("passed result has failing exit"),
        (Status::Failed, Some(0)) => Some("failed result has successful exit"),
        (Status::NotRequired, Some(_)) => Some("not-required result must have null exit_code"),
        _ => None,
    }
}

proof fn extend_names(before: Seq<Seq<char>>, name: Seq<char>)
    ensures before.push(name).to_set() == before.to_set().insert(name),
{
    assert forall|key:Seq<char>| before.push(name).to_set().contains(key)
        == before.to_set().insert(name).contains(key) by {
        if before.push(name).contains(key) {
            let j = choose|j:int| 0 <= j < before.push(name).len() && before.push(name)[j] == key;
            if j < before.len() { assert(before[j] == key); }
        }
        if before.contains(key) {
            let j = choose|j:int| 0 <= j < before.len() && before[j] == key;
            assert(before.push(name)[j] == key);
        }
        assert(before.push(name)[before.len() as int] == name);
    }
}

spec fn result_ids(rows: Seq<CheckResult>, end: int) -> Set<Seq<char>> {
    rows.take(end).map_values(|r: CheckResult| r.id@).to_set()
}

spec fn result_issue(rows: Seq<CheckResult>, i: int) -> Option<&'static str> {
    row_problem(&rows[i], !result_ids(rows, i).contains(rows[i].id@))
}

/// A malformed header masks row errors. Only a complete valid prefix
/// can reach the exit/status comparison.
fn response_error(protocol: &str, reported: &str, expected: &str, evidence: bool,
    rows: &Vec<CheckResult>, status: Status, exit: i32) -> (out: Option<&'static str>)
    requires vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
    ensures if protocol@ != "chrono-ci-judge/v2"@ || reported@ != expected@ || rows.len() == 0 || !evidence {
        out == Some("empty or mismatched judge response")
    } else {
        (exists|i:int| 0 <= i < rows.len() && result_issue(rows@, i) == out && out is Some
            && forall|j:int| 0 <= j < i ==> result_issue(rows@, j) is None)
        || ((forall|j:int| 0 <= j < rows.len() ==> result_issue(rows@, j) is None)
            && out == if collection_policy::report_failure(rows@) == (status == Status::Failed || status == Status::Blocked)
                && collection_policy::report_failure(rows@) == (exit != 0)
                && collection_policy::all_not_required(rows@) == (status == Status::NotRequired) {
                None
            } else { Some("judge exit/status/results disagreement") })
    },
{
    if !response_header(protocol, reported, expected, rows.len(), evidence) {
        return Some("empty or mismatched judge response");
    }
    let mut ids = BTreeSet::new();
    assert(result_ids(rows@, 0) =~= Set::<Seq<char>>::empty());
    for i in 0..rows.len()
        invariant protocol@ == "chrono-ci-judge/v2"@, reported@ == expected@, rows.len() > 0, evidence,
            vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
            vstd::std_specs::btree::btree_set_inv(&ids), ids.deep_view() == result_ids(rows@, i as int),
            forall|j:int| 0 <= j < i ==> result_issue(rows@, j) is None,
    {
        let row = &rows[i];
        let fresh = ids.insert(row.id.as_str());
        let error = row_error(row, fresh);
        assert(error == result_issue(rows@, i as int));
        if error.is_some() {
            assert(exists|k:int| 0 <= k < rows.len() && result_issue(rows@, k) == error && error is Some
                && forall|j:int| 0 <= j < k ==> result_issue(rows@, j) is None);
            return error;
        }
        proof {
            let before = rows@.take(i as int).map_values(|r: CheckResult| r.id@);
            assert(rows@.take(i+1).map_values(|r: CheckResult| r.id@) =~= before.push(row.id@));
            extend_names(before, row.id@);
        }
    }
    if collection_policy::unit_outcome_matches(rows, status, exit) { None }
    else { Some("judge exit/status/results disagreement") }
}
}

/// Decode the response recorded by a unit and bind it to the request and process exit.
#[cfg(not(verus_keep_ghost))]
// verus-boundary e21e502804fa16f9d5826b40f60d6ec68bffd91c489fdbbd99dc5d09b32aed3d Deserialize the unit response and supply its evidence object shape to response_error.
pub fn unit_response(value: &Value, request_id: &str, exit: i32) -> Result<Response, String> {
    let response = Response::deserialize(value).map_err(|error| error.to_string())?;
    if let Some(error) = response_error(
        &response.protocol,
        &response.request_id,
        request_id,
        response.evidence.as_object().is_some_and(|e| !e.is_empty()),
        &response.results,
        response.status,
        exit,
    ) {
        return Err(error.into());
    }
    Ok(response)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary af45c4ce65b6b4bbc30036c1bf848ba3ad8d2d287fb539990a8bb05f5c2352ee Resolve the retained artifact and supply native file metadata and bytes to file_read_cap and bounded_original.
fn read(
    root: &Path,
    path: &str,
    policy: &Policy,
    limit_name: &str,
    limit: u64,
) -> Result<Vec<u8>, String> {
    units::artifact_path(path)?;
    if !policy.in_artifact_directory(path) {
        return Err("collection input is not a declared artifact".into());
    }
    let storage = crate::storage::Storage::open(root)?;
    storage.call::<()>(object!({"operation":"retain-read","path":path}))?;
    let resolved: std::path::PathBuf =
        storage.call(object!({"operation":"checked-path","path":path}))?;
    let meta = fs::symlink_metadata(&resolved).map_err(|e| e.to_string())?;
    let overflow = |observed| {
        format!("collection input exceeds {limit_name}: {path} ({observed} > {limit} bytes)")
    };
    let cap = file_read_cap(meta.is_file(), meta.len(), limit).map_err(|reason| match reason {
        FileRejection::NotRegular => format!("collection input must be a regular file: {path}"),
        FileRejection::TooLarge => overflow(meta.len()),
    })?;
    let mut bytes = Vec::new();
    fs::File::open(resolved)
        .map_err(|e| e.to_string())?
        .take(cap)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    verified_collection::bounded_original(bytes, limit).map_err(|size| overflow(size as u64))
}

verus! {
pub open spec fn lower_hex(c: u8) -> bool {
    48 <= c <= 57 || 97 <= c <= 102
}

pub(super) fn digest(s: &str) -> (valid: bool)
    ensures valid == valid_digest(s),
{
    let b = s.as_bytes();
    if b.len() != 64 { return false; }
    let mut i = 0usize;
    while i < b.len()
        invariant b@ == s.spec_bytes(), i <= b.len() == 64, forall|j:int| 0 <= j < i ==> lower_hex(#[trigger] b@[j]),
        decreases b.len() - i,
    {
        let c = b[i];
        if !(b'0' <= c && c <= b'9' || b'a' <= c && c <= b'f') {
            assert(!lower_hex(s.spec_bytes()[i as int]));
            return false;
        }
        i += 1;
    }
    true
}

pub open spec fn report_problem(registered: bool, new_unit: bool, new_path: bool,
    report: Seq<char>, runner: Seq<char>, judge: Seq<char>) -> Option<&'static str> {
    if !registered { Some("unknown unit") }
        else if !new_unit { Some("duplicate unit") }
        else if !new_path { Some("colliding path") }
        else if !digest_text(report) || !digest_text(runner) || !digest_text(judge) {
            Some("invalid identity")
        } else { None }
}

pub fn report_error(registered: bool, new_unit: bool, new_path: bool,
    report: &str, runner: &str, judge: &str) -> (error: Option<&'static str>)
    ensures error == report_problem(registered, new_unit, new_path, report@, runner@, judge@),
{
    if !registered { Some("unknown unit") }
    else if !new_unit { Some("duplicate unit") }
    else if !new_path { Some("colliding path") }
    else if !digest(report) || !digest(runner) || !digest(judge) { Some("invalid identity") }
    else { None }
}

pub open spec fn valid_digest(s: &str) -> bool {
    digest_text(s@)
}

pub open spec fn digest_text(s: Seq<char>) -> bool {
    let bytes = vstd::utf8::encode_utf8(s);
    bytes.len() == 64 && forall|i: int| 0 <= i < 64 ==> lower_hex(#[trigger] bytes[i])
}

spec fn supplied_units(rows: Seq<ReportInput>, end: int) -> Set<Seq<char>> {
    rows.take(end).map_values(|r: ReportInput| r.unit@).to_set()
}

spec fn occupied_paths(rows: Seq<ReportInput>, end: int, manifest: &str, output: &str) -> Set<Seq<char>> {
    rows.take(end).map_values(|r: ReportInput| r.path@).to_set().insert(manifest@).insert(output@)
}

spec fn inventory_issue<V>(rows: Seq<ReportInput>, i: int, manifest: &str, output: &str,
    units: &std::collections::BTreeMap<String,V>) -> Option<&'static str> {
    let row = rows[i];
    report_problem(
        exists|key:String| #[trigger] units@.contains_key(key) && key@ == row.unit@,
        !supplied_units(rows, i).contains(row.unit@),
        !occupied_paths(rows, i, manifest, output).contains(row.path@),
        row.sha256@, row.runner_sha256@, row.judge_sha256@)
}

/// Check manifest order before opening any original. Both reserved paths
/// participate in the same collision check as all preceding report paths.
fn admit_inventory<'a,V>(schema: &str, rows: &'a [ReportInput], manifest: &'a str, output: &'a str,
    units: &std::collections::BTreeMap<String,V>)
    -> (out: Result<BTreeSet<&'a str>, (Option<usize>, &'static str)>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(units),
        vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
    ensures if schema@ != "chrono-ci-collection/v1"@ {
        out == Err::<BTreeSet<&str>, _>((None, "unsupported collection manifest"))
    } else { match out {
        Ok(names) => vstd::std_specs::btree::btree_set_inv(&names)
            && names.deep_view() == supplied_units(rows@, rows.len() as int)
            && forall|j:int| 0 <= j < rows.len() ==> inventory_issue(rows@, j, manifest, output, units) is None,
        Err((None, _)) => false,
        Err((Some(i), reason)) => i < rows.len() && inventory_issue(rows@, i as int, manifest, output, units) == Some(reason)
            && forall|j:int| 0 <= j < i ==> inventory_issue(rows@, j, manifest, output, units) is None,
    } },
{
    if !equal_text(schema, "chrono-ci-collection/v1") {
        return Err((None, "unsupported collection manifest"));
    }
    let mut supplied = BTreeSet::new();
    let mut paths = BTreeSet::new();
    paths.insert(manifest);
    paths.insert(output);
    assert(supplied_units(rows@, 0) =~= Set::<Seq<char>>::empty());
    assert(occupied_paths(rows@, 0, manifest, output) =~= paths.deep_view());
    for i in 0..rows.len()
        invariant
            schema@ == "chrono-ci-collection/v1"@,
            vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(units),
            vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
            vstd::std_specs::btree::btree_set_inv(&supplied), vstd::std_specs::btree::btree_set_inv(&paths),
            supplied.deep_view() == supplied_units(rows@, i as int),
            paths.deep_view() == occupied_paths(rows@, i as int, manifest, output),
            forall|j:int| 0 <= j < i ==> inventory_issue(rows@, j, manifest, output, units) is None,
    {
        let row = &rows[i];
        let registered = units.contains_key(&row.unit);
        let fresh = supplied.insert(row.unit.as_str());
        let vacant = paths.insert(row.path.as_str());
        let error = report_error(registered, fresh, vacant, row.sha256.as_str(),
            row.runner_sha256.as_str(), row.judge_sha256.as_str());
        proof {
            broadcast use vstd::laws_cmp::lemma_ref_obeys_cmp_spec;
            reveal(vstd::laws_cmp::obeys_cmp_ord);
            assert(error == inventory_issue(rows@, i as int, manifest, output, units));
        }
        if let Some(reason) = error { return Err((Some(i), reason)); }
        proof {
            let names = rows@.take(i as int).map_values(|r:ReportInput| r.unit@);
            let files = rows@.take(i as int).map_values(|r:ReportInput| r.path@);
            assert(rows@.take(i+1).map_values(|r:ReportInput| r.unit@) =~= names.push(row.unit@));
            assert(rows@.take(i+1).map_values(|r:ReportInput| r.path@) =~= files.push(row.path@));
            extend_names(names, row.unit@);
            extend_names(files, row.path@);
            assert(paths.deep_view() =~= occupied_paths(rows@, i+1, manifest, output));
        }
    }
    Ok(supplied)
}

/// Only successfully inspected reports can discharge a required unit.
fn account_prefix<'a>(pending: &mut BTreeSet<&'a str>, prefix: &'a [ReportInput])
    requires vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
        vstd::std_specs::btree::btree_set_inv(old(pending)),
    ensures final(pending).deep_view() == old(pending).deep_view().difference(
        supplied_units(prefix@, prefix.len() as int)),
{
    assert(supplied_units(prefix@, 0) =~= Set::<Seq<char>>::empty());
    assert(old(pending).deep_view().difference(supplied_units(prefix@, 0)) =~= old(pending).deep_view());
    for i in 0..prefix.len()
        invariant vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
            vstd::std_specs::btree::btree_set_inv(pending),
            pending.deep_view() == old(pending).deep_view().difference(supplied_units(prefix@, i as int)),
    {
        let name = prefix[i].unit.as_str();
        pending.remove(&name);
        proof {
            let names = prefix@.take(i as int).map_values(|r:ReportInput| r.unit@);
            assert(prefix@.take(i+1).map_values(|r:ReportInput| r.unit@) =~= names.push(name@));
            extend_names(names, name@);
            assert(pending.deep_view() =~= old(pending).deep_view().difference(supplied_units(prefix@, i+1)));
        }
    }
}

pub fn missing_reports<'a>(required: &[&'a str], supplied: &BTreeSet<&str>)
    -> (missing: Vec<&'a str>)
    requires vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(), vstd::std_specs::btree::btree_set_inv(supplied),
    ensures missing@ == required@.filter(|unit: &str| !supplied.deep_view().contains(unit@)),
{
    let mut missing = Vec::new();
    let mut i = 0usize;
    let ghost absent = |unit: &str| !supplied.deep_view().contains(unit@);
    while i < required.len()
        invariant i <= required.len(), absent == (|unit: &str| !supplied.deep_view().contains(unit@)), missing@ == required@.take(i as int).filter(absent),
            vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(), vstd::std_specs::btree::btree_set_inv(supplied),
        decreases required.len() - i,
    {
        let unit = required[i];
        let found = supplied.contains(&unit);
        assert(!found == absent(unit));
        if !found { missing.push(unit); }
        proof {
            assert(required@.take(i+1) =~= required@.take(i as int).push(unit));
            required@.take(i as int).lemma_filter_push(unit, absent);
        }
        i += 1;
    }
    assert(required@.take(i as int) =~= required@);
    missing
}

/// Filter the supplied plan order, both globally and within a scoped unit.
pub fn outside<'a>(names: &[&'a String], selected: &BTreeSet<String>) -> (out: Vec<&'a str>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_set_inv(selected),
    ensures out@.map_values(|s:&str| s@) == names@.map_values(|s:&String| s@)
        .filter(|s:Seq<char>| !selected.deep_view().contains(s)),
{
    let mut out: Vec<&str> = Vec::new();
    let ghost absent = |s:Seq<char>| !selected.deep_view().contains(s);
    for i in 0..names.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_set_inv(selected),
            absent == (|s:Seq<char>| !selected.deep_view().contains(s)),
            out@.map_values(|s:&str| s@) == names@.take(i as int).map_values(|s:&String| s@).filter(absent),
    {
        let name = names[i];
        let ghost before = names@.take(i as int).map_values(|s:&String| s@);
        proof {
            assert(names@.take(i+1).map_values(|s:&String| s@) =~= before.push(name@));
            before.lemma_filter_push(name@,absent);
        }
        if !selected.contains(name) {
            out.push(name.as_str());
            assert(out@.map_values(|s:&str| s@) =~= before.filter(absent).push(name@));
        }
    }
    assert(names@.take(names.len() as int) =~= names@);
    out
}

pub open spec fn has_tool<V>(declared: &std::collections::BTreeMap<String,V>, name: Seq<char>) -> bool {
    exists|key:String| #[trigger] declared@.contains_key(key) && key@ == name
}

/// A tool can serve multiple operations. Count distinct tools, not consumers.
pub fn tools_match<V>(steps: &[(&String,&str)], declared: &std::collections::BTreeMap<String,V>)
    -> (ok: bool)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(declared),
        vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
    ensures ok == (steps@.map_values(|p:(&String,&str)| p.0@).to_set().len() == declared@.len()
        && forall|i:int| 0 <= i < steps.len() ==> has_tool(declared,steps@[i].0@)),
{
    let mut seen = BTreeSet::new();
    let mut distinct = 0usize;
    assert(seen.deep_view() =~= Set::<Seq<char>>::empty());
    for i in 0..steps.len()
        invariant vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
            vstd::std_specs::btree::btree_map_inv(declared),
            vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
            vstd::std_specs::btree::btree_set_inv(&seen),
            distinct == seen.deep_view().len(), distinct <= i,
            seen.deep_view() == steps@.take(i as int).map_values(|p:(&String,&str)| p.0@).to_set(),
            forall|j:int| 0 <= j < i ==> has_tool(declared,steps@[j].0@),
    {
        let id = steps[i].0;
        let present = declared.contains_key(id);
        proof {
            broadcast use vstd::laws_cmp::lemma_ref_obeys_cmp_spec;
            reveal(vstd::laws_cmp::obeys_cmp_ord);
            assert(present == has_tool(declared,id@));
        }
        if !present { return false; }
        if seen.insert(id.as_str()) { distinct += 1; }
        proof {
            let names = steps@.take(i as int).map_values(|p:(&String,&str)| p.0@);
            assert(steps@.take(i+1).map_values(|p:(&String,&str)| p.0@) =~= names.push(id@));
            extend_names(names,id@);
        }
    }
    assert(steps@.take(steps.len() as int) =~= steps@);
    distinct == declared.len()
}

type Definition<'a,D> = (Option<&'a str>, &'a D);

spec fn matches_tool<D>(row:Definition<D>, id:&String) -> bool {
    row.0 matches Some(name) && name@ == id@
}

spec fn sole_tool<D>(rows:Seq<Definition<D>>, id:&String, k:int) -> bool {
    0 <= k < rows.len() && matches_tool(rows[k],id)
        && forall|j:int| 0 <= j < rows.len() && j != k ==> !matches_tool(rows[j],id)
}

#[verifier::prophetic]
spec fn tool_result<'a,T,D,F:Fn(&'a String,&'a T,&'a D)->Result<(),String>>(
    row:(&'a String,&'a T), defs:Option<&[Definition<'a,D>]>, check:F, out:Result<(),String>,
) -> bool {
    match defs {
        None => out matches Err(e) && e@ == "tool declarations missing"@,
        Some(rows) => if exists|k:int| sole_tool(rows@,row.0,k) {
            exists|k:int| sole_tool(rows@,row.0,k) && check.ensures((row.0,row.1,rows@[k].1),out)
        } else { out matches Err(e) && e@ == "unit tool declaration missing/ambiguous"@ },
    }
}

fn replay_tool<'a,T,D,F:Fn(&'a String,&'a T,&'a D)->Result<(),String>>(
    row:(&'a String,&'a T), defs:Option<&[Definition<'a,D>]>, check:&F,
) -> (out:Result<(),String>)
    requires forall|d:&'a D| check.requires((row.0,row.1,d)),
    ensures tool_result(row,defs,*check,out),
{
    let Some(rows) = defs else { return Err("tool declarations missing".to_string()); };
    let id = row.0;
    let same = |i:usize| -> (ok:bool)
        requires i < rows.len(),
        ensures ok == matches_tool(rows@[i as int],id),
        { match rows[i].0 { Some(name) => equal_text(name,id.as_str()), None => false } };
    let Some(k) = unique_declaration(rows.len(),same) else {
        assert forall|j:int| !sole_tool(rows@,id,j) by {
            if sole_tool(rows@,id,j) {
                assert(!same.ensures((j as usize,),false));
                let (a,b) = choose|a:usize,b:usize| a < b < rows.len() &&
                    same.ensures((a,),true) && same.ensures((b,),true);
                assert(matches_tool(rows@[a as int],id) && matches_tool(rows@[b as int],id));
            }
        }
        return Err("unit tool declaration missing/ambiguous".to_string());
    };
    assert forall|j:int| 0 <= j < rows.len() && j != k implies !matches_tool(rows@[j],id) by {
        assert(same.ensures((j as usize,),false));
    }
    assert(sole_tool(rows@,id,k as int));
    check(id,row.1,rows[k].1)
}

#[verifier::prophetic]
spec fn tool_passed<'a,T,D,F:Fn(&'a String,&'a T,&'a D)->Result<(),String>>(
    row:(&'a String,&'a T),defs:Option<&[Definition<'a,D>]>,check:F,
) -> bool {
    exists|r:Result<(),String>| r.is_ok() && tool_result(row,defs,check,r)
}

spec fn tool_order<T>(rows:Seq<(&String,&T)>, tools:&std::collections::BTreeMap<String,T>) -> bool {
    rows.len() == tools@.len() && rows.unref().to_set() == tools@.kv_pairs()
        && vstd::std_specs::btree::increasing_seq(rows.map_values(|p:(&String,&T)| *p.0))
}

/// Consume the actual BTreeMap in key order. No version process may be
/// inspected before the plan's tool set agrees.
fn replay_inventory<'a,T,D,F:Fn(&'a String,&'a T,&'a D)->Result<(),String>>(
    steps:&[(&String,&str)], tools:&'a std::collections::BTreeMap<String,T>,
    defs:Option<&[Definition<'a,D>]>, check:F,
) -> (out:Result<(),String>)
    requires vstd::laws_cmp::obeys_cmp::<String>(), vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
        vstd::std_specs::btree::btree_map_inv(tools),
        vstd::laws_cmp::obeys_cmp::<&str>(), vstd::laws_cmp::obeys_cmp_deep_eq::<&str>(),
        forall|id:&'a String,t:&'a T,d:&'a D| check.requires((id,t,d)),
    ensures if steps@.map_values(|p:(&String,&str)| p.0@).to_set().len() != tools@.len()
            || (exists|i:int| 0 <= i < steps.len() && !has_tool(tools,steps@[i].0@)) {
        out matches Err(e) && e@ == "unit tool set differs from plan"@
    } else { exists|rows:Seq<(&'a String,&'a T)>| #[trigger] tool_order(rows,tools) && match out {
        Ok(()) => forall|i:int| 0 <= i < rows.len() ==> tool_passed(rows[i],defs,check),
        Err(e) => exists|i:int| 0 <= i < rows.len() && tool_result(rows[i],defs,check,Err(e))
            && forall|j:int| 0 <= j < i ==> tool_passed(rows[j],defs,check),
    } },
{
    if !tools_match(steps,tools) { return Err("unit tool set differs from plan".to_string()); }
    let mut iter = tools.iter();
    let ghost rows = iter.remaining();
    assert(tool_order(rows,tools));
    let mut i = 0;
    while i < tools.len()
        invariant forall|id:&'a String,t:&'a T,d:&'a D| check.requires((id,t,d)),
            steps@.map_values(|p:(&String,&str)| p.0@).to_set().len() == tools@.len(),
            forall|j:int| 0 <= j < steps.len() ==> has_tool(tools,steps@[j].0@),
            tool_order(rows,tools), i <= rows.len() == tools.len(),
            iter.remaining() == rows.skip(i as int),
            forall|j:int| 0 <= j < i ==> tool_passed(rows[j],defs,check),
        decreases tools.len() - i,
    {
        let row = iter.next().unwrap();
        assert(row == rows[i as int]);
        let result = replay_tool(row,defs,&check);
        if let Err(e) = result { return Err(e); }
        assert(result.is_ok());
        assert(tool_passed(rows[i as int],defs,check));
        i += 1;
        assert(iter.remaining() =~= rows.skip(i as int));
    }
    Ok(())
}

pub fn tool_consumers<'a>(steps: &[(&String,&'a str)], tool: &str) -> (out: Vec<&'a str>)
    ensures out@ == steps@.filter(|p:(&String,&str)| p.0@ == tool@).map_values(|p:(&String,&str)| p.1),
{
    let ghost uses = |p:(&String,&str)| p.0@ == tool@;
    let mut out = Vec::new();
    for i in 0..steps.len()
        invariant uses == (|p:(&String,&str)| p.0@ == tool@),
            out@ == steps@.take(i as int).filter(uses).map_values(|p:(&String,&str)| p.1),
    {
        let row = steps[i];
        proof {
            assert(steps@.take(i+1) =~= steps@.take(i as int).push(row));
            steps@.take(i as int).lemma_filter_push(row,uses);
        }
        if equal_text(row.0.as_str(),tool) { out.push(row.1); }
        assert(out@ =~= steps@.take(i+1).filter(uses).map_values(|p:(&String,&str)| p.1));
    }
    assert(steps@.take(steps.len() as int) =~= steps@);
    out
}

pub enum VersionCheck { Failed, Accept, Replay, Mismatch }

spec fn version_field(name: &str) -> bool {
    name@ == "id"@ || name@ == "program"@ || name@ == "resolution"@
        || name@ == "version_argv"@ || name@ == "version_requirements"@
}

spec fn supported_declaration(fields: Option<&[&str]>) -> bool {
    match fields {
        None => false,
        Some(keys) => forall|i:int| 0 <= i < keys.len() ==> version_field(#[trigger] keys[i]),
    }
}

fn supported_fields(fields: Option<&[&str]>) -> (supported: bool)
    ensures supported == supported_declaration(fields),
{
    let Some(keys) = fields else { return false };
    for i in 0..keys.len()
        invariant fields == Some(keys), forall|j:int| 0 <= j < i ==> version_field(#[trigger] keys[j]),
    {
        let key = keys[i];
        if !(equal_text(key, "id") || equal_text(key, "program") || equal_text(key, "resolution")
            || equal_text(key, "version_argv") || equal_text(key, "version_requirements")) {
            assert(!version_field(keys[i as int]));
            assert(!supported_declaration(fields)) by {
                if supported_declaration(fields) {
                    assert(version_field(fields.unwrap()[i as int]));
                }
            }
            return false;
        }
    }
    true
}

/// The version decision receives no program identity or raw version string.
pub fn version_check(exit: i32, failed: bool, supported: bool, requirements: Option<bool>) -> (action: VersionCheck)
    ensures action == if exit != 0 || failed { VersionCheck::Failed }
        else if supported && requirements.is_none() { VersionCheck::Accept }
        else if supported && requirements == Some(true) { VersionCheck::Replay }
        else { VersionCheck::Mismatch },
{
    if exit != 0 || failed { return VersionCheck::Failed; }
    if !supported { return VersionCheck::Mismatch; }
    match requirements {
        None => VersionCheck::Accept,
        Some(true) => VersionCheck::Replay,
        Some(false) => VersionCheck::Mismatch,
    }
}

/// A successful probe can request replay only for a nonempty feature list.
fn check_features_for<T, F: FnOnce() -> Result<(), T>, G: FnOnce() -> T, H: FnOnce() -> T>(
    exit: i32, failed: bool, fields: Option<&[&str]>, requirements: Option<Option<usize>>,
    replay: F, probe_error: G, mismatch: H,
) -> (out: Result<(), T>)
    requires replay.requires(()), probe_error.requires(()), mismatch.requires(()),
    ensures if exit != 0 || failed {
        out matches Err(e) && probe_error.ensures((), e)
    } else if supported_declaration(fields) {
        match requirements {
            None => out == Ok::<(),T>(()),
            Some(Some(n)) if n > 0 => replay.ensures((), out),
            _ => out matches Err(e) && mismatch.ensures((), e),
        }
    } else { out matches Err(e) && mismatch.ensures((), e) },
{
    let features = match requirements {
        None => None,
        Some(size) => Some(matches!(size, Some(n) if n > 0)),
    };
    match version_check(exit, failed, supported_fields(fields), features) {
        VersionCheck::Failed => Err(probe_error()),
        VersionCheck::Accept => Ok(()),
        VersionCheck::Replay => replay(),
        VersionCheck::Mismatch => Err(mismatch()),
    }
}

/// The caller supplies the native digest and UTF-8 decoding of each byte stream.
pub fn stream_agrees(recorded_hash: &str, actual_hash: &str, text: &str, decoded: &str) -> (ok: bool)
    ensures ok == (recorded_hash@ == actual_hash@ && text@ == decoded@),
{
    equal_text(recorded_hash, actual_hash) && equal_text(text, decoded)
}

pub fn process_agrees(executable: &str, stdout: bool, stderr: bool,
    environment: &str, bound: bool) -> (ok: bool)
    ensures ok == (valid_digest(executable) && stdout && stderr && valid_digest(environment) && bound),
{
    digest(executable) && stdout && stderr && digest(environment) && bound
}

pub fn publication_schema(retained: bool) -> (schema: &'static str)
    ensures schema@ == if retained { "chrono-check-report/v2"@ } else { "chrono-check-report/v1"@ },
{
    if retained { "chrono-check-report/v2" } else { "chrono-check-report/v1" }
}

pub fn report_transport(schema: Option<&str>, retained: bool, failure: bool) -> (valid: bool)
    ensures valid == (!failure && (schema matches Some(name) && name@ == if retained {
        "chrono-check-report/v2"@
    } else { "chrono-check-report/v1"@ })),
{
    if let Some(name) = schema { !failure && equal_text(name, publication_schema(retained)) }
    else { false }
}

pub fn git_facts_needed(directory: bool, reference: bool, retained: bool) -> (needed: bool)
    ensures needed == (directory || reference || retained),
{
    directory || reference || retained
}

/// The decoded stdout and the post-stream balance come from the same process.
fn bind_git_original<T,F:FnOnce(&T,u64)->Result<Option<String>,String>>(
    restored: Result<(T,u64),String>, directory: bool, reference: bool, retained: bool, bind: F,
) -> (out: Result<(T,Option<String>),String>)
    requires forall|p:&T,n:u64| restored == Ok((*p,n)) && (directory || reference || retained)
        ==> bind.requires((p,n)),
    ensures match restored {
        Err(e) => out == Err(e),
        Ok((process,left)) => if directory || reference || retained {
            match out {
                Err(e) => bind.ensures((&process,left),Err(e)),
                Ok((p,path)) => p == process && bind.ensures((&process,left),Ok(path)),
            }
        } else { out == Ok((process,None)) },
    },
{
    let (process,left) = restored?;
    let path = if git_facts_needed(directory,reference,retained) {
        bind(&process,left)?
    } else { None };
    Ok((process,path))
}

/// Do not publish a path until the bytes actually read match the requested original.
fn checked_git_path<R:FnOnce(u64)->Result<Vec<u8>,String>,
    H:FnOnce(&Vec<u8>)->String, P:FnOnce()->Result<String,String>>(
    remaining:u64, read:R, expected:&str, hash:H, resolve:P,
) -> (out:Result<String,String>)
    requires
        read.requires((remaining,)),
        forall|bytes:&Vec<u8>| read.ensures((remaining,),Ok(*bytes)) ==> hash.requires((bytes,)),
        forall|bytes:&Vec<u8>,observed:String| read.ensures((remaining,),Ok(*bytes)) &&
            hash.ensures((bytes,),observed) && observed@ == expected@ ==> resolve.requires(()),
    ensures (out matches Err(e) && read.ensures((remaining,),Err(e))) ||
        (exists|bytes:Vec<u8>,observed:String| read.ensures((remaining,),Ok(bytes)) &&
            hash.ensures((&bytes,),observed) &&
            if observed@ == expected@ { resolve.ensures((),out) }
            else { out matches Err(e) && e@ == "unit Git facts original digest mismatch"@ }),
{
    let bytes = read(remaining)?;
    let observed = hash(&bytes);
    if !equal_text(&observed, expected) {
        return Err("unit Git facts original digest mismatch".to_string());
    }
    resolve()
}

/// A feature probe must return just the identity of the unit's own tool.
type ProbeReply = (Option<usize>,Option<String>);

/// Pass the complete operation subsequence in plan order for this tool only.
fn replay_features<'a,F:FnOnce(&'static str,Vec<&'a str>)->Result<ProbeReply,String>>(
    steps:&[(&String,&'a str)],id:&str,expected:&str,read:F,
) -> (out:Result<(),String>)
    requires forall|uses:Vec<&'a str>| read.requires(("retained-tool-v1",uses)),
    ensures exists|uses:Vec<&'a str>| uses@ == steps@.filter(|p:(&String,&str)| p.0@ == id@)
        .map_values(|p:(&String,&str)| p.1) &&
        ((out matches Err(e) && read.ensures(("retained-tool-v1",uses),Err(e))) ||
            (exists|r:ProbeReply| #[trigger] read.ensures(("retained-tool-v1",uses),Ok(r)) &&
                if r.0 == Some(1usize) && (r.1 matches Some(s) && s@ == expected@) {
                    out == Ok::<(),String>(())
                } else { out matches Err(e) && e@ == "unit tool replay digest mismatch"@ })),
{
    let uses = tool_consumers(steps,id);
    let (fields,observed) = read("retained-tool-v1",uses)?;
    let value = match &observed { Some(s) => Some(s.as_str()), None => None };
    match retained_tool_reply(fields,value,expected) {
        Ok(()) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

fn retained_tool_reply(fields:Option<usize>, observed:Option<&str>, expected:&str)
    -> (out:Result<(),&'static str>)
    ensures out == if fields == Some(1usize) && (observed matches Some(s) && s@ == expected@)
        { Ok(()) } else { Err("unit tool replay digest mismatch") },
{
    if fields == Some(1usize) {
        if let Some(sha) = observed {
            if equal_text(sha, expected) { return Ok(()); }
        }
    }
    Err("unit tool replay digest mismatch")
}
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary bf2924136b553216ceb7b3fcc74fa4fedaa3de6cd851ac5ed334a943f329335f Borrow JSON field names and array length for check_features_for and supply the native feature query and diagnostics.
pub fn check_unit_version(
    declaration: &Value,
    exit_code: i32,
    failure: Option<&str>,
    check_features: impl FnOnce(&Value) -> Result<(), String>,
) -> Result<(), String> {
    let keys: Option<Vec<_>> = declaration
        .as_object()
        .map(|fields| fields.keys().map(String::as_str).collect());
    let requirements = &declaration["version_requirements"];
    check_features_for(
        exit_code,
        failure.is_some(),
        keys.as_deref(),
        declaration
            .get("version_requirements")
            .map(|value| value.as_array().map(Vec::len)),
        || check_features(requirements),
        || format!("unit tool version probe exited {exit_code}: {failure:?}"),
        || "unit tool version/binding mismatch".into(),
    )
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary c1cf540283f76d96b45e0bcd84971ffa37b70527a2700f4db388ff096a9ab20a Hash and decode raw process streams to supply stream_agrees and process_agrees.
fn process(p: &ProcessResult, environment_matches: bool) -> Result<(), String> {
    if !process_agrees(
        &p.sha256,
        stream_agrees(
            &p.stdout_sha256,
            &sha256(&p.stdout_bytes),
            &p.stdout,
            &String::from_utf8_lossy(&p.stdout_bytes),
        ),
        stream_agrees(
            &p.stderr_sha256,
            &sha256(&p.stderr_bytes),
            &p.stderr,
            &String::from_utf8_lossy(&p.stderr_bytes),
        ),
        &p.environment_digest,
        environment_matches,
    ) {
        return Err("unit original process bytes or identity mismatch".into());
    }
    Ok(())
}

/// Typed report/preparation/receipt/stream acquisition shared by native gather
/// and the canonical collector. Supplying these bytes is not report acceptance.
#[cfg(not(verus_keep_ghost))]
pub struct UnitOriginals {
    pub report: Value,
    pub request: Request,
    pub producer: ProcessResult,
    pub retained_report_path: Option<String>,
    pub git_facts_path: Option<String>,
    pub response_original: Option<(String, Response)>,
}

#[cfg(not(verus_keep_ghost))]
impl UnitOriginals {
    /// Verify the recorded command and its represented environment on the
    /// producer's host, including a bare program selected from its search path.
    // verus-boundary 00b07e28455191e072a744e9eccd35bfb8ad12a02e797350e869c11e70ea1364 Project report fields, process bytes, path observations and native digests for producer_command, committed_program and candidate_match.
    pub fn validate_producer(&self, config: &CheckConfig) -> Result<(), String> {
        let producer = &self.producer;
        let original = &self.request;
        let wire = &self.report["judge"];
        let program = &config.judge.program;
        let candidates = wire.get("program_candidates_sha256");
        producer_command(
            wire.get("environment_representation").map(Value::as_str),
            original.observations["preparation"].is_object(),
            wire.get("unit_environment_digest").is_some(),
            candidates.is_some(),
            producer.environment.get("PATH").map(String::as_str),
            |search| {
                let env = crate::codec::digest(&producer.environment)?;
                after_success(
                    process(producer, producer.environment_digest == env),
                    || {
                        Ok(crate::files::program_candidates(
                            &original.host_root,
                            program,
                            Some(search),
                        )?
                        .contains(&producer.executable))
                    },
                )
            },
            || {
                let commitment = crate::codec::digest(&(
                    &producer.environment_digest,
                    &producer.environment,
                    &wire["program_candidates_sha256"],
                ))?;
                after_success(
                    process(producer, wire["unit_environment_digest"] == commitment),
                    || {
                        committed_program(
                            &producer.environment,
                            program,
                            candidates.is_some(),
                            || producer.executable == original.host_root.join(program),
                            || {
                                candidate_match(
                                    serde_json::from_value(
                                        wire["program_candidates_sha256"].clone(),
                                    )
                                    .ok(),
                                    producer.environment.contains_key("PATH"),
                                    producer.executable.is_absolute(),
                                    producer.executable.file_name()
                                        == Some(std::ffi::OsStr::new(program)),
                                    || crate::codec::digest(&producer.executable),
                                )
                            },
                        )
                    },
                )
            },
            &producer.argv,
            &producer.executable.to_string_lossy(),
            &config.judge.args,
        )
    }
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary e5973016bac8925cfd93dcc1ae4318325ecececb368b5590b7ecb47be851b22e Resolve each original through storage, supplying read_resolved with the native reader and bounded_original. Decode observations for load_report, admit_preparation, restore_process and bind_git_original.
pub fn unit_originals(
    root: &Path,
    config: &CheckConfig,
    unit: &str,
    bytes: &[u8],
    transport: Option<&ArtifactTransport>,
    mut read: impl FnMut(&str, u64) -> Result<Vec<u8>, String>,
) -> Result<UnitOriginals, String> {
    let mut load = |o: &Original, limit: u64| {
        read_resolved(
            originals::original_path(root, o, transport),
            limit,
            |path, limit| {
                let raw = read(path, limit)?;
                verified_collection::bounded_original(raw, limit)
                    .map_err(|_| format!("unit original digest/limit mismatch: {}", o.path))
            },
        )
    };
    let published = json(bytes)?;
    let retained_streams = units::reference_publication(root, config)?;
    let report_schema = publication_schema(retained_streams);
    let limits: CollectionLimits = config
        .policy
        .get("collection_limits")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    let (report, retained_report_path, remaining) = load_report(
        retained_streams,
        published,
        bytes,
        limits.report_bytes,
        |published, limit| {
            let reference: ReportReference =
                serde_json::from_value(published).map_err(|e| e.to_string())?;
            let (path, raw) =
                restore_reference(&reference.schema, || load(&reference.original, limit))?;
            let admitted =
                requirements::admitted_report(&raw, &sha256(&raw), &reference.original.sha256)
                    .ok_or_else(|| format!("original report digest mismatch: {unit} ({path})"))?;
            let original = json(admitted)?;
            if let Some(cause) = stored_report_error(
                original["schema"].as_str(),
                report_schema,
                original["retained_report"].as_str(),
                &reference.original.path,
            ) {
                return Err(format!("{cause}: {unit}"));
            }
            Ok((original, path, raw))
        },
    )?;
    if !report_transport(
        report["schema"].as_str(),
        retained_streams,
        report.get("transport_failure").is_some(),
    ) {
        return Err(format!("unit transport failed: {}", unit));
    }
    let original: Request =
        serde_json::from_value(report["request"].clone()).map_err(|e| e.to_string())?;
    let preparation = original
        .observations
        .get("preparation")
        .filter(|b| b.is_object());
    let mut read = |o: &Original, limit| load(o, limit).map(|(_, bytes)| bytes);
    let admitted = admit_preparation(
        preparation,
        &original.scope,
        transport.is_some(),
        report.get("response").is_some(),
        retained_streams,
        |binding, limit| {
            let checked = originals::with_originals::<()>(
                root,
                object!({"operation":"validate-portable-binding","binding":binding,"transport":transport}),
                |o| read(o, limit),
            );
            after_success(checked, || {
                let prepared: PreparedCheck =
                    serde_json::from_value(binding["result"].clone()).map_err(|e| e.to_string())?;
                Ok(prepared.scope)
            })
        },
    );
    let restored = after_success(admitted, || {
        restore_process(
            retained_streams,
            remaining,
            |mut remaining| {
                let process = originals::with_originals(
                    root,
                    object!({"operation":"restore-scoped-process","process":report["judge"],"limit":remaining}),
                    |original| read_stream(&mut remaining, |limit| read(original, limit)),
                )?;
                Ok((process, remaining))
            },
            || serde_json::from_value(report["judge"].clone()).map_err(|e| e.to_string()),
        )
    });
    let mut response_original = None;
    let (producer, git_facts_path) = bind_git_original(
        restored,
        original.observations.get("git_facts_directory").is_some(),
        originals::verdict_marker(&report["response"])
            || report["response"]["evidence"]
                .get("git_facts_original")
                .is_some(),
        retained_streams,
        |producer: &ProcessResult, mut remaining| {
            let decoded = json(&producer.stdout_bytes)?;
            if let Some((reference, full)) = originals::restore_response(
                &original,
                &decoded,
                &decoded == report_source(retained_streams, &decoded, &report["response"]),
                producer.exit_code,
                |reference, length| {
                    read_stream(&mut remaining, |limit| read(reference, limit.min(length)))
                },
            )? {
                response_original =
                    Some((originals::original_path(root, &reference, transport)?, full));
            }
            let evidence = response_original
                .as_ref()
                .map(|(_, full)| &full.evidence)
                .unwrap_or(&decoded["evidence"]);
            let Some(reference) = originals::git_facts_reference(&original.observations, evidence)?
            else {
                return Ok(None);
            };
            checked_git_path(
                remaining,
                |limit| read(&reference, limit),
                &reference.sha256,
                |bytes| sha256(bytes),
                || originals::original_path(root, &reference, transport),
            )
            .map(Some)
        },
    )?;
    Ok(UnitOriginals {
        report,
        request: original,
        producer,
        retained_report_path,
        git_facts_path,
        response_original,
    })
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 8244a2c44afdb731debb0e31b678d28c38126bd0fe4589623f95ad49bb9b9ab5 Read the JSON envelope and send expand-record through expand_record only on admission.
fn expanded_receipt(
    session: &mut crate::runtime_session::Session,
    row: &Value,
) -> Result<Receipt, String> {
    let original = &row["receipt"];
    expand_record(
        row.get("process").is_some(),
        original["process"].get("encoding").is_some(),
        || session.call(object!({"operation":"expand-record","record":original})),
    )
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 2ca0f2b85f897eb65cc5a116b193124bd55392e723af294184327aa10689f910 Bind the retained session to session_outcomes, then apply close_result before a response or collection_check to its actual rows.
pub(super) fn collect(
    req: &Request,
    reader: &Reader,
    manifest: &str,
    config: &CheckConfig,
    snapshot: &Snapshot,
    selected: &BTreeSet<String>,
    methods: &BTreeMap<String, Vec<Method>>,
    declarations: &Value,
    environment_policy: &Value,
) -> Result<Response, String> {
    use crate::storage::{Storage, close_message, close_result, session_outcomes};
    let (reply, closed) = session_outcomes(
        Storage::open(&req.host_root)?,
        |_| {
            collect_checked(
                req,
                reader,
                manifest,
                config,
                snapshot,
                selected,
                methods,
                declarations,
                environment_policy,
            )
        },
        Storage::close,
    );
    let mut response = match reply {
        Ok(response) => response,
        Err(error) => return close_result(Err(error), closed).map_err(close_message),
    };
    verified_collection::collection_check(
        &mut response.results,
        closed,
        verified_collection::CollectionCheck::Storage,
    )?;
    Ok(response)
}

/// Check the whole inventory before consuming reports. A failed admission must
/// identify the rejected row without presenting unvisited rows as verified.
#[cfg(not(verus_keep_ghost))]
// verus-boundary d9c520f20eda786a3d585dda3ed773bad0990af84625c40f9a558fdcbcaba7c9 Decode the manifest and encode locators from admit_inventory, missing_reports and the read_prefix results accounted by account_prefix.
pub fn inspect_collection(
    bytes: Result<Vec<u8>, String>,
    manifest: &str,
    output: &str,
    units: &BTreeMap<String, crate::wire::Unit>,
    required: &[String],
    inspect: impl FnMut(&originals::ReportInput) -> Result<Value, String>,
) -> Result<(String, Vec<Value>), (String, Value)> {
    let manifest_sha256 = bytes.as_ref().ok().map(|raw| sha256(raw));
    let decoded = bytes.and_then(|raw| decode::<Manifest>(&raw));
    let mut reports = vec![];
    let mut pending: BTreeSet<_> = required.iter().map(String::as_str).collect();
    let mut missing = Vec::new();
    let mut rejected = None;
    let check = (|| -> Result<(), String> {
        let inputs = decoded.as_ref().map_err(Clone::clone)?;
        let locator =
            |r: &originals::ReportInput| object!({"unit":r.unit, "path":r.path, "sha256":r.sha256});
        let supplied = admit_inventory(&inputs.schema, &inputs.reports, manifest, output, units)
            .map_err(|(index, reason)| {
                let Some(index) = index else {
                    return reason.to_owned();
                };
                let input = &inputs.reports[index];
                rejected = Some(locator(input));
                format!("{reason} in CI unit report: {}", input.unit)
            })?;
        missing = missing_reports(&pending.iter().copied().collect::<Vec<_>>(), &supplied);
        let inspect = std::cell::RefCell::new(inspect);
        let (prefix, failure) = consume_inventory(&missing, || {
            requirements::read_prefix(&inputs.reports, |input| inspect.borrow_mut()(input))
        })
        .ok_or_else(|| format!("missing required CI unit report: {}", missing.join(", ")))?;
        reports = prefix;
        if let Some(error) = failure {
            rejected = Some(locator(&inputs.reports[reports.len()]));
            account_prefix(&mut pending, &inputs.reports[..reports.len()]);
            return Err(error);
        }
        Ok(())
    })();
    match (check, manifest_sha256) {
        (Ok(()), Some(digest)) => Ok((digest, reports)),
        (Err(cause), digest) => Err((
            cause,
            object!({
                "manifest_sha256":digest, "reports":reports, "unverified_units":pending,
                "missing_units":missing, "rejected_report":rejected
            }),
        )),
        (Ok(()), None) => unreachable!("reading the manifest is required for success"),
    }
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 0ea5ac6fbff3971b1691d02b2f3aaefb61a0f3952a7e2ba5c4a37bbebb76d449 Decode unit originals and project partition observations for inspect_unit. Supply the scoped plan and unit_order reply to replay_ordered and publish the retained failure or verified identity.
fn collect_checked(
    req: &Request,
    reader: &Reader,
    manifest: &str,
    config: &CheckConfig,
    snapshot: &Snapshot,
    selected: &BTreeSet<String>,
    methods: &BTreeMap<String, Vec<Method>>,
    declarations: &Value,
    environment_policy: &Value,
) -> Result<Response, String> {
    let p = &snapshot.policy;
    let units = p
        .units
        .as_ref()
        .ok_or("collection requires registered units")?;
    let required = units::required(&req.host_root, units, selected)?;
    let limits = p.collection_limits.clone().unwrap_or_default();
    let manifest_bytes = read(
        &req.host_root,
        manifest,
        p,
        "manifest_bytes",
        limits.manifest_bytes,
    );
    let not_required = outside(&snapshot.plans.keys().collect::<Vec<_>>(), selected);
    let selected_names: Vec<_> = selected.iter().collect();
    let mut results = vec![CheckResult {
        id: "ci.inventory".into(),
        status: Status::Passed,
        cause: "fixed endpoints, complete global selection and explicit unit assignments validated"
            .into(),
        exit_code: None,
    }];
    let mut retained_originals = Vec::new();
    let retained_streams = units::reference_publication(&req.host_root, config)?;
    let inspect = |input: &originals::ReportInput| -> Result<Value, String> {
        let originals = read_unit_input(req, input, config, p, &limits)?;
        retained_originals.extend(originals.retained_report_path);
        retained_originals.extend(originals.git_facts_path);
        let original = originals.request;
        let producer = originals.producer;
        let response = decode_unit_input(
            req,
            input,
            &originals.report,
            &original,
            &producer,
            retained_streams,
        )?;
        let response = originals
            .response_original
            .map(|(path, full)| {
                retained_originals.push(path);
                full
            })
            .unwrap_or(response);
        let e = &response.evidence;
        let decision = inspect_unit(
            response.status,
            &response.results,
            || {
                let owned = units::selection(&req.host_root, units, selected, &input.unit)?;
                let binding = Partition {
                    schema: e["scope"] == config.schema,
                    base: e["base"] == object!(req.base),
                    candidate: e["candidate"] == req.candidate,
                    scope: e["execution_scope"] == object!(original.scope),
                    owned: e["selected"] == object!(owned),
                    global: e["global_selected"] == object!(selected),
                    required: e["required_units"] == object!(required),
                    other: e["assigned_elsewhere"] == object!(outside(&selected_names, &owned)),
                    excluded: e["not_required"] == object!(not_required),
                    unblocked: e["blocked"] == object!([]),
                };
                Ok((binding, owned))
            },
            |owned, unit_results| {
                let plan: Execution =
                    serde_json::from_value(e["plan"].clone()).map_err(|e| e.to_string())?;
                let routes = super::route_query::installed(
                    &req.host_root,
                    &snapshot.tools,
                    "chrono-judge-routes",
                )?;
                super::route_query::check_scoped_plan(
                    &plan,
                    &plan.identity,
                    &super::scoped_binding(&original),
                    &super::report_path(&req.host_root, &original, config)?,
                    |operation, request| {
                        super::route_query::read(&req.host_root, &routes, operation, request)
                    },
                )?;
                let routed = unit_order(
                    plan.root == original.host_root,
                    || check_environment(environment_policy, &plan.environment),
                    || {
                        super::route_query::Graph {
                            selected: &owned,
                            plans: &snapshot.plans,
                            methods,
                            execute: &snapshot.execute,
                        }
                        .ordered(
                            &req.host_root,
                            &routes,
                            Some(&plan.binding),
                            super::route_query::read,
                        )
                    },
                );
                replay_ordered(
                    &plan,
                    unit_results,
                    routed,
                    |plan, ordered| {
                        same_execution_plan(
                            plan.scheduling == snapshot.scheduling,
                            || object!(ordered.selected) == object!(plan.selected),
                            || object!(ordered.operations) == object!(plan.operations),
                        )
                    },
                    |plan, ordered| {
                        replay_tools(req, &routes, plan, &ordered.operations, declarations)
                    },
                    |plan, ordered, rows| {
                        replay_receipts(
                            req,
                            reader,
                            snapshot,
                            &routes,
                            plan,
                            &ordered.operations,
                            rows,
                            &not_required,
                            e,
                        )
                    },
                )?;
                Ok(plan.identity)
            },
        )?;
        let identity = match decision {
            UnitDecision::Verified(id) => id,
            UnitDecision::Retained(index) => {
                let reference = format!("original report {} ({})", input.path, input.sha256);
                let cause = match index {
                    Some(index) => {
                        let row = &response.results[index];
                        format!("{} | {} ({reference})", row.id, row.cause)
                    }
                    None => format!("unit failed; {reference}"),
                };
                results.push(CheckResult {
                    id: format!("ci.unit.{}", input.unit),
                    status: Status::Failed,
                    cause,
                    exit_code: Some(producer.exit_code),
                });
                return Ok(
                    object!({"unit":input.unit,"path":input.path,"sha256":input.sha256,"status":"failed-original-retained"}),
                );
            }
        };
        results.push(CheckResult {
            id: format!("ci.unit.{}", input.unit),
            status: Status::Passed,
            cause: "original unit report verified against fixed endpoints and candidate plan"
                .into(),
            exit_code: None,
        });
        Ok(
            object!({"unit":input.unit,"path":input.path,"sha256":input.sha256,"runner_sha256":input.runner_sha256,"judge_sha256":input.judge_sha256,"plan":identity,"status":"verified"}),
        )
    };
    let (manifest_sha256, verified) = match inspect_collection(
        manifest_bytes,
        manifest,
        &config.report_path,
        units,
        &required,
        inspect,
    ) {
        Ok(verified) => verified,
        Err((cause, diagnostics)) => {
            let (status, failures) = verified_collection::rejected_collection(results, cause);
            return Ok(Response {
                protocol: units::scope_protocol(req).into(),
                request_id: req.request_id.clone(),
                status,
                results: failures,
                evidence: object!({
                    "scope":config.schema, "execution_scope":req.scope,
                    "base":req.base, "candidate":req.candidate, "global_selected":selected,
                    "required_units":required, "collection_failure":diagnostics,
                    "retained_originals":retained_originals, "executed":[], "parity":"unestablished"
                }),
            });
        }
    };
    Ok(Response {
        protocol: units::scope_protocol(req).into(),
        request_id: req.request_id.clone(),
        status: verified_collection::response_status(&results),
        results,
        evidence: object!({"scope":config.schema,"execution_scope":req.scope,"base":req.base,"candidate":req.candidate,
            "global_selected":selected,"required_units":required,"manifest_sha256":manifest_sha256,"reports":verified,
            "collection_limits":limits,"retained_originals":retained_originals,
            "executed":[],"acceptance":"global collection; no business operations executed",
            "input_closure":"incomplete: report identity pins are caller supplied; build provenance and external input closure are not certified",
            "parity":"unestablished"}),
    })
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary b9fc6189ffe254ad626170f4b2a3c3ba634d5e873128071bc8eccb2b65b43e0d Read bounded report bytes and supply observed digest and artifact policy to restore_input before unit_originals and validate_producer.
fn read_unit_input(
    req: &Request,
    input: &originals::ReportInput,
    config: &CheckConfig,
    p: &Policy,
    limits: &CollectionLimits,
) -> Result<UnitOriginals, String> {
    let bytes = read(
        &req.host_root,
        &input.path,
        p,
        "report_bytes",
        limits.report_bytes,
    )?;
    restore_input(
        &bytes,
        &sha256(&bytes),
        &input.sha256,
        format!("unit report digest mismatch: {}", input.unit),
        || {
            input
                .artifacts
                .as_ref()
                .is_none_or(|t| p.in_artifact_directory(&t.directory))
        },
        |admitted| {
            let originals = unit_originals(
                &req.host_root,
                config,
                &input.unit,
                admitted,
                input.artifacts.as_ref(),
                |path, limit| {
                    read(
                        &req.host_root,
                        path,
                        p,
                        "report_bytes (original/stream budget)",
                        limit,
                    )
                },
            )?;
            originals.validate_producer(config)?;

            Ok(originals)
        },
    )
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 258bfb71c9b69a46e66b6dc4addd3e2b1c5ca01ed442f6f4db82d91685c6aa13 Deserialize the prepared request and stdout into preparation_matches, report_source and OriginalBinding and preserve native host paths.
pub fn decode_unit_input(
    req: &Request,
    input: &originals::ReportInput,
    report: &Value,
    original: &Request,
    producer: &ProcessResult,
    retained_streams: bool,
) -> Result<Response, String> {
    if let Some(binding) = original
        .observations
        .get("preparation")
        .filter(|b| b.is_object())
    {
        let prepared: PreparedCheck =
            serde_json::from_value(binding["result"].clone()).map_err(|e| e.to_string())?;
        if !preparation_matches(
            prepared.base == req.base,
            &prepared.candidate,
            &req.candidate,
            &prepared.profile,
            &req.config_path,
            crate::wire::scope_matches(&prepared.scope, &original.scope),
        ) {
            return Err("original preparation differs from collected unit".into());
        }
    }
    let decoded = json(&producer.stdout_bytes)?;
    let response_value = report_source(retained_streams, &decoded, &report["response"]);
    let response = unit_response(response_value, &original.request_id, producer.exit_code)?;
    let binding = OriginalBinding {
        protocol: &original.protocol,
        scope: crate::wire::scope_matches(
            &original.scope,
            &Some(Scope::Unit {
                unit: input.unit.clone(),
            }),
        ),
        base: original.base == req.base,
        candidate: &original.candidate,
        expected: &req.candidate,
        initial: original.initial,
        initial_expected: req.initial,
        profile: &original.config_path,
        profile_expected: &req.config_path,
        config: &original.config_sha256,
        digest: &req.config_sha256,
        runner: report["runner"]["sha256"].as_str(),
        expected_runner: &input.runner_sha256,
        producer: &producer.sha256,
        judge: &input.judge_sha256,
        stdin: &producer.stdin_sha256,
        request: &sha256(&serde_json::to_vec(original).map_err(|e| e.to_string())?),
        response: &decoded == response_value,
        cwd: producer.cwd == original.host_root,
        failure: producer.failure.is_some(),
    };
    if !binding.matches() {
        return Err(format!(
            "unit endpoints/config/scope/executable/original response mismatch: {}",
            input.unit
        ));
    }

    Ok(response)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 51002f34bf4b70c1586d64b8f1c74fd680ff7ba59f731967e0d8ed89dafaa7d8 Borrow JSON literal and inheritance entries without filtering for replay_environment against the recorded map.
pub fn check_environment(
    environment_policy: &Value,
    environment: &BTreeMap<String, String>,
) -> Result<(), String> {
    let values = environment_policy["values"].as_object().map(|fields| {
        fields
            .iter()
            .map(|(key, value)| (key, value.as_str()))
            .collect::<Vec<_>>()
    });
    let inherit = environment_policy["inherit"]
        .as_array()
        .map(|rows| rows.iter().map(Value::as_str).collect::<Vec<_>>());
    replay_environment(environment, values.as_deref(), inherit.as_deref()).map_err(String::from)
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 01e19531604a2820ce0617c9d4796b0e9d92beb3ce816c87378086f4bffab1c5 Bind plan operations and JSON declarations to replay_inventory, process observations to VersionBinding and the route transport to replay_features.
fn replay_tools(
    req: &Request,
    routes: &Path,
    plan: &Execution,
    operations: &[crate::route_wire::Operation],
    declarations: &Value,
) -> Result<(), String> {
    let steps: Vec<_> = operations
        .iter()
        .map(|op| (&op.method.tool, op.method.operation.as_str()))
        .collect();
    let definitions = declarations.as_array().map(|items| {
        items
            .iter()
            .map(|d| (d["id"].as_str(), d))
            .collect::<Vec<_>>()
    });
    replay_inventory(
        &steps,
        &plan.tools,
        definitions.as_deref(),
        |id, tool, declaration| {
            let version = &tool.version;
            let intact = process(
                version,
                version.environment_digest == crate::codec::digest(&version.environment)?,
            );
            let binding = VersionBinding {
                program: &tool.program,
                declared: declaration["program"].as_str(),
                actual: &version.sha256,
                digest: &tool.sha256,
                path: version.executable == tool.path,
                absolute: tool.path.is_absolute(),
                argv: &version.argv,
                executable: &tool.path.to_string_lossy(),
                root: version.cwd == plan.root,
                environment: version.environment == plan.environment,
                stdin: &version.stdin_sha256,
                empty: &sha256(&[]),
            };
            binding.replay(intact, || strings(&declaration["version_argv"]), || {
                check_unit_version(
                    declaration,
                    version.exit_code,
                    version.failure.as_deref(),
                    |requirements| {
                        replay_features(&steps, id, &tool.sha256, |operation, consumers| {
                            let reply: Value = super::route_query::read(
                                &req.host_root,
                                routes,
                                operation,
                                &object!({
                                    "tool":tool, "program":tool.program, "version_argv":declaration["version_argv"],
                                    "environment":plan.environment, "root":plan.root,
                                    "version_requirements":requirements, "consumers":consumers
                                }),
                            )?;
                            Ok((reply.as_object().map(|fields| fields.len()),
                                reply.get("sha256").and_then(Value::as_str).map(str::to_owned)))
                        })
                    },
                )
            })
        },
    )
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 11f04bb5842b69498924b4480e567d93b37d60e078700e102d26df207d8c9e3b Pass runner observations to expand_batch and send supplied_receipts after a successful close. Use take_error and bind_receipt in plan order before final coverage.
fn replay_receipts(
    req: &Request,
    reader: &Reader,
    snapshot: &Snapshot,
    routes: &Path,
    plan: &Execution,
    operations: &[crate::route_wire::Operation],
    unit_results: &Vec<CheckResult>,
    not_required: &Vec<&str>,
    e: &Value,
) -> Result<(), String> {
    let expected_ops: Vec<_> = operations
        .iter()
        .map(|o| o.method.operation.clone())
        .collect();
    let expected_ids = verified_collection::borrow_texts(&expected_ops);
    let binding =
        source_binding::Binding::prepare(reader, &req.host_root, operations, &snapshot.filemap)?;
    let executed = e["executed"].as_array().ok_or("unit executions missing")?;
    if let Some(error) = verified_collection::execution_error(
        e["operations"] == object!(expected_ops),
        executed.len(),
        operations.len(),
        e["execution_evidence_schema"].as_str(),
    ) {
        return Err(error.into());
    }
    let program = crate::observed::installed(&req.host_root)?;
    let evidence = std::cell::RefCell::new(crate::runtime_session::Session::open(
        &req.host_root,
        &program,
        "judge-evidence-v1",
    )?);
    let receipts = expand_batch(executed.len(), |i| {
        expanded_receipt(&mut evidence.borrow_mut(), &executed[i])
    });
    let checks = std::cell::RefCell::new(after_success(evidence.into_inner().close(), || {
        let supplied = supplied_receipts(&expected_ids, &receipts);
        super::route_query::check_receipts(
            plan,
            &plan.identity,
            &plan.operations,
            |op| op.method.operation.as_str(),
            supplied,
            |operation, request| {
                super::route_query::read(&req.host_root, routes, operation, request)
            },
        )
    })?);
    let verified = verify_in_order(operations.len(), |i| {
        let operation = &operations[i].method.operation;
        bind_receipt(
            receipts[i].as_ref().map_err(Clone::clone),
            || take_error(&mut checks.borrow_mut(), operation),
            |receipt| {
                after_success(binding.check("passed", operation, Some(receipt)), || {
                    if !verified_collection::operation_accepted(
                        unit_results,
                        operation,
                        executed[i]["operation"].as_str(),
                        receipt.process.exit_code,
                        receipt.process.failure.is_some(),
                    ) {
                        return Err("unit operation original evidence failed or disagrees".into());
                    }
                    Ok(())
                })
            },
        )
        .err()
    });
    // Successful replacement markers are not emitted by the scoped producer.
    after_success(verified.map_err(|(_, error)| error), || {
        if !verified_collection::coverage_accepted(unit_results, &expected_ids, not_required) {
            return Err("unit result coverage differs from plan".into());
        }
        Ok(())
    })
}
