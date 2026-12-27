//! Boundaries of the CI judge's collection policy, checked against the production implementation.
#![allow(unexpected_cfgs)]
#[cfg(verus_keep_ghost)]
#[path = "../../judge-ci/src/verified_collection.rs"]
mod policy;
#[cfg(not(verus_keep_ghost))]
use chrono_judge_ci::verified_collection as policy;
use policy::result_types::{CheckResult, Status};
#[path = "support/expect.rs"]
mod expectation;
use expectation::expect;
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
/// A retained failure cannot ask for selection, even with no failing row.
fn originals_skip_selection() {
    use policy::unit_admission::{inspect_unit,Partition,UnitDecision};
    let rows = vec![result("ok",Status::Passed,Some(0)),
        result("stop",Status::Blocked,None),result("late",Status::Failed,Some(1))];
    let first = inspect_unit(Status::Failed,&rows,
        || -> Result<(Partition,u8),String> requires false, {Err(String::new())},
        |_:u8,_:&Vec<CheckResult>| -> Result<u8,String> requires false, {Ok(1)});
    assert(first matches Ok(UnitDecision::Retained(Some(1))));
    let none = inspect_unit(Status::Blocked,&Vec::new(),
        || -> Result<(Partition,u8),String> requires false, {Err(String::new())},
        |_:u8,_:&Vec<CheckResult>| -> Result<u8,String> requires false, {Ok(1)});
    assert(none matches Ok(UnitDecision::Retained(None)));
}

fn partition_error_suppresses_replay(rows:&Vec<CheckResult>,error:String) {
    use policy::unit_admission::{inspect_unit,Partition};
    let selection = inspect_unit(Status::Passed,rows,
        || -> (r:Result<(Partition,u8),String>) ensures r==Err::<(Partition,u8),String>(error),
            {Err(error.clone())},
        |_:u8,_:&Vec<CheckResult>| -> Result<u8,String> requires false, {Ok(1)});
    assert(selection matches Err(e) && e==error);
    let mismatch = inspect_unit(Status::Passed,rows,
        || -> (r:Result<(Partition,u8),String>) ensures r matches Ok((b,7)) && !b.global,
        { Ok((Partition {schema:true,base:true,candidate:true,scope:true,owned:true,
            global:false,required:true,other:true,excluded:true,unblocked:true},7)) },
        |_:u8,_:&Vec<CheckResult>| -> Result<u8,String> requires false, {Ok(1)});
    assert(mismatch matches Err(e) && e@=="unit obligation partition differs from current global plan"@);
}

fn replay_identity_or_first_error(rows:&Vec<CheckResult>,error:String,ok:bool) {
    use policy::unit_admission::{inspect_unit,Partition,UnitDecision};
    let out = inspect_unit(Status::Passed,rows,
        || -> (r:Result<(Partition,u8),String>) ensures r matches Ok((b,7)) && b.accepted(),
        { Ok((Partition {schema:true,base:true,candidate:true,scope:true,owned:true,
            global:true,required:true,other:true,excluded:true,unblocked:true},7)) },
        |owned:u8,original:&Vec<CheckResult>| -> (r:Result<u8,String>)
            requires owned==7, original==rows,
            ensures if ok { r==Ok::<u8,String>(19) } else { r==Err::<u8,String>(error) },
            {if ok {Ok(19)} else {Err(error.clone())}});
    assert(if ok { out matches Ok(UnitDecision::Verified(19)) } else { out matches Err(e) && e==error });
}

fn order_rejection_prevents_tool_queries(rows:&Vec<CheckResult>,error:String) {
    use policy::unit_admission::replay_ordered;
    let rejected = replay_ordered(&3u8,rows,Err(error.clone()),
        |_:&u8,_:&u8| -> bool requires false, {true},
        |_:&u8,_:&u8| -> Result<(),String> requires false, {Ok(())},
        |_:&u8,_:&u8,_:&Vec<CheckResult>| -> Result<(),String> requires false, {Ok(())});
    assert(rejected==Err::<(),String>(error));
    let mismatch = replay_ordered(&3u8,rows,Ok(7u8),
        |p:&u8,o:&u8| -> (v:bool) requires *p==3,*o==7, ensures !v, {false},
        |_:&u8,_:&u8| -> Result<(),String> requires false, {Ok(())},
        |_:&u8,_:&u8,_:&Vec<CheckResult>| -> Result<(),String> requires false, {Ok(())});
    assert(mismatch matches Err(e) && e@=="unit execution plan differs from registered operations/order/bounds"@);
}

fn only_verified_tools_reach_receipts(rows:&Vec<CheckResult>,error:String,tools_ok:bool,receipt_ok:bool) {
    use policy::unit_admission::replay_ordered;
    let out = replay_ordered(&3u8,rows,Ok(7u8),
        |p:&u8,o:&u8| -> (v:bool) requires *p==3,*o==7, ensures v, {true},
        |p:&u8,o:&u8| -> (v:Result<(),String>) requires *p==3,*o==7,
            ensures if tools_ok { v==Ok::<(),String>(()) } else { v==Err::<(),String>(error) },
            {if tools_ok {Ok(())} else {Err(error.clone())}},
        |p:&u8,o:&u8,r:&Vec<CheckResult>| -> (v:Result<(),String>)
            requires tools_ok,*p==3,*o==7,r==rows,
            ensures if receipt_ok { v==Ok::<(),String>(()) } else { v matches Err(e) && e@=="receipt"@ },
            {if receipt_ok {Ok(())} else {Err("receipt".to_string())}});
    assert(if !tools_ok {out==Err::<(),String>(error)}
        else if receipt_ok {out==Ok::<(),String>(())}
        else {out matches Err(e) && e@=="receipt"@});
}

type TestNames=std::collections::BTreeSet<String>;
type TestPlans=std::collections::BTreeMap<String,u8>;

/// A failed consumption check must keep its own diagnostic even when
/// Projects would also reject the affected owners.
fn consumption_refusal_precedes_projects(error:String,affected:&TestNames)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
{
    use policy::judge_request::register_selection;
    let initial=register_selection(Some(2),affected,TestNames::new(),Err(error.clone()),
        |_:&TestNames| -> Result<(),String> requires false, {Ok(())},
        |s:TestNames| -> Result<(TestNames,u8),String> requires false, {Ok((s,0))});
    assert(initial matches Err(e) && e==error);
}

/// A v2 pair refusal suppresses registration, method assembly and both routes.
fn owner_refusal_precedes_registration(error:String,affected:&TestNames)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
{
    use policy::judge_request::{register_selection,route_registered};
    let initial=register_selection(Some(2),affected,TestNames::new(),Ok(TestNames::new()),
        |a:&TestNames| -> (r:Result<(),String>) requires a==affected,
            ensures r==Err::<(),String>(error), {Err(error.clone())},
        |s:TestNames| -> Result<(TestNames,u8),String> requires false, {Ok((s,0))});
    assert(initial==Err::<(TestNames,u8),String>(error));
    let out=route_registered(initial,&TestPlans::new(),affected,
        || -> u8 requires false, {0},
        |_:&TestNames,_:&TestPlans,_:&u8| -> Result<u8,String> requires false, {Ok(0)},
        |_:&TestNames,_:&u8,_:u8| -> Result<(),String> requires false, {Ok(())});
    assert(out matches Err(e) && e==error);
}

/// Overlapping causes are a set union. A v1 registry sees the new evidence
/// even though it never calls Projects, and its error survives unchanged.
fn evidence_joins_the_graph_before_registration(a:String,b:String,c:String,error:String)
    requires a@!=b@,a@!=c@,b@!=c@,vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
{
    use policy::judge_request::register_selection;
    let mut graph=TestNames::new();
    graph.insert(a.clone());
    graph.insert(c.clone());
    let mut additions=TestNames::new();
    additions.insert(a.clone());
    additions.insert(b.clone());
    assert(graph.deep_view().union(additions.deep_view()) =~= set![a@,b@,c@]);
    let out=register_selection(Some(1),&TestNames::new(),graph,Ok(additions),
        |_:&TestNames| -> Result<(),String> requires false, {Ok(())},
        |s:TestNames| -> (r:Result<(TestNames,u8),String>)
            requires s.deep_view()==set![a@,b@,c@],
            ensures r==Err::<(TestNames,u8),String>(error), {Err(error.clone())});
    assert(out matches Err(e) && e==error);
}

proof fn empty_has_no_gaps(tests:&TestNames,plans:&TestPlans,blocked:Seq<Seq<char>>)
    requires tests.len()==0,policy::judge_request::selection_gaps(tests,plans,blocked),
    ensures blocked.len()==0,
{
    use policy::judge_request::plan_exists;
    let keys=choose|keys:Seq<&String>| keys.len()==tests.len() && keys.unref().to_set()==tests@ &&
        #[trigger] vstd::std_specs::btree::increasing_seq(keys) &&
        blocked==keys.filter(|t:&String| !plan_exists(plans,t))
            .map_values(|t:&String| "affected binding removed: "@ + t@);
    assert(keys =~= Seq::empty());
    reveal_with_fuel(Seq::filter,2);
}

/// Even an empty graph must be ordered. On refusal no source call is allowed.
fn empty_selection_still_orders(affected:&TestNames,error:String)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
{
    use policy::judge_request::route_registered;
    let plans=TestPlans::new();
    let empty=TestNames::new();
    assert(empty.len()==0);
    let out=route_registered(Ok((empty,1u8)),&plans,affected,
        || -> (m:u8) ensures m==7, {7},
        |s:&TestNames,p:&TestPlans,m:&u8| -> (r:Result<u8,String>)
            requires s.len()==0,p==&plans,*m==7,
            ensures r==Err::<u8,String>(error), {Err(error.clone())},
        |_:&TestNames,_:&u8,_:u8| -> Result<(),String> requires false, {Ok(())});
    proof { if out.is_ok() { empty_has_no_gaps(&empty,&plans,out.unwrap().2.deep_view()); } }
    assert(out matches Err(e) && e==error);
}

fn source_uses_the_ordered_reply_and_the_affected_owners(affected:&TestNames,error:String,accept:bool)
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
{
    use policy::judge_request::route_registered;
    let plans=TestPlans::new();
    let empty=TestNames::new();
    assert(empty.len()==0);
    let out=route_registered(Ok((empty,1u8)),&plans,affected,
        || -> (m:u8) ensures m==7, {7},
        |s:&TestNames,p:&TestPlans,m:&u8| -> (r:Result<u8,String>)
            requires s.len()==0,p==&plans,*m==7,
            ensures r==Ok::<u8,String>(9), {Ok(9)},
        |a:&TestNames,m:&u8,v:u8| -> (r:Result<(),String>)
            requires a==affected,*m==7,v==9,
            ensures if accept {r==Ok::<(),String>(())} else {r==Err::<(),String>(error)},
        {if accept {Ok(())} else {Err(error.clone())}});
    proof { if out.is_ok() { empty_has_no_gaps(&empty,&plans,out.unwrap().2.deep_view()); } }
    assert(if accept {out matches Ok((s,1,b,7)) && s.len()==0 && b.len()==0}
        else {out matches Err(e) && e==error});
}

proof fn one_missing_test(tests:&TestNames,plans:&TestPlans,name:String,blocked:Seq<Seq<char>>)
    requires tests.len()==1,tests@.contains(name),plans@.dom()==Set::<String>::empty(),
        policy::judge_request::selection_gaps(tests,plans,blocked),
    ensures blocked.len()==1,blocked==seq!["affected binding removed: "@ + name@],
{
    use policy::judge_request::plan_exists;
    let keys=choose|keys:Seq<&String>| keys.len()==tests.len() && keys.unref().to_set()==tests@ &&
        #[trigger] vstd::std_specs::btree::increasing_seq(keys) &&
        blocked==keys.filter(|t:&String| !plan_exists(plans,t))
            .map_values(|t:&String| "affected binding removed: "@ + t@);
    let j=choose|j:int| 0<=j<keys.len() && keys.unref()[j]==name;
    assert(*keys[0]==name);
    assert(keys =~= Seq::empty().push(&name));
    assert(!plan_exists(plans,&name));
    Seq::empty().lemma_filter_push(&name,|t:&String| !plan_exists(plans,t));
    reveal_with_fuel(Seq::filter,2);
    assert(blocked =~= seq!["affected binding removed: "@ + name@]);
}

/// The registration result replaces the selected test. Missing the new
/// plan reports the replacement name and makes both route calls unreachable.
fn missing_replacement_blocks_both_routes(old:String,new:String)
    requires old@!=new@,vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
{
    use policy::judge_request::{register_selection,route_registered};
    let affected=TestNames::new();
    let mut additions=TestNames::new();
    additions.insert(old.clone());
    let plans=TestPlans::new();
    let graph=TestNames::new();
    assert(graph.deep_view().union(additions.deep_view()) =~= set![old@]);
    let registration=register_selection(Some(2),&affected,graph,Ok(additions),
        |a:&TestNames| -> (r:Result<(),String>) requires a==&affected,
            ensures r==Ok::<(),String>(()), {Ok(())},
        |s:TestNames| -> (r:Result<(TestNames,u8),String>)
            requires s.deep_view()==set![old@],
            ensures r matches Ok((next,3)) && next.len()==1 && next@.contains(new) &&
                vstd::std_specs::btree::btree_set_inv(&next),
        {let mut next=TestNames::new(); next.insert(new.clone()); Ok((next,3))});
    assert(registration.is_ok());
    let ghost tests=registration.unwrap().0;
    assert(tests.len()==1 && tests@.contains(new));
    assert(plans@.dom() =~= Set::<String>::empty());
    proof {
        if policy::judge_request::selection_gaps(&tests,&plans,Seq::empty()) {
            one_missing_test(&tests,&plans,new,Seq::empty());
        }
    }
    assert(!policy::judge_request::selection_gaps(&tests,&plans,Seq::empty()));
    let out=route_registered(registration,&plans,&affected,
        || -> (m:u8) ensures m==7, {7},
        |_:&TestNames,_:&TestPlans,_:&u8| -> Result<u8,String> requires false, {Ok(0)},
        |_:&TestNames,_:&u8,_:u8| -> Result<(),String> requires false, {Ok(())});
    assert(out.is_ok());
    proof { one_missing_test(&tests,&plans,new,out.unwrap().2.deep_view()); }
    assert(out matches Ok((s,3,b,7)) && s==tests &&
        b.deep_view()==seq!["affected binding removed: "@ + new@]);
}

/// Distinct entry keys and two owners expose a carried first key,
/// a truncated tail or any substitution of method fields.
fn each_action_has_one_independent_route(
    a:String,b:String,x:policy::judge_request::RoutingAction,y:policy::judge_request::RoutingAction,
    left:String,right:String)
    requires a@!=b@,x.0@!=y.0@,
{
    use policy::judge_request::method_rows;
    let ghost owners=map![x.0@ => left@,y.0@ => right@];
    let ghost methods=method_rows(seq![(&a,&x),(&b,&y)],owners);
    reveal_with_fuel(method_rows,3);
    assert(methods.dom() =~= set![a@,b@]);
    assert(methods[a@] =~= seq![(left@,a@,x.1@,x.2.deep_view(),x.3.deep_view())]);
    assert(methods[b@] =~= seq![(right@,b@,y.1@,y.2.deep_view(),y.3.deep_view())]);
}

fn routing_keeps_all_arguments_and_an_absent_contract(id:String,owner:String,node:String,
    tool:String,flag:String,value:String)
{
    use policy::judge_request::method_rows;
    let args=vec![flag.clone(),value,flag];
    let action:policy::judge_request::RoutingAction=(owner,tool,args,None);
    let ghost methods=method_rows(seq![(&id,&action)],map![action.0@ => node@]);
    reveal_with_fuel(method_rows,2);
    assert(methods[id@].len()==1);
    assert(methods[id@][0].3 =~= seq![action.2@[0]@,action.2@[1]@,action.2@[0]@]);
    assert(methods[id@][0].4.is_none());
}

/// Distinguish the stored tree from a fallback and rule out every
/// subsequent query after the first failed check.
fn reservation_refusal_stops_before_assignment(error:String) {
    use policy::judge_request::inventory_impact;
    let out=inventory_impact(Some((&1u8,&2u8)),Some(&3u8),&4u8,&5u8,
        |s:Option<&u8>,t:&u8,n:&u8| -> (r:Result<(),String>)
            requires s==Some(&1u8),*t==2,*n==4,
            ensures r==Err::<(),String>(error), {Err(error.clone())},
        |_:&u8| -> Result<(),String> requires false, {Ok(())},
        |_:Option<&u8>,_:&u8,_:&u8| -> Result<u8,String> requires false, {Ok(0)});
    assert(out==Err::<u8,String>(error));
}

fn historical_assignment_refusal_skips_candidate_and_impact(error:String) {
    use policy::judge_request::inventory_impact;
    let out=inventory_impact(Some((&1u8,&2u8)),None,&4u8,&5u8,
        |_:Option<&u8>,_:&u8,_:&u8| -> (r:Result<(),String>)
            ensures r==Ok::<(),String>(()), {Ok(())},
        |s:&u8| -> (r:Result<(),String>) requires *s==1,
            ensures r==Err::<(),String>(error), {Err(error.clone())},
        |_:Option<&u8>,_:&u8,_:&u8| -> Result<u8,String> requires false, {Ok(0)});
    assert(out==Err::<u8,String>(error));
}

fn unregistered_tree_checks_reservations_without_assigning_a_previous_snapshot(error:String) {
    use policy::judge_request::inventory_impact;
    let out=inventory_impact(None,Some(&3u8),&4u8,&5u8,
        |s:Option<&u8>,t:&u8,n:&u8| -> (r:Result<(),String>)
            requires s.is_none(),*t==3,*n==4,
            ensures r==Ok::<(),String>(()), {Ok(())},
        |s:&u8| -> (r:Result<(),String>) requires *s==4,
            ensures r==Err::<(),String>(error), {Err(error.clone())},
        |_:Option<&u8>,_:&u8,_:&u8| -> Result<u8,String> requires false, {Ok(0)});
    assert(out==Err::<u8,String>(error));
}

fn no_base_skips_reservations_and_keeps_impact_inputs() {
    use policy::judge_request::inventory_impact;
    let out=inventory_impact(None,None,&4u8,&5u8,
        |_:Option<&u8>,_:&u8,_:&u8| -> Result<(),String> requires false, {Ok(())},
        |s:&u8| -> (r:Result<(),String>) requires *s==4,
            ensures r==Ok::<(),String>(()), {Ok(())},
        |s:Option<&u8>,n:&u8,p:&u8| -> (r:Result<u8,String>)
            requires s.is_none(),*n==4,*p==5,
            ensures r==Ok::<u8,String>(*p), {Ok(*p)});
    assert(out==Ok::<u8,String>(5u8));
}

fn only_adoption_replaces_paths_with_the_git_delta()
    requires vstd::laws_cmp::obeys_cmp::<String>(),vstd::laws_cmp::obeys_cmp_deep_eq::<String>(),
{
    use policy::judge_request::adoption_paths;
    use std::collections::BTreeMap;
    let empty=BTreeMap::<String,u8>::new();
    assert(empty.len()==0);
    assert forall|s:&String| !(#[trigger] policy::judge_request::gap(&empty,&empty,Some(s))) by {};
    let normal=adoption_paths(None,&empty,&empty,7u8,
        |_:&BTreeMap<String,u8>,_:&BTreeMap<String,u8>| -> u8 requires false, {0});
    assert(normal matches Ok((7,None)));
    let first=adoption_paths(Some(&empty),&empty,&empty,7u8,
        |_:&BTreeMap<String,u8>,_:&BTreeMap<String,u8>| -> (d:u8) ensures d==9, {9});
    assert(first matches Ok((9,Some((0,0)))));
}

/// A malformed tail must not return partial ownership or operation tables.
/// When several rows are malformed, the first one determines the diagnostic.
fn last_registration_is_checked(a:String,b:String,c:String,
    one:Vec<policy::judge_request::TestBinding>,none:Vec<policy::judge_request::TestBinding>,
    two:Vec<policy::judge_request::TestBinding>)
    requires a@!=b@,a@!=c@,b@!=c@,one.len()==1,none.len()==0,two.len()==2,
{
    use policy::judge_request::indexed_bindings;
    let ghost valid=seq![(&a,&one),(&b,&one)];
    reveal_with_fuel(indexed_bindings,5);
    assert(indexed_bindings(valid.push((&c,&two)))==Err(c@));
    assert(indexed_bindings(valid.push((&c,&none)))==Err(c@));
    assert(indexed_bindings(seq![(&a,&one),(&b,&two),(&c,&none)])==Err(b@));
}

/// Distinct keys and unequal field values make key, owner and operation
/// substitutions observable in the two independent downstream lookups.
fn ownership_keeps_each_operation(a:String,b:String,x:Vec<policy::judge_request::TestBinding>,
    y:Vec<policy::judge_request::TestBinding>)
    requires a@!=b@,x.len()==1,y.len()==1,
{
    use policy::judge_request::indexed_bindings;
    let ghost paired=indexed_bindings(seq![(&a,&x),(&b,&y)]);
    reveal_with_fuel(indexed_bindings,3);
    assert(paired matches Ok((owners,ops)) &&
        owners[a@]==x@[0].owner@ && ops[a@]==x@[0].operation@ &&
        owners[b@]==y@[0].owner@ && ops[b@]==y@[0].operation@ &&
        (owners.dom() =~= set![a@,b@]) && (ops.dom() =~= set![a@,b@]));
}

fn limits_follow_both_tests(a:String,b:String,x:Vec<String>,y:Vec<String>)
    requires a@!=b@,
{
    use policy::judge_request::scoped_plans;
    let ghost plans=scoped_plans(seq![(&a,&x),(&b,&y)],7,4096);
    reveal_with_fuel(scoped_plans,3);
    assert(plans.dom() =~= set![a@,b@]);
    assert(plans[a@]==(x.deep_view(),7u64,4096usize,Map::empty()));
    assert(plans[b@]==(y.deep_view(),7u64,4096usize,Map::empty()));
}

fn current_bindings_keep_the_tail(a:String,b:String,x:policy::timeout_bounds::Plan,
    y:policy::timeout_bounds::Plan)
    requires a@!=b@,
{
    use policy::judge_request::bound_ops;
    let ghost ops=bound_ops(seq![(&a,&x),(&b,&y)]);
    reveal_with_fuel(bound_ops,3);
    assert(ops.dom() =~= set![a@,b@]);
    assert(ops[a@]==x.operations.deep_view());
    assert(ops[b@]==y.operations.deep_view());
}

/// Repeated hits on separate endpoints must retain a prior cause and
/// every distinct tool, even with no environment change.
fn both_tool_sets_survive(test:String,other:String)
    requires test@!=other@,
{
    use policy::judge_request::binding_notes;
    let ghost old=Map::empty().insert(test@,set!["prior"@]);
    let ghost hits=seq![(&test,set!["fmt"@,"text"@]),(&other,set!["fmt"@]),(&test,set!["rust"@,"fmt"@])];
    let ghost notes=binding_notes(old,false,hits);
    reveal_with_fuel(binding_notes,4);
    let ghost f=|tool:Seq<char>| "changed bound tool: "@ + tool;
    proof {
        reveal_strlit("changed bound tool: ");
        reveal_strlit("fmt"); reveal_strlit("text"); reveal_strlit("rust");
        reveal_strlit("changed bound tool: fmt"); reveal_strlit("changed bound tool: text");
        reveal_strlit("changed bound tool: rust");
    }
    assert(f("fmt"@) =~= "changed bound tool: fmt"@);
    assert(f("text"@) =~= "changed bound tool: text"@);
    assert(f("rust"@) =~= "changed bound tool: rust"@);
    assert(set!["fmt"@,"text"@].contains("fmt"@));
    assert(set!["fmt"@,"text"@].contains("text"@));
    assert(set!["fmt"@].contains("fmt"@));
    assert(set!["rust"@,"fmt"@].contains("rust"@));
    assert(set!["rust"@,"fmt"@].contains("fmt"@));
    assert(set!["fmt"@,"text"@].map(f).contains(f("fmt"@)));
    assert(set!["fmt"@,"text"@].map(f).contains(f("text"@)));
    assert(set!["fmt"@].map(f).contains(f("fmt"@)));
    assert(set!["rust"@,"fmt"@].map(f).contains(f("rust"@)));
    assert(set!["rust"@,"fmt"@].map(f).contains(f("fmt"@)));
    assert(set!["fmt"@,"text"@].map(f) =~= set![f("fmt"@),f("text"@)]);
    assert(set!["fmt"@].map(f) =~= set![f("fmt"@)]);
    assert(set!["rust"@,"fmt"@].map(f) =~= set![f("rust"@),f("fmt"@)]);
    assert(notes[test@] =~= set!["prior"@,"changed bound tool: fmt"@,
        "changed bound tool: text"@,"changed bound tool: rust"@]);
    assert(notes[other@] =~= set!["changed bound tool: fmt"@]);
    let ghost added=binding_notes(notes,true,seq![(&other,Set::empty())]);
    assert(added[other@] =~= notes[other@].insert("changed environment"@));
    assert(added[test@]==notes[test@]);
}

/// The second unit may refer to an earlier test. Both causes and all
/// independent plan limits must survive in the same explanation.
fn report_move_preserves_all_prior_causes(test:String,other:String,a:String,b:String)
    requires test@!=other@,a@!=b@,
{
    use policy::judge_request::{assigned_reasons,group_reasons,plan_notes,changed_reasons};
    let ghost old=Map::empty().insert(test@,set!["prior"@]);
    let ghost limits=changed_reasons(false,Some((3u64,4u64,510usize,512usize,false)));
    let ghost plan=plan_notes(old,test@,limits);
    reveal_with_fuel(plan_notes,5);
    assert(plan[test@] =~= set!["prior"@,"changed binding"@,"changed operation timeout"@,
        "changed operation output limit"@,"changed operation bounds"@]);
    let ghost schedule=group_reasons(plan,seq![&test,&other],"changed execution scheduling declaration"@);
    reveal_with_fuel(group_reasons,4);
    let first=vec![&test,&other];
    let second=vec![&test];
    let ghost final_map=assigned_reasons(schedule,seq![(a,first),(b,second)]);
    reveal_with_fuel(assigned_reasons,3);
    assert(first@ =~= seq![&test,&other]);
    assert(second@ =~= seq![&test]);
    assert(final_map[test@] =~= plan[test@].insert("changed execution scheduling declaration"@)
        .insert("changed unit assignment: "@ + a@).insert("changed unit assignment: "@ + b@));
    assert(final_map[other@] =~= set!["changed execution scheduling declaration"@,
        "changed unit assignment: "@ + a@]);
}

/// Empty and absent observations have different effects. A missing key
/// between two present keys must not discard either value or the base.
proof fn inherited_observations_keep_the_present_entries(
    fixed:String,first:String,missing:String,last:String,empty:String,tail:String,
)
    requires fixed@!=first@, fixed@!=last@, fixed@!=missing@, first@!=last@,
        first@!=missing@,last@!=missing@,empty@==""@,tail@=="tail"@,
{
    use policy::judge_request::inherited_map;
    let base=Map::empty().insert(fixed@,"literal"@);
    let keys=seq![&first,&missing,&last];
    let values=seq![Some(empty),None,Some(tail)];
    let out=inherited_map(base,keys,values);
    reveal_with_fuel(inherited_map,4);
    assert(out == base.insert(first@,""@).insert(last@,"tail"@));
    assert(out[fixed@]=="literal"@ && out[first@]==""@ && out[last@]=="tail"@);
    assert(!out.contains_key(missing@));
}

fn blocked_rows_bind_both_ordinals_and_causes(a:String,b:String) {
    let causes=vec![a,b];
    let rows=policy::inventory_rows(&causes,|n:usize| -> (s:String)
        requires n > 0,
        ensures s@ == if n == 1 { "one"@ } else if n == 2 { "two"@ } else { "unexpected"@ },
        {if n == 1 {"one".to_string()} else if n == 2 {"two".to_string()} else {"unexpected".to_string()}});
    assert(rows.len() == 3 && rows[0].status == Status::Passed);
    assert(rows[1].id@ == "one"@ && rows[1].cause@ == a@);
    assert(rows[2].id@ == "two"@ && rows[2].cause@ == b@);
    assert(rows[1].status == Status::Blocked && rows[2].status == Status::Blocked);
    assert(policy::report_failure(rows@));
    let status=policy::response_status(&rows);
    assert(status == Status::Failed);
}

fn outside_rows_survive_the_post_snapshot_check() {
    let empty:Vec<String> = Vec::new();
    let mut rows=policy::inventory_rows(&empty,|_:usize|->String {"unused".to_string()});
    assert(rows.len()==1 && rows[0].id@ == "ci.inventory"@);
    let names=vec!["test:c","test:a"];
    policy::append_not_required(&mut rows,&names);
    assert(rows.len()==3 && rows[0].status==Status::Passed);
    assert(rows[1].id@ == "test:c"@ && rows[2].id@ == "test:a"@);
    assert(rows[1].status==Status::NotRequired && rows[2].status==Status::NotRequired);
    assert(!policy::report_failure(rows@)) by {
        assert forall|i:int| 0 <= i < rows.len() implies
            (#[trigger] rows[i]).status != Status::Failed && rows[i].status != Status::Blocked by {
            assert(i == 0 || i == 1 || i == 2);
        }
    }
    let pass=policy::response_status(&rows);
    assert(pass==Status::Passed);
    policy::post_snapshot(&mut rows, Err("changed".to_string()));
    assert(rows.len()==4 && rows[1].id@ == "test:c"@ && rows[2].id@ == "test:a"@);
    assert(rows[3].status==Status::Failed && rows[3].cause@ == "changed"@);
}

fn execution_schema_matches_scope_and_mode() {
    let (local,a,s)=policy::execution_labels(true,true,false);
    assert(local && a@ == "initial-inventory"@ && s@ == "chrono-ci-executions/retained-results-v1"@);
    let (unit,b,t)=policy::execution_labels(false,true,true);
    assert(!unit && b@ == "delta"@ && t@ == "chrono-ci-executions/v2"@);
}

fn collection_rejections_keep_the_original_error(error:String) {
    use policy::registration_reply::{collection_selection,collection_result};
    let denied = collection_selection(Ok((7u8,3u8)),
        |m:u8| -> (r:Result<(u8,u8),String>) requires m == 3,
            ensures r == Ok::<(u8,u8),String>((m,2u8)), {Ok((m,2))},
        |_:&u8| -> (r:Result<(),String>) ensures r == Err::<(),String>(error), {Err(error.clone())},
        |_:u8,_:&u8| -> Result<u8,String> requires false, {Ok(0)});
    assert(denied == Err::<(u8,u8,u8),String>(error));
    let refused = collection_result(Ok((1u8,2u8,3u8)),
        |p:&u8,s:&u8| -> (r:Result<(u8,u8),String>) requires *p == 1, *s == 3,
            ensures r == Ok::<(u8,u8),String>((*p,*s)), {Ok((*p,*s))},
        |_:&u8,_:&u8,_:&(u8,u8)| -> (r:Result<u8,String>)
            ensures r == Err::<u8,String>(error), {Err(error.clone())},
        |_:&u8,_:&u8| -> Result<u8,String> requires false, {Ok(0)});
    assert(refused == Err::<(u8,u8,u8,u8),String>(error));
}

fn collection_carries_the_migration_selection_and_source_to_unit_lookup() {
    use policy::registration_reply::{collection_selection,collection_result};
    let inputs = collection_selection(Ok((4u8,2u8)),
        |m:u8| -> (r:Result<(u8,u8),String>) ensures r == Ok::<(u8,u8),String>((m,9u8)), {Ok((m,9))},
        |_:&u8| -> (r:Result<(),String>) ensures r == Ok::<(),String>(()), {Ok(())},
        |q:u8,i:&u8| -> (r:Result<(u8,u8),String>)
            ensures r == Ok::<(u8,u8),String>((q,*i)), {Ok((q,*i))});
    assert(inputs == Ok::<(u8,u8,(u8,u8)),String>((4u8,9u8,(2u8,9u8))));
    let result = collection_result(inputs,
        |p:&u8,s:&(u8,u8)| -> (r:Result<(u8,u8),String>)
            ensures r == Ok::<(u8,u8),String>((*p,s.0)), {Ok((*p,s.0))},
        |_:&u8,i:&u8,r:&(u8,u8)| -> (f:Result<(u8,u8,u8),String>)
            ensures f == Ok::<(u8,u8,u8),String>((r.0,r.1,*i)), {Ok((r.0,r.1,*i))},
        |p:&u8,s:&(u8,u8)| -> (r:Result<(u8,u8),String>)
            requires *p == 4, *s == (2u8,9u8),
            ensures r == Ok::<(u8,u8),String>((*p,s.1)), {Ok((*p,s.1))});
    assert(result matches Ok((i,s,f,u)) && i == 9 && s == (2u8,9u8)
        && f == (4u8,2u8,9u8) && u == (4u8,9u8));
}

fn only_validated_locations_resolve_the_registered_path(original:String) {
    use policy::registration_reply::registered_runner;
    proof { reveal_strlit("link"); reveal_strlit(""); }
    let missing = registered_runner(None,
        |_:&str| -> Result<(),String> requires false, {Ok(())},
        |_:&str| -> Result<(),String> requires false, {Ok(())},
        |_:&str| -> Result<u8,String> requires false, {Ok(0)});
    assert(missing matches Err(e) && e@ == "registered runner path"@);
    let blocked = registered_runner(Some(("link/tool",Some("link"))),
        |s:&str| -> (r:Result<(),String>) requires s@ == "link/tool"@,
            ensures r == Ok::<(),String>(()), {Ok(())},
        |s:&str| -> (r:Result<(),String>) requires s@ == "link"@,
            ensures r == Err::<(),String>(original), {Err(original.clone())},
        |_:&str| -> Result<u8,String> {Ok(0)});
    assert(blocked == Err::<u8,String>(original));
    let leaf = registered_runner(Some(("tool",Some(""))),
        |_:&str| -> (r:Result<(),String>) ensures r == Ok::<(),String>(()), {Ok(())},
        |_:&str| -> Result<(),String> requires false, {Ok(())},
        |s:&str| -> (r:Result<u8,String>) requires s@ == "tool"@,
            ensures r == Ok::<u8,String>(4u8), {Ok(4)});
    assert(leaf == Ok::<u8,String>(4u8));
}

fn scheduling_refusals_keep_the_first_error(error:String) {
    use policy::registration_reply::{scheduling_inputs,scheduling_result};
    let rejected = scheduling_inputs(Err::<u8,String>(error.clone()),
        |_:&u8| -> Result<u8,String> requires false, {Ok(1)},
        |_:&u8| -> Result<u8,String> {Ok(2)},
        |_:&u8| -> Result<Option<u8>,String> requires false, {Ok(Some(3))});
    assert(rejected == Err::<(u8,u8,u8,u8),String>(error));
    let no_units = scheduling_inputs(Ok(7u8),
        |p:&u8| -> (r:Result<u8,String>) ensures r == Ok::<u8,String>(*p), {Ok(*p)},
        |i:&u8| -> (r:Result<u8,String>) ensures r == Ok::<u8,String>(*i), {Ok(*i)},
        |_:&u8| -> (r:Result<Option<u8>,String>) ensures r == Ok::<Option<u8>,String>(None), {Ok(None)});
    assert(no_units matches Err(e) && e@ == "full scheduling units missing"@);
    let denied = scheduling_result((1u8,2u8,3u8,4u8),
        |_:&u8,s:&u8,b:&u8| -> (r:Result<(u8,u8),String>)
            ensures r == Ok::<(u8,u8),String>((*s,*b)), {Ok((*s,*b))},
        |_:&u8,_:&u8,_:&(u8,u8)| -> (r:Result<(),String>)
            ensures r == Err::<(),String>(error), {Err(error.clone())},
        |i:u8| -> (Option<Vec<String>>,u8) {(None,i)});
    assert(denied == Err::<(u8,(u8,u8),Vec<String>,u8),String>(error));
}

fn scheduling_success_preserves_selected_units_and_paths() {
    use policy::registration_reply::{scheduling_inputs,scheduling_result};
    let selected = scheduling_inputs(Ok(4u8),
        |p:&u8| -> (r:Result<u8,String>) ensures r == Ok::<u8,String>(*p), {Ok(*p)},
        |_:&u8| -> (r:Result<u8,String>) ensures r == Ok::<u8,String>(9u8), {Ok(9)},
        |p:&u8| -> (r:Result<Option<u8>,String>) ensures r == Ok::<Option<u8>,String>(Some(*p)), {Ok(Some(*p))});
    assert(selected == Ok::<(u8,u8,u8,u8),String>((4u8,4u8,9u8,4u8)));
    let completed = scheduling_result(selected.unwrap(),
        |_:&u8,s:&u8,b:&u8| -> (r:Result<(u8,u8),String>)
            ensures r == Ok::<(u8,u8),String>((*s,*b)), {Ok((*s,*b))},
        |_:&u8,_:&u8,_:&(u8,u8)| -> (r:Result<(),String>)
            ensures r == Ok::<(),String>(()), {Ok(())},
        |i:u8| -> (r:(Option<Vec<String>>,u8))
            ensures r.0 is Some, r.0.unwrap().len() == 0, r.1 == i, {(Some(Vec::new()),i)});
    assert(completed matches Ok((s,r,paths,facts)) &&
        s == 9 && r == (9u8,4u8) && paths.len() == 0 && facts == 4);
}

fn missing_registration_stops_before_the_report_limit() {
    use policy::original_identity::{provider,migration_report};
    let missing = provider(None::<u8>,
        |_: &u8| -> (v:Result<u8,String>) ensures v == Ok::<u8,String>(42u8), { Ok(42) },
        |_: &u8| -> (v:Option<u64>) ensures v == Some(12u64), { Some(12) });
    assert(missing matches Err(e) && e@ == "full provider requires registered full units"@);
    let table = provider(Some(4u8),
        |b: &u8| -> (v:Result<u8,String>) ensures v == Ok::<u8,String>(*b), { Ok(*b) },
        |_: &u8| -> (v:Option<u64>) ensures v == Some(17u64), { Some(17) });
    assert(table == Ok::<(u8,u64),String>((4u8,17u64)));
    let path = "registered".to_string();
    let read = migration_report(Some(&path), 17,
        |p: &String, n:u64| -> (v:Result<(String,u64),String>)
            ensures v matches Ok((s,limit)) && s@ == p@ && limit == n,
        { Ok((p.clone(),n)) });
    assert(read matches Ok((s,n)) && s@ == "registered"@ && n == 17);
}

fn original_path_result_reaches_only_the_requested_reader() {
    use policy::original_identity::{Query,dispatch};
    use policy::original_sizes::ArtifactTransport;
    use policy::request_wire::Scope;
    let req = Query::UnitOriginals {
        profile: "current".to_string(), profile_sha256:"hash".to_string(), unit:"ci".to_string(),
        report: 4u64, transport:ArtifactTransport {
            source_directory:"from".to_string(),directory:"to".to_string(),
        },
    };
    let out = dispatch(req,
        |_: &String| -> (r:Result<u64,String>) ensures r == Ok::<u64,String>(8u64), { Ok(8) },
        |_: &String| -> Result<(),String> { Ok(()) },
        |_:String,_:Option<String>,_:String,_:bool| -> Result<(u64,u64),String> { Ok((0,0)) },
        |_:String,_:String,_:String| -> Result<(u64,u64),String> { Ok((0,0)) },
        |_:String,_:String,_:Option<String>,_:String,_:bool| -> Result<(u64,u64),String> { Ok((0,0)) },
        |_:String,_:String,_:Option<Scope>,_:String,_:String| -> Result<(u64,u64),String> { Ok((0,0)) },
        |p:u64,_:String,_:String,r:u64,_:ArtifactTransport| -> (v:Result<(u64,u64),String>)
            ensures v == Ok::<(u64,u64),String>((p,r)), { Ok((p,r)) });
    assert(out == Ok::<(u64,u64),String>((8u64,4u64)));
}

fn late_diagnostics_follow_the_original_business_row() {
    let marker = "custom".to_string();
    let disabled = policy::diagnostic_program::<u8>(None, Some(&marker));
    let fallback = policy::diagnostic_program(Some(&1u8), None);
    let chosen = policy::diagnostic_program(Some(&1u8), Some(&marker));
    assert(disabled is None && fallback.unwrap()@ == "chrono-diagnostics"@);
    assert(chosen.unwrap()@ == "custom"@);
    let mut errors = vec![1u8];
    let merge = |_: u8, value: u8| -> (v: u8) ensures v == value { value };
    let opening = |before: u8| -> (v: u8) ensures v == before { before };
    let git = |code: &'static str, message: String| -> (v: u8)
        ensures v == if code@ == "E_GIT_FACTS"@ && message@ == "exit 9"@ { 2u8 } else { 0u8 },
    { if code == "E_GIT_FACTS" && message.as_str() == "exit 9" { 2u8 } else { 0u8 } };
    let facts = policy::finish_reader(5u8, Err("exit 9".to_string()), &mut errors, merge, opening, git);
    assert(facts == 5 && errors@ =~= seq![1u8, 2u8]);
    let mut rows = vec![CheckResult {
        id: "build".to_string(), status: Status::Passed, cause: String::new(), exit_code: Some(0),
    }];
    let mut status = Status::Passed;
    let projects = vec!["third".to_string(), "fourth".to_string()];
    let encode = |code: &'static str, message: &String| -> (v: u8)
        ensures v == if code@ != "E_PROJECT_TRACE"@ { 0u8 }
            else if message@ == "third"@ { 3u8 } else { 4u8 },
    { if code != "E_PROJECT_TRACE" { 0u8 } else if message.as_str() == "third" { 3u8 } else { 4u8 } };
    let all = policy::finish_diagnostics(&mut rows, &mut status, errors, projects.as_slice(), encode);
    assert(all is Some);
    let records = all.unwrap();
    assert(records.len() == 4);
    assert(records@.take(2) =~= seq![1u8, 2u8]);
    assert(records[2] == 3 && records[3] == 4);
    assert(records@ =~= seq![1u8, 2u8, 3u8, 4u8]);
    assert(status == Status::Failed && rows.len() == 2);
    assert(rows@.drop_last()[0] == rows[0]);
    assert(rows[0].id@ == "build"@ && rows[0].exit_code == Some(0));
    assert(rows[1].id@ == "ci.execution-diagnostics"@ && rows[1].status == Status::Failed);
}
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn file_identity_checks_the_opened_descriptor_before_hashing() {
    use policy::file_counts::regular_input;
    let skipped = |_| -> Result<u32, &str> { panic!("hashed a rejected file") };
    for (path, reason) in [(Err("stat"), "stat"), (Ok(false), "type")] {
        assert_eq!(
            regular_input(
                path,
                || -> Result<u32, &str> { panic!("opened a rejected path") },
                |_| panic!("metadata"),
                skipped,
                || "type"
            ),
            Err(reason)
        );
    }
    assert_eq!(
        regular_input(
            Ok(true),
            || Err("open"),
            |_| panic!("metadata"),
            skipped,
            || "type"
        ),
        Err("open")
    );
    for (metadata, reason) in [(Err("metadata"), "metadata"), (Ok(false), "type")] {
        assert_eq!(
            regular_input(
                Ok(true),
                || Ok(7),
                |fd| {
                    assert_eq!(*fd, 7);
                    metadata
                },
                skipped,
                || "type"
            ),
            Err(reason)
        );
    }
    let handle = String::from("input");
    let address = handle.as_ptr();
    for digest in [Ok(65537), Err("hash")] {
        assert_eq!(
            regular_input(
                Ok(true),
                || Ok(&handle),
                |fd| {
                    assert_eq!(fd.as_ptr(), address);
                    Ok(true)
                },
                |fd| {
                    assert_eq!(fd.as_ptr(), address);
                    digest
                },
                || "type"
            ),
            digest
        );
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn full_reply_preserves_the_first_plan_error_before_looking_up_units() {
    use policy::route_reply::check_full_reply;
    use std::cell::Cell;
    let unexpected = |_: u8| -> Result<Vec<String>, String> { panic!("unexpected lookup") };
    let plan = "E_PLAN_BINDING: routes selected different test plans";
    let assignment = "E_UNIT_ASSIGNMENT: routes returned different required units";
    assert_eq!(
        check_full_reply(
            false,
            1,
            |_| panic!("unexpected read"),
            Some(8),
            unexpected,
            &None
        ),
        Err(plan.into())
    );
    for (second, reason) in [
        (Ok(false), plan),
        (Err("declaration".into()), "declaration"),
    ] {
        let next = Cell::new(0);
        let result = check_full_reply(
            true,
            3,
            |i| {
                assert_eq!(next.replace(i + 1), i);
                match i {
                    0 => Ok(true),
                    1 => second.clone(),
                    _ => panic!("late read"),
                }
            },
            Some(8),
            unexpected,
            &None,
        );
        assert_eq!(result, Err(reason.into()));
        assert_eq!(next.get(), 2);
    }
    for (got, expected) in [(None, Ok(())), (Some(vec![]), Err(assignment.into()))] {
        assert_eq!(
            check_full_reply(true, 0, |_| panic!("empty"), None, unexpected, &got),
            expected
        );
    }
    let got = Some(vec!["ci".into(), "run".into()]);
    for (units, verdict) in [
        (Ok(got.clone().unwrap()), Ok(())),
        (Ok(vec!["run".into(), "ci".into()]), Err(assignment.into())),
        (Err("refused".into()), Err("refused".into())),
    ] {
        let seen = Cell::new(false);
        let result = check_full_reply(
            true,
            1,
            |i| {
                assert_eq!(i, 0);
                assert!(!seen.replace(true));
                Ok(true)
            },
            Some(8),
            |id| {
                assert_eq!(id, 8);
                assert!(seen.get());
                units
            },
            &got,
        );
        assert_eq!(result, verdict);
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn only_successful_probes_with_supported_declarations_are_accepted() {
    use chrono_judge_ci::check_unit_version;
    use serde_json::json;
    let unused = |_: &serde_json::Value| panic!("no feature check expected");
    let declaration = json!({"id":"tool","program":"tool","version_argv":["--version"]});
    check_unit_version(&declaration, 0, None, unused).unwrap();
    assert!(check_unit_version(&declaration, 2, None, unused).is_err());
    assert!(check_unit_version(&declaration, 0, Some("timeout"), unused).is_err());
    for field in ["expected_version", "sha256", "binary_id"] {
        for invalid in [
            json!("tool 2.0.0"),
            json!(null),
            json!(false),
            json!(" "),
            json!(123),
        ] {
            let mut pinned = declaration.clone();
            pinned[field] = invalid;
            assert!(check_unit_version(&pinned, 0, None, unused).is_err());
        }
    }
    for invalid in [json!(null), json!([]), json!("1")] {
        assert!(
            check_unit_version(&json!({"version_requirements":invalid}), 0, None, unused).is_err()
        );
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn version_probe_precedes_invalid_fields_and_only_supported_features_replay() {
    use chrono_judge_ci::check_unit_version;
    use serde_json::{Value, json};
    let features = json!([{"consumer":"compile","feature":"format","minimum":"2.1.0"}]);
    let valid = json!({"id":"compiler","program":"tool","resolution":"PATH-once",
        "version_argv":["--version"],"version_requirements":features});
    let mut calls = 0;
    check_unit_version(&valid, 0, None, |requested| {
        calls += 1;
        assert_eq!(requested, &features);
        Ok(())
    })
    .unwrap();
    assert_eq!(calls, 1);
    let unused = |_: &Value| panic!("rejected tool must not replay");
    for key in ["version_requirements ", "version", "z_identity"] {
        let mut malformed = valid.clone();
        malformed[key] = Value::Null;
        assert_eq!(
            check_unit_version(&malformed, 0, None, unused).unwrap_err(),
            "unit tool version/binding mismatch"
        );
        assert_eq!(
            check_unit_version(&malformed, 7, None, unused).unwrap_err(),
            "unit tool version probe exited 7: None"
        );
    }
    for value in [json!([]), Value::Null, json!("tool")] {
        assert_eq!(
            check_unit_version(&value, 0, None, unused).unwrap_err(),
            "unit tool version/binding mismatch"
        );
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn feature_replay_propagates_the_original_route_diagnostic() {
    use chrono_judge_ci::check_unit_version;
    use serde_json::json;
    let requirements = json!([{"consumer":"build","feature":"format","minimum":"2.1.0"}]);
    let declaration = json!({"version_requirements":requirements});
    let rejected = check_unit_version(&declaration, 0, None, |input| {
        assert_eq!(input, &requirements);
        Err("build requires format".into())
    });
    assert_eq!(rejected.unwrap_err(), "build requires format");
    check_unit_version(&declaration, 0, None, |_| Ok(())).unwrap();
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn relative_paths_and_declared_artifacts_preserve_component_boundaries() {
    use policy::{file_counts::relative_bytes, judge_request::artifact_declared};
    for path in ["a/./b", "a//b", "a/...", "..b", "a/..b", ".hidden", "a/"] {
        assert!(relative_bytes(path.as_bytes()), "{path:?}");
    }
    for path in [
        "", ".", "./a", "/a", "a/..", "../b", "a/../b", "a//../b", "a\\b", "a\0b", "a\rb", "a\nb",
    ] {
        assert!(!relative_bytes(path.as_bytes()), "{path:?}");
    }
    let names = ["out/".to_owned(), "exact".to_owned()];
    assert!(artifact_declared(&names, "out/file", true));
    assert!(artifact_declared(&names, "out/", false));
    assert!(!artifact_declared(&names, "outside/file", false));
    assert!(artifact_declared(&names, "exact", false));
    assert!(!artifact_declared(&names, "exact", true));
    assert!(!artifact_declared(&names, "exact/file", false));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn inventory_distinguishes_gitlinks_symlinks_and_reservations() {
    use policy::git_terminal::{supported_entry, valid_origin};
    assert!(supported_entry("160000", "commit", &"1".repeat(40)));
    assert!(!supported_entry("160000", "commit", &"0".repeat(40)));
    assert!(!supported_entry("160000", "blob", &"1".repeat(40)));
    assert!(supported_entry("120000", "blob", "oid"));
    assert!(!valid_origin("f", "f", true, Some("120000")));
    assert!(valid_origin("f", "f", true, Some("100755")));
    assert!(!valid_origin("f", "g", true, Some("100755")));
    assert!(!valid_origin("f", "f", false, Some("100644")));
}

#[cfg(not(verus_keep_ghost))]
#[path = "../../judge-ci/src/strict_value.rs"]
mod strict_value;

#[cfg(not(verus_keep_ghost))]
#[test]
fn strict_visitor_describes_its_expected_input_to_serde() {
    use serde::de::value::{BytesDeserializer, Error};

    // Exercise the Visitor protocol directly. JSON text has no byte-array token.
    let bytes = BytesDeserializer::<Error>::new(b"x");
    let error = strict_value::strict_json_value(bytes).unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid type: byte array, expected JSON without duplicate members"
    );
}

#[cfg(verus_keep_ghost)]
verus! {
fn duplicate_name_stops_before_value_and_vacant_slot_preserves_result() {
    use policy::session_frame::read_member;
    let duplicate = read_member(Err::<u8,u8>(5),
        || -> Result<u8,u8> requires false, {Ok(0)});
    assert(duplicate == Err::<(u8,u8),u8>(5));
    let invalid = read_member(Ok::<u8,u8>(7),
        || -> (r:Result<u8,u8>) ensures r==Err::<u8,u8>(9), {Err(9)});
    assert(invalid == Err::<(u8,u8),u8>(9));
    let accepted = read_member(Ok::<u8,u8>(7),
        || -> (r:Result<u8,u8>) ensures r==Ok::<u8,u8>(3), {Ok(3)});
    assert(accepted == Ok::<(u8,u8),u8>((7,3)));
}
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn duplicate_member_is_rejected_before_reading_its_value() {
    use chrono_judge_ci::codec::json;
    let error = json(br#"{"input":{"unit":1,"unit":}}"#).unwrap_err();
    assert!(error.contains("duplicate JSON member unit"), "{error}");
    assert!(json(br#"{"input":{"unit":1},"output":{"unit":2}}"#).is_ok());
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn strict_input_keeps_nested_values_and_rejects_trailing_content_before_conversion() {
    use chrono_judge_ci::codec::{decode, digest, json};
    assert_eq!(decode::<Option<String>>(b"null").unwrap(), None);
    assert_eq!(decode::<String>(br#""text""#).unwrap(), "text");
    assert_eq!(json(br#""\u0074ext""#).unwrap(), "text");
    assert_eq!(
        decode::<std::collections::BTreeMap<String, Option<String>>>(
            br#"{"a":null,"b":"a\nb","c":"raw"}"#
        )
        .unwrap(),
        std::collections::BTreeMap::from([
            ("a".into(), None),
            ("b".into(), Some("a\nb".into())),
            ("c".into(), Some("raw".into()))
        ])
    );
    let input = br#"{"group":[true,null,-1,18446744073709551615,0.5,"text","a\nb",{}]}"#;
    assert_eq!(
        json(input).unwrap(),
        serde_json::json!({
            "group":[true,null,-1,u64::MAX,0.5,"text","a\nb",{}]
        })
    );
    assert!(
        decode::<u8>(br#"{} false"#)
            .unwrap_err()
            .contains("trailing characters")
    );
    assert!(decode::<u8>(br#"{}"#).unwrap_err().contains("invalid type"));
    assert!(
        json(br#"[{"a":1,"\u0061":0}]"#)
            .unwrap_err()
            .contains("duplicate JSON member a")
    );
    assert!(json(b"1e999").is_err());
    assert_eq!(
        digest(&serde_json::json!({"b":2,"a":1})).unwrap(),
        "43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777"
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn report_paths_and_unit_changes_keep_membership_and_producer_scope_distinct() {
    use chrono_judge_ci::wire::Unit;
    use policy::unit_protocol::{assignment_inputs, changed_assignments, separate_reports};
    assert!(separate_reports(&[
        b"state/out",
        b"state/out-old",
        b"state/other"
    ]));
    assert!(!separate_reports(&[
        b"state/out/a",
        b"state/out-old",
        b"state/out"
    ]));
    assert!(!separate_reports(&[b"state/out", b"state/out/"]));
    assert_eq!(assignment_inputs(None::<u8>, Some(7)), Ok(None));
    assert_eq!(
        assignment_inputs(Some(1), None::<u8>),
        Err("missing shared operations")
    );
    assert_eq!(assignment_inputs(Some(1), Some(7)), Ok(Some((1, 7))));
    let before = Unit {
        tests: vec!["a".into(), "b".into()],
        report_path: "first".into(),
    };
    let after = Unit {
        tests: vec!["b".into(), "c".into()],
        report_path: "first".into(),
    };
    fn affected(old: Option<&Unit>, new: Option<&Unit>) -> Vec<String> {
        changed_assignments(old, new)
            .into_iter()
            .cloned()
            .collect::<Vec<_>>()
    }
    assert_eq!(affected(Some(&before), None), ["a", "b"]);
    assert_eq!(affected(None, Some(&after)), ["b", "c"]);
    assert_eq!(affected(Some(&before), Some(&after)), ["a", "c"]);
    let moved = Unit {
        report_path: "next".into(),
        ..after
    };
    assert_eq!(affected(Some(&before), Some(&moved)), ["a", "b", "c"]);
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn replacement_stays_blocked_until_its_own_plan_exists() {
    use chrono_judge_ci::{apply_retirement, missing_plans};
    use std::collections::{BTreeMap, BTreeSet};
    let mut plans = BTreeMap::from([("other".to_owned(), ())]);
    let mut selected = BTreeSet::from(["old".to_owned(), "other".to_owned()]);
    let blocked = |selected: &BTreeSet<String>, plans: &BTreeMap<String, ()>| {
        missing_plans(&selected.iter().collect::<Vec<_>>(), plans)
            .into_iter()
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(blocked(&selected, &plans), ["old"]);
    apply_retirement(&mut selected, &"old".to_owned(), Some("next".to_owned()));
    assert_eq!(blocked(&selected, &plans), ["next"]);
    plans.insert("next".to_owned(), ());
    assert!(blocked(&selected, &plans).is_empty());
    apply_retirement(&mut selected, &"next".to_owned(), None);
    assert_eq!(selected, BTreeSet::from(["other".to_owned()]));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn retained_session_reuses_live_handles_and_closes_only_the_last_owner() {
    use policy::retained_session::{CloseFailure, close_last, close_result, reuse_or_open};
    let live = std::rc::Rc::new(7u8);
    let reused = reuse_or_open::<_, (), _>(Some(live.clone()), || panic!("reopened")).unwrap();
    assert!(std::rc::Rc::ptr_eq(&live, &reused));
    let shared = std::rc::Rc::try_unwrap(reused);
    close_last::<_, _, (), _>(shared, |_| panic!("closed shared handle")).unwrap();
    let exclusive = std::rc::Rc::try_unwrap(live);
    assert_eq!(close_last(exclusive, |value| Err(value)), Err(7));
    assert_eq!(reuse_or_open::<u8, _, _>(None, || Err("open")), Err("open"));
    assert_eq!(reuse_or_open::<_, (), _>(None, || Ok(9)), Ok(9));
    assert!(matches!(
        close_result(Ok(7), Err("close")),
        Err(CloseFailure::Single("close"))
    ));
    assert!(matches!(
        close_result::<(), _>(Err("read"), Err("close")),
        Err(CloseFailure::Both("read", "close"))
    ));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn migration_uses_one_ordered_manifest_and_refuses_a_second_request() {
    use policy::registration_reply::{Outcome, finish_migration};
    use std::collections::BTreeSet;
    let run = |first: Outcome<u8>, reply: Option<Result<_, String>>| {
        finish_migration(
            first,
            Vec::new(),
            |units| units.iter().collect::<BTreeSet<_>>().len(),
            |units| {
                assert_eq!(units, ["z", "a"]);
                Ok((reply.expect("unexpected original read")?, units))
            },
        )
    };
    assert_eq!(run(Outcome::Ready(3), None), Ok((3, vec![])));
    assert_eq!(
        run(Outcome::Error("first".into()), None).unwrap_err(),
        "first"
    );
    for units in [vec![], vec!["a".into(), "a".into()]] {
        assert_eq!(
            run(Outcome::Needed(units), None).unwrap_err(),
            "E_COLLECTION_INPUT: invalid migration unit selection"
        );
    }
    let needed = || Outcome::Needed(vec!["z".into(), "a".into()]);
    assert_eq!(
        run(needed(), Some(Ok(Outcome::Ready(7)))),
        Ok((7, vec!["z".into(), "a".into()]))
    );
    assert_eq!(run(needed(), Some(Err("read".into()))).unwrap_err(), "read");
    assert_eq!(
        run(needed(), Some(Ok(Outcome::Error("reply".into())))).unwrap_err(),
        "reply"
    );
    assert_eq!(
        run(needed(), Some(Ok(needed()))).unwrap_err(),
        "E_COLLECTION_INPUT: repeated migration request"
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn snapshot_declarations_bind_one_action_and_check_tool_before_arguments() {
    use chrono_judge_ci::{first_declaration, owner_namespace, sole_binding};
    use policy::{ActionIssue, action_issue};
    let mut declarations = std::collections::BTreeMap::new();
    assert!(first_declaration(&mut declarations, "build".into(), 1));
    assert!(first_declaration(&mut declarations, "build2".into(), 2));
    assert_eq!(declarations["build"], 1);
    assert!(!first_declaration(&mut declarations, "build".into(), 3));
    assert_eq!(owner_namespace(true, "scripts"), "script");
    assert_eq!(owner_namespace(true, "projects"), "project");
    assert_eq!(owner_namespace(false, "scripts"), "project");
    assert_eq!(sole_binding(&[] as &[u8]), None);
    assert_eq!(sole_binding(&[7]), Some(&7));
    assert_eq!(sole_binding(&[7, 7]), None);
    let args = ["é".to_owned(), "".to_owned(), "bad\0arg".to_owned()];
    assert!(matches!(
        action_issue(true, false, true, &args),
        Some(ActionIssue::Tool)
    ));
    assert!(matches!(
        action_issue(true, true, false, &args),
        Some(ActionIssue::Argument)
    ));
    assert!(action_issue(false, false, true, &args[..2]).is_none());
    assert!(action_issue(true, true, false, &[]).is_none());
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn scoped_edges_and_extra_tests_keep_only_the_relevant_endpoint_owners() {
    use chrono_judge_ci::{carry_owners, closure_record, include_nodes, seed_edge};
    use std::collections::{BTreeMap, BTreeSet};
    let a = "file:a".to_string();
    let t = "test:deployed".to_string();
    let mut seeds = BTreeSet::new();
    seed_edge(&mut seeds, "test-execution", &a, &t);
    assert_eq!(seeds, BTreeSet::from([a.clone()]));
    let b = "file:b".to_string();
    seed_edge(&mut seeds, "input", &a, &b);
    let changed = "project".to_string();
    for owner in ["before", "after"] {
        carry_owners(
            &mut seeds,
            &[&changed],
            &BTreeMap::from([(changed.clone(), owner.into())]),
        );
    }
    assert_eq!(
        seeds,
        BTreeSet::from([a, b, "before".into(), "after".into()])
    );
    let mut selected = BTreeSet::from(["graph".to_owned()]);
    include_nodes(&mut selected, &[&t, &t, &"retired".into()]);
    assert_eq!(
        selected,
        BTreeSet::from(["graph".to_owned(), t.clone(), "retired".into()])
    );
    carry_owners(
        &mut seeds,
        &selected.iter().collect::<Vec<_>>(),
        &BTreeMap::from([
            ("graph".to_owned(), "before".into()),
            (t, "extra".into()),
            ("other".into(), "excluded".into()),
        ]),
    );
    assert_eq!(seeds.len(), 5);
    assert!(seeds.contains("extra") && !seeds.contains("excluded"));
    assert_eq!(
        closure_record(false, None::<u8>, || panic!()),
        Err("missing full graph closure")
    );
    assert_eq!(closure_record(false, Some(7), || panic!()), Ok(7));
    assert_eq!(closure_record(true, Some(7), || 9), Ok(9));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn registration_documents_precede_invocation_and_bound_facts_precede_provider_errors() {
    use chrono_judge_ci::{admit_registration, effective_registration};
    use policy::registration_reply::accept_transition;
    assert_eq!(
        admit_registration::<&str, _, _>(None, false, || panic!(), || panic!()),
        Ok(false)
    );
    assert_eq!(
        admit_registration(Some(4), true, || panic!(), || Err("call")),
        Err("call")
    );
    for transition in [false, true] {
        assert_eq!(
            admit_registration(
                Some(5),
                transition,
                || effective_registration("a", "b"),
                || panic!()
            ),
            Err("registration admitted a different effective configuration")
        );
        let mut calls = Vec::new();
        let history = std::cell::RefCell::new(&mut calls);
        assert_eq!(
            admit_registration(
                Some(5),
                transition,
                || {
                    history.borrow_mut().push("documents");
                    effective_registration("a", "a")
                },
                || {
                    history.borrow_mut().push("invoke");
                    Ok(())
                }
            ),
            Ok(true)
        );
        assert_eq!(calls, ["documents", "invoke"]);
    }
    let pair = ("old", "new");
    for wrong in [("other", "new"), ("old", "other")] {
        assert_eq!(
            accept_transition(pair, wrong, Ok(3), || panic!()).unwrap_err(),
            "E_PLAN_BINDING: registration returned different CI endpoints"
        );
    }
    let refusal = || Err::<u8, _>("provider".to_string());
    assert_eq!(
        accept_transition(pair, pair, refusal(), || Err("record".into())).unwrap_err(),
        "record"
    );
    let mut recorded = false;
    assert_eq!(
        accept_transition(pair, pair, refusal(), || {
            recorded = true;
            Ok(())
        }),
        refusal()
    );
    assert!(recorded);
    assert_eq!(accept_transition(pair, pair, Ok(3), || Ok(())), Ok(3));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn scoped_environment_overlays_registered_values_and_preserves_the_effective_policy() {
    use chrono_judge_ci::{Policy, registered_environment};
    use serde_json::json;
    let p: Policy = serde_json::from_value(json!({
        "filemap":"files","projects":"projects","artifacts":["out/"],"required_inputs":[],
        "operation_timeout_seconds":1,"operation_output_limit_bytes":64,
        "environment":{"A":"local","B":"second"}
    }))
    .unwrap();
    let mut cfg =
        json!({"environment":{"inherit":["PATH"],"values":{"PATH":"pinned","A":"registered"}}});
    let (env, stored) = registered_environment(&cfg, &p).unwrap();
    assert_eq!(
        stored,
        json!({"inherit":["PATH"],"values":{"PATH":"pinned","A":"local","B":"second"}})
    );
    assert_eq!(json!(env), stored["values"]);
    cfg["environment"]["values"] = json!({"A":"registered","C":"fixed"});
    let (env, stored) = registered_environment(&cfg, &p).unwrap();
    assert_eq!(
        json!(env),
        json!({"PATH":std::env::var("PATH").unwrap(),"A":"local","B":"second","C":"fixed"})
    );
    assert_eq!(
        stored,
        json!({"inherit":["PATH"],"values":{"A":"local","B":"second","C":"fixed"}})
    );
    policy::unit_admission::check_environment(&stored, &env).unwrap();
    let mut replay = env.clone();
    replay.insert("EXTRA".into(), "foreign".into());
    assert_eq!(
        policy::unit_admission::check_environment(&stored, &replay).unwrap_err(),
        "unit environment contains unregistered inherited input"
    );
    replay.insert("A".into(), "registered".into());
    assert_eq!(
        policy::unit_admission::check_environment(&stored, &replay).unwrap_err(),
        "unit environment differs from registered literal values"
    );
    replay.remove("A");
    assert_eq!(
        policy::unit_admission::check_environment(&stored, &replay).unwrap_err(),
        "unit environment differs from registered literal values"
    );
    cfg["environment"]["values"]["PATH"] = json!("pinned");
    let mut override_path = p;
    override_path
        .environment
        .insert("PATH".into(), "final".into());
    let (env, stored) = registered_environment(&cfg, &override_path).unwrap();
    assert_eq!(env["PATH"], "final");
    assert_eq!(json!(env), stored["values"]);
    cfg["environment"]["values"] = json!({"A":null});
    assert_eq!(
        registered_environment(&cfg, &override_path).unwrap_err(),
        "environment value"
    );
    cfg["environment"]["inherit"] = json!([1]);
    assert_eq!(
        registered_environment(&cfg, &override_path).unwrap_err(),
        "environment key"
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn candidate_seal_precedes_checkout_and_tracked_errors_precede_unknown_paths() {
    use chrono_judge_ci::{
        CheckoutError, TrackedIssue, admit_candidate, checked_checkout, tracked_issue,
    };
    let stop = || panic!("read after refusal");
    assert_eq!(
        admit_candidate(true, false, stop, stop, || panic!(), true, stop).unwrap_err(),
        "scoped v2 requires a bound full-v3 facts_config"
    );
    assert_eq!(
        admit_candidate(
            true,
            true,
            || Err("config".into()),
            stop,
            || panic!(),
            true,
            stop
        )
        .unwrap_err(),
        "config"
    );
    assert_eq!(
        admit_candidate(
            true,
            true,
            || Ok(()),
            || Err("oid".into()),
            || panic!(),
            true,
            stop
        )
        .unwrap_err(),
        "oid"
    );
    assert_eq!(
        admit_candidate(false, false, stop, || Ok(()), || Ok(false), true, stop).unwrap_err(),
        "config does not match candidate/request"
    );
    assert_eq!(
        admit_candidate(
            false,
            false,
            stop,
            || Ok(()),
            || Err("blob".into()),
            true,
            stop
        )
        .unwrap_err(),
        "blob"
    );
    assert_eq!(
        admit_candidate(false, false, stop, || Ok(()), || Ok(true), false, stop),
        Ok(())
    );
    assert_eq!(
        admit_candidate(
            true,
            true,
            || Ok(()),
            || Ok(()),
            || Ok(true),
            true,
            || Err("dirty".into())
        )
        .unwrap_err(),
        "dirty"
    );
    assert!(
        matches!(checked_checkout::<u8,_,_>("other","new",||panic!(),1,||panic!()),Err(e) if e=="checkout HEAD does not equal candidate")
    );
    assert!(
        matches!(checked_checkout::<u8,_,_>("new","new",||Err("query".into()),1,||panic!()),Err(e) if e=="query")
    );
    assert!(matches!(
        checked_checkout("new", "new", || Ok(Some(7)), 1, || panic!()),
        Ok(Some(CheckoutError::Index(7)))
    ));
    assert!(matches!(
        checked_checkout::<u8, _, _>("new", "new", || Ok(None), 1, || panic!()),
        Ok(Some(CheckoutError::Tracked))
    ));
    assert!(
        matches!(checked_checkout::<u8,_,_>("new","new",||Ok(None),0,||Some("path".into())),Ok(Some(CheckoutError::Unknown(p))) if p=="path")
    );
    assert!(matches!(
        checked_checkout::<u8, _, _>("new", "new", || Ok(None), 0, || None),
        Ok(None)
    ));
    assert!(matches!(
        tracked_issue(false, false, || panic!()),
        Some(TrackedIssue::Missing)
    ));
    assert!(matches!(
        tracked_issue(true, false, || true),
        Some(TrackedIssue::Artifact)
    ));
    assert!(tracked_issue(false, true, || false).is_none());
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn blocked_selection_precedes_missing_registration_and_unit_assignment() {
    let select = |blocked: &[String], units: Option<i32>| {
        policy::required_selection(
            blocked,
            units,
            "missing",
            |count| {
                assert!(blocked.is_empty());
                if count == 0 {
                    Err("assignment".into())
                } else {
                    Ok(count)
                }
            },
            || blocked[0].clone(),
        )
    };
    let blocked = ["blocked".to_owned()];
    assert_eq!(select(&blocked, None).unwrap_err(), "blocked");
    assert_eq!(select(&blocked, Some(2)).unwrap_err(), "blocked");
    assert_eq!(select(&[], None).unwrap_err(), "missing");
    assert_eq!(select(&[], Some(0)).unwrap_err(), "assignment");
    assert_eq!(select(&[], Some(2)), Ok(2));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn lease_binding_follows_isolation_and_skips_all_callbacks_on_failure() {
    use policy::retained_session::bind_descriptors;
    let run = |environment: Option<char>, carrier: Result<Option<Vec<char>>, &str>| {
        bind_descriptors(
            String::from("parent"),
            environment,
            carrier.map_err(String::from),
            |_, literal| literal.to_string(),
            |mut command| {
                command.push('i');
                command
            },
            |mut command, names| {
                command.extend(names);
                command
            },
        )
    };
    assert_eq!(run(None, Ok(None)).unwrap(), "parent");
    assert_eq!(run(Some('p'), Ok(None)).unwrap(), "pi");
    assert_eq!(run(None, Ok(Some(vec!['a', 'b']))).unwrap(), "parentab");
    assert_eq!(
        run(Some('p'), Ok(Some(vec!['i', 'a', 'b']))).unwrap(),
        "piab"
    );
    let rejected = bind_descriptors(
        (),
        Some(()),
        Err::<Option<Vec<u8>>, _>("bad prefix"),
        |_, _| panic!("isolated a rejected command"),
        |_| panic!("inherited after rejection"),
        |_, _| panic!("bound after rejection"),
    );
    assert_eq!(rejected, Err("bad prefix"));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn inherited_descriptors_precede_live_sessions_and_runner_failures_precede_decode() {
    use policy::retained_session::descriptor_carrier;
    use policy::session_result::one_reply;
    assert_eq!(
        descriptor_carrier::<u8, (), _>(vec![], || panic!()),
        Ok(None)
    );
    assert_eq!(
        descriptor_carrier(vec![4, 9], || Ok::<_, ()>(Some(8))),
        Ok(Some(vec![8, 4, 9]))
    );
    assert_eq!(
        descriptor_carrier(vec![9], || Ok::<_, ()>(None)),
        Ok(Some(vec![9]))
    );
    assert_eq!(
        descriptor_carrier(vec![7], || Err("invalid")),
        Err("invalid")
    );

    let rejected = |writer, process| {
        one_reply::<_, u8, _, _>(
            writer,
            process,
            |s: &&str| s.to_string(),
            |_| panic!("decoded a rejected response"),
        )
        .unwrap_err()
    };
    assert_eq!(rejected(Err("join".into()), Err("wait".into())), "join");
    assert_eq!(
        rejected(Ok(Err("write".into())), Err("wait".into())),
        "wait"
    );
    assert_eq!(
        rejected(Ok(Err("write".into())), Ok((false, "exit"))),
        "exit"
    );
    assert_eq!(rejected(Ok(Err("write".into())), Ok((true, "ok"))), "write");
    for raw in ["7", "[]"] {
        let result = one_reply(
            Ok(Ok(())),
            Ok((true, raw)),
            |_| panic!(),
            |bytes| chrono_judge_ci::codec::decode::<u8>(bytes.as_bytes()),
        );
        if raw == "7" {
            assert_eq!(result, Ok(7));
        } else {
            assert!(result.is_err());
        }
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn report_recovery_binds_bytes_before_transport_and_charges_only_returned_streams() {
    use policy::unit_admission::{
        FileRejection, file_read_cap, restore_input, restore_reference, restore_stream,
    };
    assert!(matches!(
        file_read_cap(false, 8, 7),
        Err(FileRejection::NotRegular)
    ));
    assert!(matches!(
        file_read_cap(true, 8, 7),
        Err(FileRejection::TooLarge)
    ));
    assert!(matches!(file_read_cap(true, 7, 7), Ok(8)));
    assert!(matches!(file_read_cap(true, 0, u64::MAX), Ok(u64::MAX)));
    let unused = |_: &[u8]| -> Result<(), String> { panic!("restored rejected input") };
    assert_eq!(
        restore_input(
            b"data",
            "a",
            "b",
            "digest".into(),
            || panic!("inspected transport"),
            unused
        )
        .unwrap_err(),
        "digest"
    );
    assert_eq!(
        restore_input(b"data", "a", "a", "digest".into(), || false, unused).unwrap_err(),
        "original evidence transport is not a declared artifact"
    );
    assert_eq!(
        restore_reference::<(), _>("wrong", || panic!("resolved reference")).unwrap_err(),
        "unit report reference schema mismatch"
    );
    let mut remaining = 5;
    let original = restore_input(
        b"data",
        "a",
        "a",
        "digest".into(),
        || true,
        |bytes| {
            restore_reference("chrono-check-reference/v1", || {
                restore_stream(&mut remaining, Ok(bytes.to_vec()))
            })
        },
    )
    .unwrap();
    assert_eq!(original, b"data");
    assert_eq!(remaining, 1);
    assert_eq!(
        restore_stream(&mut remaining, Err("lost stream")),
        Err("lost stream")
    );
    assert_eq!(remaining, 1);
    assert_eq!(
        restore_stream::<()>(&mut remaining, Ok(vec![0])),
        Ok(vec![0])
    );
    assert_eq!(remaining, 0);
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn environment_literals_precede_inherited_inputs_and_declarations_must_be_unique() {
    use policy::unit_admission::{check_environment, unique_declaration};
    use serde_json::json;
    let actual = std::collections::BTreeMap::from([
        ("K".into(), "value".into()),
        ("PATH".into(), "bin".into()),
    ]);
    let check = |policy| check_environment(&policy, &actual);
    assert_eq!(
        check(json!({})).unwrap_err(),
        "environment literals missing"
    );
    assert_eq!(
        check(json!({"values":{"K":false},"inherit":[]})).unwrap_err(),
        "unit environment differs from registered literal values"
    );
    assert_eq!(
        check(json!({"values":{"K":"value"},"inherit":[null]})).unwrap_err(),
        "unit environment contains unregistered inherited input"
    );
    check(json!({"values":{"K":"value"},"inherit":["PATH"]})).unwrap();
    check(json!({"values":{"K":"value"},"inherit":[null,"PATH","PATH",5]})).unwrap();
    assert_eq!(
        check(json!({"values":{"K":"other"},"inherit":["K"]})).unwrap_err(),
        "unit environment differs from registered literal values"
    );
    check(json!({"values":{"K":"value"}})).unwrap();
    check(json!({"values":{"K":"value"},"inherit":false})).unwrap();
    let ids = ["run", "lint", "run", "probe"];
    assert_eq!(unique_declaration(ids.len(), |i| ids[i] == "lint"), Some(1));
    assert_eq!(unique_declaration(ids.len(), |i| ids[i] == "missing"), None);
    assert_eq!(
        unique_declaration(ids.len(), |i| {
            assert!(i < 3);
            ids[i] == "run"
        }),
        None
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn scoped_plan_inputs_and_publication_keep_the_original_coordinates() {
    use chrono_judge_ci::wire::{Request, Unit};
    use policy::judge_request::{admitted_plan, scoped_binding, selected_report};
    use policy::unit_protocol::{decorate, scope_protocol};
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet};
    let mut req: Request = serde_json::from_value(json!({
        "scope":{"kind":"unit","unit":"lint"},"protocol":"chrono-ci-judge/v2","request_id":"run",
        "host_root":"/repo","config_path":"profile","config_sha256":"hash","candidate":"head",
        "base":"base","initial":false,"observations":{"entry":"local","ignored":1}
    }))
    .unwrap();
    assert_eq!(
        scoped_binding(&req),
        json!({"base":"base","candidate":"head","config":"hash","run":"run","entry":"local"})
    );
    assert_eq!(scope_protocol(&req), "chrono-ci-judge/v2");
    let path = || selected_report(req.scope.as_ref(), "global", |_| Err("scope".into()));
    assert_eq!(admitted_plan(true, path), Some(Err("scope".into())));
    assert_eq!(
        admitted_plan::<(), (), _>(false, || panic!("prepared blocked plan")),
        None
    );
    let units = BTreeMap::from([(
        "lint".into(),
        Unit {
            tests: vec!["a".into()],
            report_path: "lint.json".into(),
        },
    )]);
    let selected = BTreeSet::from(["a".to_string(), "b".to_string(), "c".to_string()]);
    let mut evidence = json!({"selected":["b"]});
    decorate(
        &req,
        Some(&units),
        &selected,
        &mut evidence,
        |root, registered, ids| {
            assert_eq!(root, req.host_root);
            assert_eq!(registered, &units);
            assert_eq!(ids, &selected);
            Ok(vec!["lint".into(), "build".into(), "lint".into()])
        },
    )
    .unwrap();
    assert_eq!(evidence["global_selected"], json!(["a", "b", "c"]));
    assert_eq!(evidence["required_units"], json!(["lint", "build", "lint"]));
    assert_eq!(evidence["assigned_elsewhere"], json!(["a", "c"]));
    assert_eq!(evidence["execution_scope"], json!(req.scope));
    assert_eq!(
        evidence["acceptance"],
        "unit-only; global completion requires collection"
    );
    req.scope = None;
    assert_eq!(scope_protocol(&req), "chrono-ci-judge/v1");
    assert_eq!(
        selected_report(req.scope.as_ref(), "global", |_| panic!(
            "queried unscoped path"
        ))
        .unwrap(),
        "global"
    );
    let mut untouched = evidence.clone();
    untouched["global_selected"] = json!(["old"]);
    let mut expected = untouched.clone();
    decorate(&req, None, &selected, &mut untouched, |_, _, _| {
        panic!("queried without units")
    })
    .unwrap();
    assert_eq!(untouched, expected);
    let error = decorate(
        &req,
        Some(&BTreeMap::new()),
        &selected,
        &mut untouched,
        |root, table, ids| {
            assert_eq!(root, req.host_root);
            assert!(table.is_empty());
            assert_eq!(ids, &selected);
            Err("units".into())
        },
    );
    assert_eq!(error.unwrap_err(), "units");
    expected["global_selected"] = json!(["a", "b", "c"]);
    assert_eq!(untouched, expected);
    decorate(&req, Some(&units), &selected, &mut untouched, |_, _, _| {
        Ok(vec![])
    })
    .unwrap();
    assert_eq!(untouched["acceptance"], "global");
    assert_eq!(untouched["required_units"], json!([]));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn publication_uses_one_receipt_sink_and_preserves_its_error() {
    use policy::judge_request::publish_receipt;
    use policy::reply_validation::retained_matches;
    let unused = |_: u8| -> Result<u8, String> { panic!("wrong publication path") };
    for retained in [true, false] {
        assert_eq!(publish_receipt(None, retained, unused, unused), None);
    }
    assert_eq!(publish_receipt(Some(7), true, Ok, unused), Some(Ok(7)));
    assert_eq!(publish_receipt(Some(8), false, unused, Ok), Some(Ok(8)));
    assert_eq!(
        publish_receipt(Some(7), true, |_| Err("read".into()), unused),
        Some(Err("read".into()))
    );
    assert_eq!(
        publish_receipt(Some(8), false, unused, |_| Err("compact".into())),
        Some(Err("compact".into()))
    );
    let schema = Some("chrono-project-operation-result/v1");
    let valid = |s, op, state, error| retained_matches(s, op, "build", state, "passed", error);
    assert!(valid(schema, Some("build"), Some("passed"), true));
    assert!(!valid(None, Some("build"), Some("passed"), true));
    assert!(!valid(schema, Some("other"), Some("passed"), true));
    assert!(!valid(schema, Some("build"), Some("failed"), true));
    assert!(!valid(schema, Some("build"), Some("passed"), false));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn project_rows_consume_each_key_once_and_keep_the_first_proof_gap() {
    use policy::reply_validation::{ReceiptGaps, ReplyGap, observe_receipt, reply_gap};
    use std::collections::BTreeMap;
    let mut pending = BTreeMap::from([
        ("a", false),
        ("b", true),
        ("c", true),
        ("d", false),
        ("e", true),
    ]);
    let mut gaps = ReceiptGaps {
        proof: None,
        ordinary: None,
    };
    for id in ["a", "b", "c"] {
        gaps = observe_receipt(&mut pending, gaps, id, "plan", "passed", None).unwrap();
    }
    gaps = observe_receipt(&mut pending, gaps, "d", "plan", "blocked", None).unwrap();
    assert_eq!((gaps.ordinary, gaps.proof), (Some("a"), Some("b")));
    assert_eq!(pending, BTreeMap::from([("e", true)]));
    assert!(matches!(
        reply_gap(gaps.proof, gaps.ordinary, true, true),
        Some(ReplyGap::Receipt("b", true))
    ));
    assert!(
        observe_receipt(
            &mut pending,
            gaps,
            "b",
            "plan",
            "passed",
            Some(("b", "plan"))
        )
        .is_none()
    );
    let empty = ReceiptGaps {
        proof: None,
        ordinary: None,
    };
    assert!(
        observe_receipt(
            &mut pending,
            empty,
            "e",
            "plan",
            "passed",
            Some(("e", "other"))
        )
        .is_none()
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn project_process_and_reply_failures_precede_executable_recheck() {
    use policy::reply_validation::accept_projects;
    let unused = || -> Result<u8, String> { panic!("examined reply") };
    let no_stat = || -> Result<String, String> { panic!("rechecked executable") };
    let reason = || panic!("reported failure for successful exit");
    assert_eq!(
        accept_projects(
            false,
            || "exit".into(),
            || panic!("writer"),
            unused,
            "a",
            no_stat
        )
        .unwrap_err(),
        "exit"
    );
    assert_eq!(
        accept_projects(true, reason, || Err("write".into()), unused, "a", no_stat).unwrap_err(),
        "write"
    );
    assert_eq!(
        accept_projects(
            true,
            reason,
            || Ok(()),
            || Err::<u8, _>("plan".into()),
            "a",
            no_stat
        )
        .unwrap_err(),
        "plan"
    );
    let checked = |observed| accept_projects(true, reason, || Ok(()), || Ok(7), "a", || observed);
    assert_eq!(checked(Err("missing".into())).unwrap_err(), "missing");
    assert_eq!(
        checked(Ok("b".into())).unwrap_err(),
        "E_PLAN_BINDING: projects program or result plan changed"
    );
    assert_eq!(checked(Ok("a".into())), Ok(7));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn registered_routes_and_ordered_selection_reject_key_or_value_drift() {
    use policy::route_reply::{admit_ordered, registered_program, selection_rows};
    assert_eq!(registered_program("routes", None), Some("routes"));
    assert_eq!(registered_program("routes", Some(None)), None);
    assert_eq!(registered_program("routes", Some(Some(""))), None);
    assert_eq!(
        registered_program("routes", Some(Some("/tools/routes"))),
        Some("/tools/routes")
    );
    let a = "a".to_string();
    let b = "b".to_string();
    let rows = [(&a, &10), (&b, &20)];
    let unused = |_: &String, _: &i32| panic!("compared a plan before checking all keys");
    assert!(selection_rows(&["a"], &rows, unused).is_err());
    assert!(selection_rows(&["a", "b\0"], &rows, unused).is_err());
    assert!(selection_rows(&["b", "a"], &rows, unused).is_err());
    let verify = |rows: &Vec<(&String, &i32)>| {
        selection_rows(&["a", "b"], rows, |id, value| {
            if id == "a" {
                *value == 10
            } else {
                *value == 20
            }
        })
        .map_err(|_| "selection".to_string())
    };
    assert_eq!(admit_ordered(Ok(rows.to_vec()), verify).unwrap(), rows);
    assert_eq!(
        admit_ordered(Ok(vec![(&a, &10), (&b, &19)]), verify).unwrap_err(),
        "selection"
    );
    assert_eq!(
        admit_ordered::<u8, _>(Err("routes".into()), |_| panic!("read failed")).unwrap_err(),
        "routes"
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn scoped_replay_binds_plan_and_precedes_root_selection_and_scheduling() {
    use policy::route_reply::{accept_preparation, check_scoped_plan};
    use serde_json::json;
    let plan = json!({"identity":"p","operations":["build","verify"]});
    let binding = json!({"unit":"a"});
    let replay = |id| {
        check_scoped_plan(&plan, "p", &binding, "report.json", |op, input| {
            assert_eq!(op, "check-scoped-plan-v1");
            assert_eq!(
                input,
                &json!({"plan":plan,"binding":binding,"report_path":"report.json"})
            );
            serde_json::from_value(json!({"plan":id})).map_err(|e| e.to_string())
        })
    };
    let unused = || panic!("checked selection");
    assert_eq!(
        accept_preparation(replay("q"), || panic!("read root"), unused, false).unwrap_err(),
        "E_PLAN_IDENTITY: routes returned a different plan"
    );
    assert_eq!(
        accept_preparation(replay("p"), || Err("root".into()), unused, false).unwrap_err(),
        "root"
    );
    let mismatch = "E_PLAN_BINDING: prepared plan differs from request";
    assert_eq!(
        accept_preparation(replay("p"), || Ok(false), unused, true).unwrap_err(),
        mismatch
    );
    assert_eq!(
        accept_preparation(replay("p"), || Ok(true), || false, true).unwrap_err(),
        mismatch
    );
    assert_eq!(
        accept_preparation(replay("p"), || Ok(true), || true, false).unwrap_err(),
        mismatch
    );
    assert_eq!(
        accept_preparation(replay("p"), || Ok(true), || true, true),
        Ok(())
    );
    assert_eq!(
        check_scoped_plan(&plan, "p", &binding, "report.json", |_, _| Err(
            "lost reply".into()
        ))
        .unwrap_err(),
        "lost reply"
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn route_process_errors_precede_writer_identity_and_decode_failures() {
    use policy::route_reply::accept_reply;
    let reason = || panic!("unexpected diagnostic");
    let decode = || -> Result<u8, String> { panic!("decoded an untrusted reply") };
    let skip = || -> Result<String, String> { panic!("observed an untrusted executable") };
    assert_eq!(
        accept_reply(
            false,
            || "exit".into(),
            || panic!("inspected writer"),
            "a",
            skip,
            decode
        )
        .unwrap_err(),
        "exit"
    );
    assert_eq!(
        accept_reply(true, reason, || Err("writer".into()), "a", skip, decode).unwrap_err(),
        "writer"
    );
    assert_eq!(
        accept_reply(true, reason, || Ok(()), "a", || Err("stat".into()), decode).unwrap_err(),
        "stat"
    );
    assert_eq!(
        accept_reply(true, reason, || Ok(()), "a", || Ok("b".into()), decode).unwrap_err(),
        "E_PLAN_BINDING: routes executable changed"
    );
    let read = |raw: &[u8]| {
        accept_reply(
            true,
            reason,
            || Ok(()),
            "a",
            || Ok("a".into()),
            || chrono_judge_ci::codec::decode::<u8>(raw),
        )
    };
    assert_eq!(read(b"17"), Ok(17));
    assert!(read(b"{}").is_err());
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn native_and_compiler_output_sets_keep_the_original_bytes_without_sharing_coverage() {
    use policy::output_contracts::{
        BindingMethod, compiler_outputs, compiler_required, native_outputs, output_original,
    };
    let args = ["native-source-v1", "lean-check", "src", "out"].map(str::to_owned);
    let methods = [BindingMethod {
        operation: "compiler",
        argv: &[],
        output_contract: Some(&1u8),
        output_limit_bytes: 32,
    }];
    let compiled = compiler_outputs(Ok::<_, ()>(()), &methods).unwrap();
    let native = native_outputs(&[
        ("ordinary", "tool", &args),
        ("native", "chrono-harness", &args),
        ("native", "tool", &args),
        ("short", "chrono-harness", &args[..3]),
    ]);
    assert!(compiler_required(&compiled, "compiler"));
    assert!(!compiler_required(&compiled, "native"));
    let bytes = &[0u8, 255, 42][..];
    let output =
        |id: &str, status: &str| output_original(&compiled, &native, id, status, Some((73, bytes)));
    for id in ["compiler", "native"] {
        assert_eq!(output(id, "passed"), Some((73, bytes)));
        assert_eq!(output(id, "failed"), Some((73, &[][..])));
        assert_eq!(output(id, "blocked"), Some((73, &[][..])));
    }
    for id in ["ordinary", "short", "native\0"] {
        assert_eq!(output(id, "passed"), Some((73, &[][..])));
    }
    assert_eq!(
        output_original::<u8>(&compiled, &native, "native", "passed", None),
        None
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn partitions_and_tool_consumers_preserve_the_plan_order_and_exact_set() {
    use policy::unit_admission::{outside, tool_consumers, tools_match};
    use std::collections::{BTreeMap, BTreeSet};
    let ids = [
        "z".to_string(),
        "a".to_string(),
        "ab".to_string(),
        "a\0".to_string(),
    ];
    let selected = BTreeSet::from([ids[1].clone(), ids[0].clone()]);
    let owned = BTreeSet::from([ids[1].clone()]);
    assert_eq!(
        outside(&ids.iter().collect::<Vec<_>>(), &selected),
        ["ab", "a\0"]
    );
    assert_eq!(outside(&selected.iter().collect::<Vec<_>>(), &owned), ["z"]);
    let steps = [
        (&ids[0], "z"),
        (&ids[1], "b"),
        (&ids[0], "a"),
        (&ids[0], "z"),
    ];
    let mut tools = BTreeMap::<String, ()>::new();
    assert!(tools_match(&[], &tools));
    tools.insert(ids[0].clone(), ());
    assert!(!tools_match(&steps, &tools));
    tools.insert(ids[3].clone(), ());
    assert!(!tools_match(&steps, &tools));
    tools.insert(ids[1].clone(), ());
    assert!(!tools_match(&steps, &tools));
    tools.remove(&ids[3]);
    assert!(tools_match(&steps, &tools));
    assert_eq!(tool_consumers(&steps, "z"), ["z", "a", "z"]);
    assert_eq!(tool_consumers(&steps, "a"), ["b"]);
    assert!(tool_consumers(&steps, "a\0").is_empty());
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn receipt_batch_keeps_later_successes_and_replays_one_request_after_close() {
    use policy::route_reply::check_receipts;
    use policy::unit_admission::{after_success, expand_batch, supplied_receipts, take_error};
    use serde_json::json;
    use std::cell::RefCell;
    let steps = ["z", "b", "a", "z", "a"];
    let calls = RefCell::new(Vec::new());
    let rows = expand_batch(steps.len(), |i| {
        calls.borrow_mut().push(i);
        if i == 1 || i == 4 {
            Err("bad row")
        } else {
            Ok(i + 10)
        }
    });
    assert_eq!(calls.into_inner(), [0, 1, 2, 3, 4]);
    assert_eq!(
        rows,
        [Ok(10), Err("bad row"), Ok(12), Ok(13), Err("bad row")]
    );
    let queries = std::cell::Cell::new(0);
    let send = |closed| {
        after_success(closed, || {
            let supplied = supplied_receipts(&steps, &rows);
            assert_eq!(supplied, [("z", &10), ("a", &12), ("z", &13)]);
            let planned = ["z", "a"];
            check_receipts(
                &json!({"identity":"p"}),
                "p",
                &planned,
                |s| *s,
                supplied,
                |op, request| {
                    queries.set(queries.get() + 1);
                    assert_eq!(op, "check-plan-receipts-v1");
                    assert_eq!(
                        serde_json::to_value(request).unwrap(),
                        json!({
                            "plan":{"identity":"p"},"receipts":{"z":13,"a":12}
                        })
                    );
                    serde_json::from_value(
                        json!({"plan":"p","operations":{"a":null,"z":"route error"}}),
                    )
                    .map_err(|e| e.to_string())
                },
            )
        })
    };
    assert_eq!(send(Err("close".into())).unwrap_err(), "close");
    assert_eq!(queries.get(), 0);
    let mut checks = send(Ok(())).unwrap();
    assert_eq!(queries.get(), 1);
    let z = "z".to_string();
    assert_eq!(take_error(&mut checks, &z).as_deref(), Some("route error"));
    assert_eq!(take_error(&mut checks, &z), None);
    assert_eq!(checks.get("a"), Some(&None));
    assert_eq!(take_error(&mut checks, &"a".into()), None);
    assert!(checks.is_empty());
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn all_failed_expansions_still_check_the_route_reply_and_every_planned_key() {
    use policy::route_reply::check_receipts;
    use policy::unit_admission::{expand_batch, supplied_receipts};
    use serde_json::{Value, json};
    let planned = ["z", "a"];
    let rows = expand_batch(2, |_| Err::<u8, _>("bad row"));
    let replay = |answer: Result<Value, String>| {
        check_receipts(
            &"plan",
            "p",
            &planned,
            |s| *s,
            supplied_receipts(&planned, &rows),
            |_, request| {
                assert_eq!(
                    serde_json::to_value(request).unwrap()["receipts"],
                    json!({})
                );
                serde_json::from_value(answer?).map_err(|e| e.to_string())
            },
        )
    };
    assert_eq!(replay(Err("runner".into())).unwrap_err(), "runner");
    for wrong in [
        json!({"plan":"q","operations":{"z":null,"a":null}}),
        json!({"plan":"p","operations":{"z":null}}),
        json!({"plan":"p","operations":{"z":null,"b":null}}),
    ] {
        assert_eq!(
            replay(Ok(wrong)).unwrap_err(),
            "E_PLAN_BINDING: routes returned different receipt operations"
        );
    }
    assert!(replay(Ok(json!({"plan":"p","operations":{"z":null,"a":null}}))).is_ok());
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn replay_stops_at_the_first_expansion_route_or_binding_error_before_coverage() {
    use policy::unit_admission::{after_success, bind_receipt, expand_record, verify_in_order};
    use std::cell::RefCell;
    let unused = || -> Result<usize, String> { panic!("expanded invalid envelope") };
    assert_eq!(
        expand_record(true, false, unused).unwrap_err(),
        "unit execution has duplicate process evidence"
    );
    assert_eq!(
        expand_record(false, false, unused).unwrap_err(),
        "unit execution process encoding required"
    );
    assert_eq!(
        expand_record(true, true, unused).unwrap_err(),
        "unit execution has duplicate process evidence"
    );
    assert_eq!(
        after_success::<(), _, _>(Err("version"), || panic!("checked receipts")),
        Err("version")
    );
    let rows = [
        expand_record(false, true, || Ok(10)),
        expand_record(false, true, || Ok(11)),
        expand_record(false, true, || Err("expand".into())),
    ];
    let run = |count, route, binding| {
        let calls = RefCell::new(vec![]);
        let outcome = verify_in_order(count, |i| {
            bind_receipt(
                rows[i].as_ref().map_err(Clone::clone),
                || {
                    calls.borrow_mut().push(("route", i));
                    (i == route).then(|| "route".into())
                },
                |receipt| {
                    assert_eq!(*receipt, i + 10);
                    calls.borrow_mut().push(("bind", i));
                    if i == binding {
                        Err("bind".into())
                    } else {
                        Ok(())
                    }
                },
            )
            .err()
        });
        let result = after_success(outcome, || {
            calls.borrow_mut().push(("coverage", count));
            Ok(())
        });
        (result, calls.into_inner())
    };
    assert_eq!(run(3, 0, 0), (Err((0, "route".into())), vec![("route", 0)]));
    assert_eq!(
        run(3, 1, 0),
        (Err((0, "bind".into())), vec![("route", 0), ("bind", 0)])
    );
    let prefix = vec![("route", 0), ("bind", 0), ("route", 1), ("bind", 1)];
    assert_eq!(run(3, 2, 2), (Err((2, "expand".into())), prefix.clone()));
    assert_eq!(
        run(2, 2, 2),
        (Ok(()), [prefix, vec![("coverage", 2)]].concat())
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn migration_stops_at_the_first_unreadable_original() {
    use policy::original_identity::read_reports;
    let seen = std::cell::RefCell::new(Vec::new());
    let result = read_reports(&[3, 1, 2], |unit| {
        seen.borrow_mut().push(*unit);
        if *unit == 1 {
            Err("missing")
        } else {
            Ok(*unit)
        }
    });
    assert_eq!(result, Err("missing"));
    assert_eq!(*seen.borrow(), [3, 1]);
    assert_eq!(
        read_reports(&[3, 1, 2], |unit| Ok::<_, ()>(*unit)),
        Ok(vec![3, 1, 2])
    );
}

#[cfg(not(verus_keep_ghost))]
mod report_inventory {
    fn collection_entry(unit: &str) -> serde_json::Value {
        serde_json::json!({
            "unit":unit, "path":format!("{unit}/check.json"),
            "sha256":"a".repeat(64), "runner_sha256":"b".repeat(64), "judge_sha256":"c".repeat(64)
        })
    }

    fn collect_reports(
        entries: Option<Vec<serde_json::Value>>,
        rejected: Option<&str>,
        visited: &mut Vec<String>,
    ) -> Result<Vec<serde_json::Value>, (String, serde_json::Value)> {
        use chrono_judge_ci::wire::Unit;
        let units = ["build", "test"]
            .into_iter()
            .map(|unit| {
                (
                    unit.to_owned(),
                    Unit {
                        tests: vec![],
                        report_path: format!("{unit}/check.json"),
                    },
                )
            })
            .collect();
        let bytes = entries
            .map(|rows| {
                serde_json::to_vec(&serde_json::json!({
                    "schema":"chrono-ci-collection/v1", "reports":rows
                }))
                .unwrap()
            })
            .ok_or_else(|| "missing manifest".to_owned());
        chrono_judge_ci::inspect_collection(
            bytes,
            "manifest.json",
            "check.json",
            &units,
            &["build".into(), "test".into()],
            |input| {
                visited.push(input.unit.clone());
                if rejected == Some(input.unit.as_str()) {
                    Err("candidate differs".into())
                } else {
                    Ok(serde_json::json!({"unit":input.unit, "status":"verified"}))
                }
            },
        )
        .map(|(_, reports)| reports)
    }

    #[test]
    fn collection_failure_preserves_verified_prefix_and_identifies_rejected_input() {
        let rows = vec![collection_entry("build"), collection_entry("test")];
        let (cause, evidence) = collect_reports(Some(rows), Some("test"), &mut vec![]).unwrap_err();
        assert_eq!(cause, "candidate differs");
        assert_eq!(evidence["reports"][0]["unit"], "build");
        assert_eq!(evidence["reports"].as_array().unwrap().len(), 1);
        assert_eq!(evidence["unverified_units"], serde_json::json!(["test"]));
        assert_eq!(evidence["rejected_report"]["unit"], "test");
        assert_eq!(evidence["rejected_report"]["path"], "test/check.json");
        assert_eq!(evidence["rejected_report"]["sha256"], "a".repeat(64));
        assert_eq!(evidence["manifest_sha256"].as_str().unwrap().len(), 64);
    }

    #[test]
    fn malformed_inventories_stop_before_consumption_and_preserve_error_priority() {
        let mut entries = Vec::new();
        for field in ["sha256", "runner_sha256", "judge_sha256"] {
            for bad in [
                "0".repeat(63),
                "a".repeat(65),
                "A".repeat(64),
                "f".repeat(63) + "g",
            ] {
                let mut row = collection_entry("test");
                row[field] = serde_json::json!(bad);
                entries.push((row, "invalid identity", "test"));
            }
        }
        for (unit, reason) in [
            ("unknown", "unknown unit"),
            ("build", "duplicate unit"),
            ("test", "colliding path"),
        ] {
            let mut row = collection_entry(unit);
            row["path"] = serde_json::json!("build/check.json");
            row["sha256"] = serde_json::json!("");
            entries.push((row, reason, unit));
        }
        for (row, reason, unit) in entries {
            let mut visited = vec![];
            let (error, evidence) = collect_reports(
                Some(vec![collection_entry("build"), row]),
                None,
                &mut visited,
            )
            .unwrap_err();
            assert_eq!(error, format!("{reason} in CI unit report: {unit}"));
            assert!(visited.is_empty());
            assert_eq!(evidence["reports"], serde_json::json!([]));
            assert_eq!(evidence["rejected_report"]["unit"], unit);
        }
        let mut visited = vec![];
        let (_, evidence) = collect_reports(Some(vec![]), None, &mut visited).unwrap_err();
        assert_eq!(
            evidence["missing_units"],
            serde_json::json!(["build", "test"])
        );
        assert!(visited.is_empty());
    }

    #[test]
    fn reserved_paths_and_schema_stop_the_manifest_before_inspection() {
        use serde_json::json;
        for reserved in ["manifest.json", "check.json"] {
            let mut conflict = collection_entry("test");
            conflict["path"] = json!(reserved);
            conflict["runner_sha256"] = json!("bad");
            let mut visited = Vec::new();
            let (reason, evidence) = collect_reports(
                Some(vec![
                    collection_entry("build"),
                    conflict,
                    collection_entry("unknown"),
                ]),
                None,
                &mut visited,
            )
            .unwrap_err();
            assert!(visited.is_empty());
            assert_eq!(reason, "colliding path in CI unit report: test");
            assert_eq!(evidence["rejected_report"]["path"], reserved);
            assert_eq!(evidence["unverified_units"], json!(["build", "test"]));
            assert_eq!(evidence["reports"], json!([]));
        }
        let raw = serde_json::to_vec(&json!({
            "schema":"chrono-ci-collection/v2","reports":[collection_entry("unknown")]
        }))
        .unwrap();
        let (reason, evidence) = chrono_judge_ci::inspect_collection(
            Ok(raw),
            "manifest.json",
            "check.json",
            &Default::default(),
            &["build".into()],
            |_| panic!("wrong schema must not open any report"),
        )
        .unwrap_err();
        assert_eq!(reason, "unsupported collection manifest");
        assert!(evidence["rejected_report"].is_null());
        assert_eq!(evidence["unverified_units"], json!(["build"]));
    }

    #[test]
    fn incomplete_manifest_reports_missing_units_before_any_report_is_used() {
        let mut visited = vec![];
        let (_, evidence) =
            collect_reports(Some(vec![collection_entry("test")]), None, &mut visited).unwrap_err();
        assert_eq!(evidence["missing_units"], serde_json::json!(["build"]));
        assert!(visited.is_empty());
        let (_, absent) = collect_reports(None, None, &mut visited).unwrap_err();
        assert!(absent["manifest_sha256"].is_null());
        assert_eq!(
            absent["unverified_units"],
            serde_json::json!(["build", "test"])
        );
        assert!(visited.is_empty());
    }

    #[test]
    fn duplicate_and_conflicting_deliveries_never_add_coverage() {
        let original = collection_entry("build");
        for altered in [false, true] {
            let mut duplicate = original.clone();
            if altered {
                duplicate["sha256"] = serde_json::json!("d".repeat(64));
            }
            for reverse in [false, true] {
                let mut rows = vec![
                    original.clone(),
                    collection_entry("test"),
                    duplicate.clone(),
                ];
                if reverse {
                    rows.reverse();
                }
                let mut visited = vec![];
                let (cause, evidence) =
                    collect_reports(Some(rows), None, &mut visited).unwrap_err();
                assert_eq!(cause, "duplicate unit in CI unit report: build");
                assert!(visited.is_empty());
                assert_eq!(evidence["rejected_report"]["unit"], "build");
                assert_eq!(evidence["reports"], serde_json::json!([]));
            }
        }
    }

    #[test]
    fn completing_the_same_batch_in_either_order_keeps_a_late_failure() {
        for (first, last) in [("build", "test"), ("test", "build")] {
            let mut visited = vec![];
            let partial = vec![collection_entry(first)];
            let (_, waiting) = collect_reports(Some(partial), None, &mut visited).unwrap_err();
            assert_eq!(waiting["missing_units"], serde_json::json!([last]));
            assert!(visited.is_empty());

            let rows = vec![collection_entry(first), collection_entry(last)];
            let (failure, evidence) =
                collect_reports(Some(rows.clone()), Some("test"), &mut visited).unwrap_err();
            assert_eq!(failure, "candidate differs");
            assert_eq!(evidence["rejected_report"]["unit"], "test");
            if first == "test" {
                assert_eq!(visited, ["test"]);
                assert_eq!(evidence["reports"], serde_json::json!([]));
                assert_eq!(
                    evidence["unverified_units"],
                    serde_json::json!(["build", "test"])
                );
            } else {
                assert_eq!(visited, ["build", "test"]);
                assert_eq!(evidence["unverified_units"], serde_json::json!(["test"]));
            }

            let mut complete = Vec::new();
            let good = collect_reports(Some(rows), None, &mut complete).unwrap();
            assert_eq!(complete, [first, last]);
            assert_eq!(good[0]["unit"], first);
            assert_eq!(good[1]["unit"], last);
            let mut accepted: Vec<_> = good.iter().map(|x| x["unit"].as_str().unwrap()).collect();
            accepted.sort_unstable();
            assert_eq!(accepted, ["build", "test"]);
        }
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn response_transfer_counts_the_terminal_lf_and_keeps_the_independent_reader_bound() {
    use chrono_judge_ci::originals::response_file;
    let offer = Some("chrono-ci-response/v1");
    let cap = 64 * 1024 * 1024;
    assert_eq!(response_file(offer, Some(768), 768), Ok(false));
    assert_eq!(response_file(offer, Some(768), 769), Ok(true));
    assert_eq!(response_file(offer, Some(cap), cap - 1), Ok(false));
    assert_eq!(response_file(offer, Some(cap), cap), Ok(true));
    assert!(response_file(offer, Some(cap), cap + 1).is_err());
    assert!(response_file(offer, Some(cap + 1), cap).is_err());
    assert!(response_file(offer, Some(0), 1).is_err());
    assert!(response_file(offer, Some(cap + 1), cap + 1).is_err());
    assert!(response_file(offer, None, 769).is_err());
    assert_eq!(response_file(None, Some(768), 769), Ok(false));
    assert_eq!(response_file(None, Some(cap + 1), cap), Ok(false));
    assert_eq!(response_file(Some("other"), Some(768), 769), Ok(false));
}

#[test]
fn large_git_observations_keep_the_original_failed_verdict() {
    use chrono_judge_ci::{
        Response,
        originals::{Original, encode_response},
        wire::Request,
    };
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    let sha256_hex = |bytes: &[u8]| -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    };
    let facts = json!({"processes":[{"stdout_zlib_hex":"abcdef".repeat(2000)}]});
    let response = json!({
        "protocol":"chrono-ci-judge/v1","request_id":"run","status":"failed",
        "results":[{"id":"coverage","status":"failed","cause":"absent source","exit_code":null}],
        "evidence":{"candidate":"candidate","git_facts":facts}
    });
    let directory = ".chrono-harness/state/collection/preparation/";
    let mut request: Request = serde_json::from_value(json!({
        "protocol":"chrono-ci-judge/v1","request_id":"run","host_root":"/host","config_path":"profile",
        "config_sha256":"profile-digest","base":"previous","candidate":"candidate","initial":false,
        "observations":{"git_facts_directory":directory,"git_facts_output_limit_bytes":1024,
            "preparation":{"request":{"native_artifacts":{"directory":".chrono-harness/state/collection/"}}}}
    })).unwrap();
    let verdict = || serde_json::from_value::<Response>(response.clone()).unwrap();
    let bytes = encode_response(&request, verdict(), |_, dir, text| {
        assert_eq!(dir, directory);
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), facts);
        let sha256 = sha256_hex(text.as_bytes());
        Ok(Original {
            path: format!("{dir}git-facts-{sha256}.json"),
            sha256,
        })
    })
    .unwrap();
    assert!(bytes.len() <= 1024 && bytes.ends_with(b"\n"));
    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(wire["results"], response["results"]);
    assert_eq!(wire["status"], response["status"]);
    assert_eq!(wire["evidence"]["candidate"], "candidate");
    assert!(wire["evidence"].get("git_facts").is_none());
    let sha = sha256_hex(&serde_json::to_vec(&facts).unwrap());
    assert_eq!(
        wire["evidence"]["git_facts_original"],
        json!({"sha256":sha,"path":format!("{directory}git-facts-{sha}.json")})
    );
    use chrono_judge_ci::originals::git_facts_reference;
    let restored = git_facts_reference(&request.observations, &wire["evidence"])
        .unwrap()
        .unwrap();
    assert_eq!(restored.sha256, sha);
    assert_eq!(restored.path, format!("{directory}git-facts-{sha}.json"));
    let mut conflict = wire["evidence"].clone();
    conflict["git_facts"] = Value::Null;
    let invalid = "conflicting or invalid retained Git facts";
    assert_eq!(
        git_facts_reference(&Value::Null, &conflict).unwrap_err(),
        invalid
    );
    assert_eq!(
        git_facts_reference(&Value::Null, &wire["evidence"]).unwrap_err(),
        "missing retained Git facts directory"
    );
    let mut damaged = wire["evidence"].clone();
    damaged["git_facts_original"]["sha256"] = json!("broken");
    assert_eq!(
        git_facts_reference(&Value::Null, &damaged).unwrap_err(),
        invalid
    );
    damaged = wire["evidence"].clone();
    damaged["git_facts_original"]["path"] = json!("elsewhere");
    assert_eq!(
        git_facts_reference(&request.observations, &damaged).unwrap_err(),
        invalid
    );
    assert!(
        git_facts_reference(&Value::Null, &response["evidence"])
            .unwrap()
            .is_none()
    );
    let error =
        encode_response(&request, verdict(), |_, _, _| Err("write failed".into())).unwrap_err();
    assert_eq!(error, "write failed");
    let error = encode_response(&request, verdict(), |_, _, _| {
        Ok(Original {
            path: "other".into(),
            sha256: sha.clone(),
        })
    })
    .unwrap_err();
    assert!(error.contains("identity mismatch"));
    request.observations["git_facts_directory"] = json!(".chrono-harness/state/wrong/");
    assert!(encode_response(&request, verdict(), |_, _, _| panic!("wrong directory")).is_err());
    request.observations["git_facts_output_limit_bytes"] = json!(100000);
    let inline = encode_response(&request, verdict(), |_, _, _| panic!("fits")).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&inline).unwrap(), response);
    request.observations = json!({});
    assert_eq!(
        encode_response(&request, verdict(), |_, _, _| panic!("unprepared")).unwrap(),
        inline
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn prepared_directories_and_reader_limit_gate_the_original_write() {
    use chrono_judge_ci::originals::{git_facts_reference, retain_checked};
    use serde_json::json;
    let limit = 64 * 1024 * 1024;
    assert_eq!(retain_checked(limit, || Ok(13), |n| *n == 13), Ok(13));
    assert_eq!(
        retain_checked::<u8, _, _>(limit + 1, || panic!(), |_| panic!()).unwrap_err(),
        "Git facts exceed the retained original reader's 64 MiB bound"
    );
    assert_eq!(
        retain_checked::<u8, _, _>(limit, || Err("store".into()), |_| panic!()).unwrap_err(),
        "store"
    );
    let hash = "a".repeat(64);
    let dir = ".chrono-harness/state/preparation/";
    let evidence =
        json!({"git_facts_original":{"path":format!("{dir}git-facts-{hash}.json"),"sha256":hash}});
    let mut observed = json!({"git_facts_directory":dir});
    assert_eq!(
        git_facts_reference(&observed, &evidence).unwrap_err(),
        "retained Git facts require a prepared request"
    );
    for request in [json!({}), json!({"native_artifacts":null})] {
        observed["preparation"] = json!({"request":request});
        assert!(git_facts_reference(&observed, &evidence).unwrap().is_some());
    }
    for native in [
        json!({}),
        json!({"directory":""}),
        json!({"directory":"no-suffix"}),
    ] {
        observed["preparation"]["request"]["native_artifacts"] = native;
        assert_eq!(
            git_facts_reference(&observed, &evidence).unwrap_err(),
            "invalid native artifact directory"
        );
    }
}

#[cfg(verus_keep_ghost)]
#[path = "requirements.rs"]
mod native_requirements;

#[cfg(verus_keep_ghost)]
#[path = "support/receipt_host.rs"]
mod receipt_host;

#[cfg(verus_keep_ghost)]
#[path = "product_contracts.rs"]
mod product_contracts;

#[cfg(verus_keep_ghost)]
#[path = "impact_query.rs"]
mod impact_query;

#[cfg(verus_keep_ghost)]
#[path = "trace_source.rs"]
mod diagnostic_events;

verus! {

#[cfg_attr(not(verus_keep_ghost), test)]
fn changed_scoped_unit_assignments_select_the_affected_tests() {
    use policy::unit_protocol::assignment_affected;
    expect(assignment_affected(false, true, true));
    expect(assignment_affected(true, false, true));
    expect(!assignment_affected(true, true, true));
    expect(assignment_affected(true, true, false));
    expect(!assignment_affected(false, false, false));
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn scoped_requests_and_original_git_rows_follow_host_inputs() {
    use policy::original_sizes::needs_original;
    expect(!needs_original(7,8));
    expect(needs_original(8,8));
    expect(needs_original(u64::MAX,u64::MAX));
    use policy::judge_request::inherited_key_allowed;
    let name = [80u8,65u8,84u8,72u8];
    expect(inherited_key_allowed(&name,false,false));
    expect(!inherited_key_allowed(&name,true,false));
    expect(!inherited_key_allowed(&name,false,true));
    expect(!inherited_key_allowed(&[],false,false));
    expect(!inherited_key_allowed(&[65u8,61u8],false,false));
    expect(!inherited_key_allowed(&[0u8,66u8],false,false));

    use policy::{judge_request::valid_oid_bytes,request_wire::{request_header,Scope},git_rows::external_rows,trace_metadata::publish_metadata};
    let invalid = [65u8];
    expect(!valid_oid_bytes(&invalid));
    let scope = Some(Scope::Collect { manifest:"reports".to_string() });
    proof { reveal_strlit("id"); reveal_strlit(""); reveal_strlit("chrono-ci-judge/v1"); reveal_strlit("chrono-ci-judge/v2");
        assert("id"@.len() != ""@.len());
        assert("chrono-ci-judge/v1"@[17] != "chrono-ci-judge/v2"@[17]);
    }
    expect(request_header(&scope,"chrono-ci-judge/v2","id"));
    expect(!request_header(&None,"chrono-ci-judge/v2","id"));
    expect(!request_header(&scope,"chrono-ci-judge/v2",""));
    expect(matches!(external_rows(Some(91u8),true,Some(3usize)),Ok((3,91))));
    expect(external_rows(Some(91u8),true,None).is_err());
    expect(external_rows(None::<u8>,false,None).is_err());
    expect(publish_metadata(true,|| {}));
    expect(!publish_metadata(false,|| {}));
}


#[cfg_attr(not(verus_keep_ghost), test)]
fn scoped_endpoints_and_original_preparation_keep_their_coordinates() {
    use policy::registration_reply::{collection_scope, endpoints_match};
    use policy::request_wire::{Scope, adopted_base_matches, initial_parent_allowed, scope_matches, scoped_base};
    proof {
        reveal_strlit("example");
        reveal_strlit("harness");
        reveal_strlit("before");
        reveal_strlit("after");
        reveal_strlit("collect");
        assert("before"@.len() != "after"@.len());
        assert("example"@.len() != "collect"@.len() || "example"@[0] != "collect"@[0]);
        assert("example"@[0] != "harness"@[0]);
    }
    use policy::verified_text::equal_text;
    match scoped_base(true, Some("before")) {
        Err(error) => expect(equal_text(error, "initial cannot have base")),
        Ok(_) => expect(false),
    }
    match scoped_base(false, None) {
        Err(error) => expect(equal_text(error, "base required")),
        Ok(_) => expect(false),
    }
    expect(matches!(scoped_base(true, None), Ok(None)));
    match scoped_base(false, Some("before")) {
        Ok(Some(base)) => expect(equal_text(base, "before")),
        _ => expect(false),
    }
    expect(initial_parent_allowed(&[]));
    expect(!initial_parent_allowed(&["before".to_string()]));
    expect(adopted_base_matches(Some("before"), "before"));
    expect(!adopted_base_matches(Some("after"), "before"));
    expect(!adopted_base_matches(None, "before"));
    use policy::request_wire::first_registration;
    expect(first_registration(false, false, Some("before"), "before"));
    expect(!first_registration(false, false, None, "before"));
    expect(!first_registration(false, false, Some("after"), "before"));
    expect(!first_registration(true, false, Some("before"), "before"));
    expect(!first_registration(false, true, Some("before"), "before"));
    expect(!first_registration(true, true, Some("before"), "before"));
    expect(collection_scope(Some("collect")));
    expect(!collection_scope(Some("example")));
    expect(!collection_scope(None));
    expect(endpoints_match(("before", "after"), ("before", "after")));
    expect(!endpoints_match(("before", "after"), ("after", "before")));

    let unit = Some(Scope::Unit { unit: "example".to_string() });
    let other = Some(Scope::Unit { unit: "harness".to_string() });
    let collect = Some(Scope::Collect { manifest: "example".to_string() });
    let different_manifest = Some(Scope::Collect { manifest: "harness".to_string() });
    expect(scope_matches(&unit, &unit));
    expect(!scope_matches(&unit, &other));
    expect(!scope_matches(&unit, &collect));
    expect(scope_matches(&collect, &collect));
    expect(!scope_matches(&collect, &different_manifest));
    expect(!scope_matches(&None, &unit));
    expect(scope_matches(&None, &None));
}


#[cfg_attr(not(verus_keep_ghost), test)]
fn full_collection_runner_binding_preserves_the_first_failure_and_recovery() {
    use policy::{registration_reply::collection_runner_binding, verified_text::equal_text};
    proof {
        reveal_strlit("digest");
        reveal_strlit("other");
        assert("digest"@.len() != "other"@.len());
    }
    let unreadable = || -> (result: Result<String, String>)
        ensures match result { Err(original) => original@ == "read failed"@, Ok(_) => false }
        { Err("read failed".to_string()) };
    expect(matches!(collection_runner_binding(false, "digest", unreadable), Ok(false)));
    match collection_runner_binding(true, "digest", unreadable) {
        Err(original) => expect(equal_text(original.as_str(), "read failed")),
        Ok(_) => expect(false),
    }

    let changed = || -> (result: Result<String, String>)
        ensures match result { Ok(sha256) => sha256@ == "other"@, Err(_) => false }
        { Ok("other".to_string()) };
    expect(matches!(collection_runner_binding(true, "digest", changed), Ok(false)));

    let restored = || -> (result: Result<String, String>)
        ensures match result { Ok(sha256) => sha256@ == "digest"@, Err(_) => false }
        { Ok("digest".to_string()) };
    expect(matches!(collection_runner_binding(true, "digest", restored), Ok(true)));
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn collection_limits_include_the_wire_newline_and_reject_collisions() {
    use policy::original_sizes::{compact_candidate, retain_observation, saved_identity};
    use policy::unit_protocol::{unit_assignment, unit_schema, valid_limit};
    expect(!retain_observation(63, 64, true));
    expect(retain_observation(64, 64, true));
    expect(!retain_observation(65, 64, false));
    expect(!compact_candidate(1023, None));
    expect(!compact_candidate(1024, Some(1024)));
    expect(compact_candidate(1024, Some(1023)));
    expect(!saved_identity("a", "a", "dir/x", "dir/y"));
    expect(!saved_identity("a", "b", "dir/x", "dir/x"));
    expect(valid_limit(1, 2) && !valid_limit(0, 2) && !valid_limit(2, 2));
    expect(unit_schema("chrono-ci-check/v2", true, false, false, false).is_err());
    expect(unit_schema("chrono-ci-check/v3", true, true, true, false).is_err());
    expect(unit_assignment(true, true, 1));
    expect(!unit_assignment(true, false, 1));
    expect(!unit_assignment(true, true, 0));
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn project_replies_require_the_planned_test_and_operation_identities() {
    use policy::reply_validation::{plan_selected, receipt_bound};
    expect(!plan_selected("p", "p", true, false));
    expect(!plan_selected("p", "q", true, true));
    expect(plan_selected("p", "p", true, true));
    expect(receipt_bound(Some(true), "op", "p", Some(("op", "p"))));
    expect(!receipt_bound(None, "op", "p", Some(("op", "p"))));
    expect(!receipt_bound(Some(false), "op", "p", Some(("other", "p"))));
    expect(!receipt_bound(Some(true), "op", "p", Some(("op", "q"))));
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn edge_and_link_admission_keep_error_precedence() {
    use policy::judge_request::{EdgeAction, LinkAction, edge_action, link_action, operation_bounds};
    expect(matches!(edge_action("judge-trigger", true, false, false, false, false), EdgeAction::Trigger));
    expect(matches!(edge_action("judge-trigger", false, true, true, true, true), EdgeAction::WrongJudge));
    expect(matches!(edge_action("test-execution", false, true, true, false, false), EdgeAction::Unresolved));
    expect(matches!(edge_action("test-execution", false, true, true, true, false), EdgeAction::Unbound));
    expect(matches!(edge_action("test-execution", false, true, true, true, true), EdgeAction::Insert));
    expect(matches!(edge_action("compile", false, true, true, true, true), EdgeAction::WrongTest));
    expect(matches!(link_action("120000", Some(true)), LinkAction::Read));
    expect(matches!(link_action("120000", Some(false)), LinkAction::Missing));
    expect(matches!(link_action("100644", Some(true)), LinkAction::WrongMode));
    expect(!operation_bounds(0, 1));
    expect(operation_bounds(1, 67108864));
    expect(!operation_bounds(1, 67108865));
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn only_ready_runs_the_session_and_migration_cannot_repeat() {
    use policy::diagnostic_status::{Reply, Setup, setup};
    use policy::registration_reply::{Outcome, final_projection};
    expect(matches!(setup::<u8,u8>(Ok(Reply::Ready)), Setup::Ready));
    expect(matches!(setup::<u8,u8>(Ok(Reply::Accepted)), Setup::Protocol(None)));
    expect(matches!(setup::<u8,u8>(Ok(Reply::Finished(Vec::new()))), Setup::Protocol(None)));
    expect(matches!(setup::<u8,u8>(Err(7)), Setup::Protocol(Some(7))));
    expect(matches!(final_projection::<u8>(Outcome::Ready(5)), Ok(5)));
    expect(final_projection::<u8>(Outcome::Needed(Vec::new())).is_err());
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn blocked_collection_does_not_start_and_unit_selection_is_preserved() {
    use policy::request_wire::{Evaluation, Scope, evaluation};
    let collect = Some(Scope::Collect { manifest: "manifest".to_string() });
    expect(matches!(evaluation(&collect, 1), Evaluation::Reject));
    expect(matches!(evaluation(&collect, 0), Evaluation::Collect(path) if path == "manifest"));
    let unit = Some(Scope::Unit { unit: "chosen".to_string() });
    expect(matches!(evaluation(&unit, 1), Evaluation::Execute { unit: Some(id), prepare: false } if id == "chosen"));
    expect(matches!(evaluation(&None, 0), Evaluation::Execute { unit: None, prepare: true }));
    expect(matches!(evaluation(&None, 2), Evaluation::Execute { unit: None, prepare: false }));
    let mut rows = Vec::new();
    expect(policy::diagnostic_status(&mut rows, 0).is_none());
    expect(matches!(policy::diagnostic_status(&mut rows, 1), Some(Status::Failed)));
    expect(rows.len() == 1);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn execution_publication_and_bound_changes() {
    use policy::judge_request::{Publication, publication, plan_change};
    expect(matches!(publication::<u8>(None, true), Publication::Absent));
    expect(matches!(publication(Some(3u8), true), Publication::Original(3)));
    expect(matches!(publication(Some(3u8), false), Publication::Compact(3)));
    let timeout = plan_change(true, Some((1,2,3,3,true)));
    expect(timeout[0].is_none() && timeout[1].is_some() && timeout[2].is_none() && timeout[3].is_none());
    let output = plan_change(true, Some((1,1,3,4,true)));
    expect(output[0].is_none() && output[1].is_none() && output[2].is_some() && output[3].is_none());
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn absent_receipts_do_not_require_compact_storage() {
    use policy::judge_request::compact_receipts;
    assert!(!compact_receipts(false, || false));
    assert!(compact_receipts(false, || true));
    assert!(!compact_receipts(true, || panic!("retained results do not need compact storage")));
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn endpoint_and_failure_precedence() {
    use policy::{diagnostic_status::diagnostic_exit, git_terminal::endpoint_name,
        judge_request::failed_replacement, route_reply::adoption_allowed};
    expect(endpoint_name("b", "a", None).is_none());
    expect(matches!(endpoint_name("a", "a", Some("a")), Some(name) if name == "candidate"));
    expect(matches!(endpoint_name("b", "a", Some("b")), Some(name) if name == "base"));
    expect(adoption_allowed(false, true));
    expect(!adoption_allowed(true, true));
    expect(!adoption_allowed(false, false));
    expect(!failed_replacement(false, None));
    expect(!failed_replacement(true, Some("passed")));
    expect(failed_replacement(true, None));
    expect(failed_replacement(true, Some("failed")));
    expect(diagnostic_exit(0) == 0 && diagnostic_exit(1) == 2);
}

#[cfg(verus_keep_ghost)]
fn collection_validation_requires_the_bound_request(id:u8, error:String, reply:Result<(),String>) {
    use policy::registration_reply::validate_collection_request;
    let mismatch = validate_collection_request(Ok(false),&id,
        |_:&u8| -> Result<(),String> requires false { Ok(()) });
    assert(mismatch matches Err(e) && e@ == "E_EXECUTABLE_BINDING: registered collection runner differs"@);
    let unavailable = validate_collection_request(Err(error.clone()),&id,
        |_:&u8| -> Result<(),String> requires false { Ok(()) });
    assert(unavailable == Err::<(),String>(error));
    let accepted = validate_collection_request(Ok(true),&id,
        |request:&u8| -> (r:Result<(),String>) requires *request == id, ensures r == reply, { reply });
    assert(accepted == reply);
}

#[cfg(verus_keep_ghost)]
fn git_collection_closes_the_same_reader_even_on_decode_error(
    id:u8, decoded:Result<u8,u8>, status:Result<(),u8>,
) {
    use policy::{retained_session::session_outcomes,git_terminal::closed_observation};
    let collect = |reader:&u8| -> (r:Result<u8,u8>)
        requires *reader == id,
        ensures r == decoded,
    { decoded };
    let close = |reader:u8| -> (r:Result<(),u8>)
        requires reader == id,
        ensures r == status,
    { status };
    let (work,closed) = session_outcomes(id,collect,close);
    let reply = closed_observation(work,closed);
    assert(work == decoded && closed == status);
    assert(reply == match status { Err(e) => Err(e), Ok(()) => decoded });
}

#[cfg(verus_keep_ghost)]
fn independent_read_and_exit_keep_both_failures(id:u8, reply:Result<u8,u8>, waited:Result<(bool,u8),u8>) {
    use policy::{retained_session::{use_and_close,CloseFailure}, session_result::session_exit};
    let reason = |status:u8| -> (e:u8)
        requires waited == Ok((false,status)),
        ensures e == status,
    { status };
    let end = session_exit(waited,reason);
    assert(end == match waited { Err(e) => Err(e), Ok((false,s)) => Err(s), Ok((true,_)) => Ok(()) });
    let read = |handle:&u8| -> (r:Result<u8,u8>)
        requires *handle == id,
        ensures r == reply,
    { reply };
    let close = |handle:u8| -> (r:Result<(),u8>)
        requires handle == id,
        ensures r == end,
    { end };
    let result = use_and_close(id,read,close);
    assert(result == match (reply,end) {
        (Ok(v),Ok(())) => Ok(v),
        (Err(first),Err(last)) => Err(CloseFailure::Both(first,last)),
        (Err(e),Ok(())) | (Ok(_),Err(e)) => Err(CloseFailure::Single(e)),
    });
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn session_frames_and_terminal_failures_stay_bound() {
    use policy::{diagnostic_status::terminal_matches, git_terminal::terminal_error, original_ack::admitted_bytes,
        retained_session::{close_result,CloseFailure}, session_frame::complete_line, session_result::finish_reply};
    expect(!complete_line(&[123u8,125u8]));
    expect(complete_line(&[123u8,125u8,10u8]));
    expect(!complete_line(&[]));
    expect(terminal_matches(Some(2),Some(2),0));
    expect(!terminal_matches(None,None,0));
    expect(!terminal_matches(Some(0),Some(0),1));
    expect(terminal_error(true,true,true).is_some());
    expect(terminal_error(false,true,true).is_some());
    expect(matches!(admitted_bytes(Ok::<u8,u8>(9),Ok(false)), Err(None)));
    expect(matches!(admitted_bytes(Err::<u8,u8>(1),Err(3)), Err(Some(3u8))));
    expect(matches!(admitted_bytes(Ok::<u8,u8>(9),Ok(true)), Ok(9u8)));
    expect(matches!(finish_reply(Err::<u8,u8>(1),Err(2)), Err(1u8)));
    expect(matches!(finish_reply(Ok::<u8,u8>(1),Err(2)), Err(2u8)));
    match close_result::<u8,u8>(Err(1),Err(2)) {
        Err(CloseFailure::Both(a,b)) => expect(a==1 && b==2),
        _ => expect(false),
    }
}


fn original_coordinates_and_receipt_counts(id: &str, base: &str, head: &str, count: usize) {
    use policy::registration_reply::projection_matches;
    use policy::route_reply::receipt_header;
    expect(projection_matches((id, base, head), (id, base, head)));
    let swapped = projection_matches((id, base, head), (id, head, base));
    let equal = policy::verified_text::equal_text(base, head);
    expect(swapped == equal);
    expect(receipt_header(id, id, count, count));
    if count < usize::MAX {
        expect(!receipt_header(id, id, count, count + 1));
    }
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn collected_reports_bind_original_endpoints_and_operation_counts() {
    original_coordinates_and_receipt_counts("request", "before", "after", 0);
    original_coordinates_and_receipt_counts("request", "same", "same", usize::MAX);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn route_plan_replies_bind_selection_scope_and_identity() {
    use policy::route_reply::{ReplyMismatch, plan_identity, prepared_plan, selected_plans};
    expect(selected_plans(true, true).is_ok());
    expect(matches!(selected_plans(false, true), Err(ReplyMismatch::Selection)));
    expect(matches!(selected_plans(true, false), Err(ReplyMismatch::Selection)));
    expect(prepared_plan(true, true, true).is_ok());
    expect(matches!(prepared_plan(false, true, true), Err(ReplyMismatch::PreparedPlan)));
    expect(matches!(prepared_plan(true, false, true), Err(ReplyMismatch::PreparedPlan)));
    expect(matches!(prepared_plan(true, true, false), Err(ReplyMismatch::PreparedPlan)));

    proof {
        reveal_strlit("a");
        reveal_strlit("b");
        assert("a"@[0] != "b"@[0]);
    }
    expect(plan_identity("a", "a").is_ok());
    expect(matches!(plan_identity("a", "b"), Err(ReplyMismatch::PlanIdentity)));
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn full_route_reply_keeps_required_unit_order_and_presence() {
    use policy::route_reply::{ReplyMismatch, required_units};
    let mut declared = Vec::new();
    declared.push("a".to_string());
    declared.push("b".to_string());
    let mut reversed = Vec::new();
    reversed.push("b".to_string());
    reversed.push("a".to_string());
    let declared = Some(declared);
    let reversed = Some(reversed);
    proof {
        reveal_strlit("a");
        reveal_strlit("b");
        assert("a"@[0] != "b"@[0]);
        assert(!((declared.unwrap()@[0])@ == (reversed.unwrap()@[0])@));
    }
    expect(required_units(&declared, &declared).is_ok());
    expect(matches!(required_units(&declared, &reversed), Err(ReplyMismatch::RequiredUnits)));
    expect(matches!(required_units(&None, &Some(Vec::new())), Err(ReplyMismatch::RequiredUnits)));
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn same_count_receipt_reply_must_include_every_planned_key() {
    use policy::route_reply::{ReplyMismatch, receipt_operations};
    let planned = [1u8, 2u8];
    let valid = receipt_operations("a", "a", &planned, 2, |key: &u8| -> (found: bool)
        ensures found == (*key == 1 || *key == 2)
        { *key == 1 || *key == 2 });
    let wrong_keys = |key: &u8| -> (found: bool)
        ensures found == (*key == 1 || *key == 3)
        { *key == 1 || *key == 3 };
    let substituted = receipt_operations("a", "a", &planned, 2, wrong_keys);
    proof {
        if let Err(ReplyMismatch::ReceiptOperations) = valid {
            let i = choose|i: int| 0 <= i < 2 && #[trigger] planned@[i] != 1u8 && planned@[i] != 2u8;
            assert(i == 0 || i == 1);
        }
        if substituted.is_ok() {
            assert(planned@[1] == 2u8);
            assert(wrong_keys.ensures((&planned@[1],), true));
        }
    }
    expect(valid.is_ok());
    expect(matches!(substituted, Err(ReplyMismatch::ReceiptOperations)));
}


#[cfg(verus_keep_ghost)]
fn original_tool_streams(exit: i32, out: Vec<u8>, err: Vec<u8>) {
    use policy::pairs::{PairFailure, pair_response};
    let ghost want = if exit != 0 { Err(PairFailure::Child(err)) }
        else if out.len() == 0 { Ok(()) } else { Err(PairFailure::UnexpectedOutput) };
    let checked = pair_response(exit, out, err);
    assert(checked == want);
}


#[cfg(verus_keep_ghost)]
fn unit_environment_only_accepts_the_declared_form(label: &str, prepared: bool) {
    use policy::unit_admission::identity_environment;
    let observed = identity_environment(Some(label), prepared);
    let literal = identity_environment(None, prepared);
    assert(literal == Some(false));
    assert(observed == if label@ == "sha256"@ && !prepared { Some(true) } else { None });
}

#[cfg(verus_keep_ghost)]
fn collection_protocol_and_row_identity(unit: String, manifest: String, row: &CheckResult) {
    use policy::unit_protocol::selected_protocol;
    use policy::unit_admission::{response_header, row_error};
    let unit_version = selected_protocol(&Some(unit), "chrono-ci-judge/v1");
    let collect_version = selected_protocol(&Some(manifest), "chrono-ci-judge/v1");
    let unscoped = selected_protocol(&None::<String>, "chrono-ci-judge/v1");
    let name = row.id.as_str();
    let valid = response_header(unit_version, name, name, 1, true);
    let wrong = response_header(unscoped, name, name, 1, true);
    let empty = response_header(collect_version, name, name, 0, true);
    let missing = response_header(collect_version, name, name, 1, false);
    proof {
        reveal_strlit("chrono-ci-judge/v1"); reveal_strlit("chrono-ci-judge/v2");
        assert("chrono-ci-judge/v1"@[17] != "chrono-ci-judge/v2"@[17]);
    }
    assert(valid && !wrong && !empty && !missing);
    let duplicate = row_error(row, false);
    assert(duplicate == Some("invalid/duplicate judge result"));
    let result = row_error(row, true);
    assert(row.id@ != ""@ && row.cause@ != ""@ ==> result.is_some() == match row.status {
            Status::Passed => match row.exit_code { Some(value) => value != 0, None => false },
            Status::Failed => row.exit_code == Some(0i32),
            Status::NotRequired => row.exit_code.is_some(),
            Status::Blocked => false,
        });
}


#[cfg(verus_keep_ghost)]
fn exit_status_survives_diagnostic_delivery(code: u8, sink_accepts: bool) {
    let selected = policy::cli::finish(Ok::<u8, u8>(code), |_error: u8| false);
    let rejected = policy::cli::finish(Err::<u8, u8>(17), |error: u8| error == 17 && sink_accepts);
    assert(selected == code && rejected == 2);
}

#[cfg(verus_keep_ghost)]
fn logger_cannot_replace_the_judgment_or_earlier_transport_error(code:u8, actual:Option<i32>) {
    use policy::diagnostic_status::logged_exit;
    let mismatch = |expected:u8| -> (e:u8)
        requires expected == code,
        ensures e == code,
    { expected };
    let completed = logged_exit(Ok(code),actual,mismatch);
    assert(completed == if actual == Some(code as i32) { Ok(code) } else { Err(code) });
    let failed = logged_exit(Err(42u8),actual,mismatch);
    assert(failed == Err(42u8));
}

#[cfg(verus_keep_ghost)]
fn version_never_reads_and_query_keeps_the_sentinel(detailed:bool) {
    use policy::cli::{run_command,Command};
    let display = |_:u8,cmd:Command| -> (reply:Result<(),String>)
        requires cmd is Version,
        ensures reply == Ok(()),
    { Ok(()) };
    let read = |_:u8,cmd:Command,bound:u64| -> (out:(&'static str,Result<u8,String>))
        requires cmd == Command::Requirements(detailed), bound == 1048577,
        ensures out.1 == Ok(7u8),
    { ("query",Ok(7)) };
    let version = run_command(Command::Version,0u8,display,read);
    assert(version.1 == Ok(0));
    let result = run_command(Command::Requirements(detailed),1u8,display,read);
    assert(result.1 == Ok(7));
}


#[cfg(verus_keep_ghost)]
fn exact_timeout_edges() {
    let before = policy::timeout_bounds::decimal_timeout(9007199254740991);
    let boundary = policy::timeout_bounds::decimal_timeout(9007199254740992);
    let next = policy::timeout_bounds::decimal_timeout(9007199254740993);
    let last = policy::timeout_bounds::decimal_timeout(u64::MAX);
    assert(!before && boundary && next && last);
}

/// The last representable byte succeeds; counting one more must fail.
fn observed_file_length_boundaries(previous: u64) {
    let remaining = u64::MAX - previous;
    expect(policy::file_counts::stream_byte_count(previous, remaining) == Some(u64::MAX));
    expect(policy::file_counts::stream_byte_count(previous, 0) == Some(previous));
    if remaining < u64::MAX {
        expect(policy::file_counts::stream_byte_count(previous, remaining + 1).is_none());
    }
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn text_comparison_preserves_exact_utf8_contents() {
    use policy::verified_text::equal_text;
    proof {
        reveal_strlit(""); reveal_strlit("编"); reveal_strlit("编译"); reveal_strlit("编码");
        assert(""@.len() != "编"@.len());
        assert("编译"@.len() != "编"@.len());
        assert("编译"@[1] != "编码"@[1]);
    }
    expect(equal_text("", ""));
    expect(equal_text("编译", "编译"));
    expect(!equal_text("", "编"));
    expect(!equal_text("编译", "编"));
    expect(!equal_text("编译", "编码"));
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn native_source_stdout_requires_the_registered_runner_and_evidence_kind() {
    use policy::output_contracts::native_original;
    proof {
        reveal_strlit("chrono-harness"); reveal_strlit("other"); reveal_strlit("lean-check");
        reveal_strlit("python-unittest");
        reveal_strlit("python-case"); reveal_strlit("lake-config"); reveal_strlit("lean-import");
        assert("python-case"@.len() != "lean-check"@.len());
        assert("python-case"@.len() != "python-unittest"@.len());
        assert("lean-import"@.len() != "lake-config"@.len() || "lean-import"@[1] != "lake-config"@[1]);
        assert("lean-import"@ != "lake-config"@ && "lean-import"@[0] != "python-case"@[0]);
        assert("other"@.len() != "chrono-harness"@.len());
        assert("other"@.len() != "python-unittest"@.len());
        assert("other"@.len() != "lean-check"@.len());
    }
    let mut args = vec!["native-source-v1".to_string(),"lean-check".to_string(),
        "Source.lean".to_string(),"known.json".to_string()];
    expect(native_original("chrono-harness",&args));
    expect(!native_original("other",&args));
    args.set(1,"python-unittest".to_string());
    expect(native_original("chrono-harness",&args));
    args.set(1,"other".to_string());
    expect(!native_original("chrono-harness",&args));
    args.set(1,"python-case".to_string());
    expect(!native_original("chrono-harness",&args));
    args.push("Smoke.test_read".to_string());
    expect(native_original("chrono-harness",&args));
    args.set(1,"lake-config".to_string());
    expect(native_original("chrono-harness",&args));
    args.set(1,"lean-import".to_string());
    expect(!native_original("chrono-harness",&args));
    args.push("Consumer".to_string());
    expect(native_original("chrono-harness",&args));
    expect(!native_original("other",&args));
    args.pop();
    args.pop();
    args.pop();
    expect(!native_original("chrono-harness",&args));
}

/// Independently answer one query by reading the submitted methods from the end.
fn compare_compiler_output<C>(methods: &[policy::output_contracts::BindingMethod<C>], query: &str) {
    use policy::output_contracts::compiler_outputs;
    let prepared = compiler_outputs::<C,u8>(Ok(()), methods);
    let names = match prepared { Ok(names) => names, Err(_) => { expect(false); return; } };
    let required = names.contains(query);
    let mut end = methods.len();
    while end > 0
        invariant end <= methods.len(),
            required == (exists|j: int| 0 <= j < methods.len()
                && methods@[j].operation@ == query@ && methods@[j].output_contract.is_some()),
            forall|j: int| end <= j < methods.len()
                ==> methods@[j].operation@ != query@ || methods@[j].output_contract.is_none(),
        decreases end,
    {
        end -= 1;
        let row = &methods[end];
        if policy::verified_text::equal_text(row.operation, query) {
            if let Some(_) = &row.output_contract {
                assert(methods@[end as int].operation@ == query@);
                expect(required);
                return;
            }
        }
    }
    expect(!required);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn compiler_queries_read_any_matching_contract_after_successful_preparation() {
    use policy::output_contracts::{BindingMethod, compiler_outputs};
    let empty: [BindingMethod<(u8, u8)>; 0] = [];
    compare_compiler_output(&empty, "unknown");
    let contracts = [(1u8, 2u8), (2u8, 3u8)];
    let argv: [String; 0] = [];
    let rows = [
        BindingMethod { operation: "ordinary", argv: &argv, output_contract: None, output_limit_bytes: 32 },
        BindingMethod { operation: "proof", argv: &argv, output_contract: None, output_limit_bytes: 32 },
        BindingMethod { operation: "proof", argv: &argv, output_contract: Some(&contracts[0]), output_limit_bytes: 64 },
        BindingMethod { operation: "proof", argv: &argv, output_contract: None, output_limit_bytes: 32 },
        BindingMethod { operation: "编译", argv: &argv, output_contract: Some(&contracts[1]), output_limit_bytes: 64 },
    ];
    let failed = compiler_outputs(Err(43u8), &rows);
    expect(matches!(failed, Err(43)));
    compare_compiler_output(&rows, "proof");
    compare_compiler_output(&rows, "ordinary");
    compare_compiler_output(&rows, "编译");
    compare_compiler_output(&rows, "unknown");
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn retained_global_execution_reports_require_an_unscoped_opt_in() {
    use policy::reply_validation::retained_global;
    expect(retained_global(true, false));
    expect(!retained_global(false, false));
    expect(!retained_global(true, true));
    expect(!retained_global(false, true));
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn required_results_take_precedence_only_in_a_bound_execution_reply() {
    use policy::reply_validation::{needs_receipt, reply_gap, ReplyGap};
    proof { reveal_strlit("blocked"); reveal_strlit("passed");
        assert("blocked"@.len() != "passed"@.len()); }
    expect(needs_receipt("passed", false));
    expect(!needs_receipt("passed", true));
    expect(!needs_receipt("blocked", false));
    for_proof_receipt("verify");
    expect(matches!(reply_gap(None, Some("build"), true, true), Some(ReplyGap::Operations(true))));
    expect(matches!(reply_gap(None, Some("build"), true, false), Some(ReplyGap::Receipt(_, false))));
    expect(matches!(reply_gap(None, None, true, false), Some(ReplyGap::Operations(false))));
    expect(matches!(reply_gap(None, None, false, false), None));
}

fn for_proof_receipt(operation: &str) {
    use policy::reply_validation::{reply_gap, ReplyGap};
    let gap = reply_gap(Some(operation), Some("build"), true, true);
    match gap {
        Some(ReplyGap::Receipt(name, proof_required)) => {
            expect(proof_required);
            expect(policy::verified_text::equal_text(name, operation));
        },
        _ => { expect(false); },
    }
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn observed_failure_preserves_the_first_unavailable_result() {
    use policy::{ObservedFailure, finish_observation};
    let wait = finish_observation::<u8, u8, u8>(Err(13), Err(21), Err(32), Err(45));
    expect(matches!(wait, Err(ObservedFailure::Transport(13))));
    let read = finish_observation::<u8, u8, u8>(Ok(false), Err(21), Err(32), Err(45));
    expect(matches!(read, Err(ObservedFailure::Transport(21))));
    let child = finish_observation::<u8, u8, u8>(Ok(false), Ok(82), Err(32), Err(45));
    expect(matches!(child, Err(ObservedFailure::Launcher(82))));
    let write = finish_observation::<u8, u8, u8>(Ok(true), Ok(82), Err(32), Err(45));
    expect(matches!(write, Err(ObservedFailure::Transport(32))));
    let frame = finish_observation::<u8, u8, u8>(Ok(true), Ok(82), Ok(()), Err(45));
    expect(matches!(frame, Err(ObservedFailure::Transport(45))));
    let record = finish_observation::<u8, u8, u8>(Ok(true), Ok(82), Ok(()), Ok(95));
    expect(matches!(record, Ok(95)));
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn observed_frames_separate_the_streams_and_enforce_each_limit() {
    use policy::ObservedFrame::{Stdout,Stderr,Terminal};
    expect(matches!(policy::observed_frame(79u8, 4, 1, 5, 5), Ok(Stdout(5))));
    expect(matches!(policy::observed_frame(69u8, 3, 5, 1, 5), Ok(Stderr(4))));
    expect(matches!(policy::observed_frame(79u8, 0, usize::MAX, 0, usize::MAX), Ok(Stdout(_))));
    expect(policy::observed_frame(79u8, 1, usize::MAX, 0, usize::MAX).is_err());
    expect(policy::observed_frame(69u8, 1, 0, 1, 1).is_err());
    expect(matches!(policy::observed_frame(84u8, 2097152, 0, 0, 0), Ok(Terminal(2097152))));
    expect(policy::observed_frame(84u8, 2097153, 0, 0, 0).is_err());
    expect(policy::observed_frame(0, 0, 0, 0, 0).is_err());
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn observed_terminal_binds_both_originals_launcher_child_and_program() {
    proof { reveal_strlit("x"); reveal_strlit(""); assert("x"@.len() != ""@.len()); }
    expect(policy::observed_stream_matches(0, 2, 2, 0, 0, "x", "x", "", ""));
    expect(!policy::observed_stream_matches(1, 2, 2, 0, 0, "x", "x", "", ""));
    expect(!policy::observed_stream_matches(0, 1, 2, 0, 0, "x", "x", "", ""));
    expect(!policy::observed_stream_matches(0, 2, 2, 1, 0, "x", "x", "", ""));
    expect(!policy::observed_stream_matches(0, 2, 2, 0, 0, "", "x", "", ""));
    expect(!policy::observed_stream_matches(0, 2, 2, 0, 0, "x", "x", "", "x"));
    expect(policy::observed_process_matches(Some(123), 123, Some(5), "x", "x"));
    expect(!policy::observed_process_matches(None, 123, Some(5), "x", "x"));
    expect(!policy::observed_process_matches(Some(456), 123, Some(5), "x", "x"));
    expect(!policy::observed_process_matches(Some(123), 123, None, "x", "x"));
    expect(!policy::observed_process_matches(Some(123), 123, Some(0), "x", "x"));
    expect(!policy::observed_process_matches(Some(123), 123, Some(5), "", "x"));
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn collection_size_accepts_exact_bytes_and_observes_growth_beyond_the_limit() {
    let empty = policy::bounded_original(Vec::new(), 0);
    expect(empty.is_ok());
    let mut bytes = Vec::new(); bytes.push(97u8); bytes.push(0u8);
    let exact = policy::bounded_original(bytes, 2);
    expect(exact.is_ok());
    let returned = exact.unwrap();
    expect(returned.len() == 2); expect(returned[0] == 97); expect(returned[1] == 0);
    let too_long = policy::bounded_original(returned, 1);
    match too_long { Err(size) => expect(size == 2), Ok(_) => expect(false) }
    let zero_cap = policy::original_read_cap(0);
    let last_cap = policy::original_read_cap(u64::MAX - 1);
    let full_cap = policy::original_read_cap(u64::MAX);
    let exact_size = policy::original_size_allowed(u64::MAX, u64::MAX);
    let grew = policy::original_size_allowed(3, 2);
    expect(zero_cap == 1 && last_cap == u64::MAX && full_cap == u64::MAX && exact_size && !grew);
}



#[cfg_attr(not(verus_keep_ghost), test)]
fn unit_originals_bind_profile_path_and_report_bytes() {
    proof { reveal_strlit("A"); reveal_strlit("B"); assert("A"@[0] != "B"@[0]); }
    let exact = policy::profile_matches("A","A"); expect(exact);
    let other = policy::profile_matches("B","A"); expect(!other);
    let missing = policy::report_path_matches(None,"A"); expect(!missing);
    let known = policy::report_path_matches(Some("A"),"A"); expect(known);
    let wrong_path = policy::report_path_matches(Some("A"),"B"); expect(!wrong_path);
    let bytes = [0u8,255u8];
    let accepted = policy::admitted_report(&bytes,"A","A");
    expect(accepted.is_some());
    assert(accepted.unwrap()@ == bytes@);
    let rejected = policy::admitted_report(&bytes,"B","A");
    expect(rejected.is_none());
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn binding_forwards_only_the_compiler_stdout_on_its_original_receipt() {
    proof { reveal_strlit("passed"); reveal_strlit("failed"); assert("passed"@[0] != "failed"@[0]); }
    let bytes = [0xffu8, 0u8, 8u8];
    let absent = policy::binding_original::<u32>("passed", true, None);
    expect(absent.is_none());
    let good = policy::binding_original("passed", true, Some((19u32, &bytes))).unwrap();
    expect(good.0 == 19 && good.1.len() == 3);
    expect(good.1[0] == 0xff && good.1[1] == 0 && good.1[2] == 8);
    let failed = policy::binding_original("failed", true, Some((23u32, &bytes))).unwrap();
    expect(failed.0 == 23 && failed.1.is_empty());
    let ordinary = policy::binding_original("passed", false, Some((29u32, &bytes))).unwrap();
    expect(ordinary.0 == 29 && ordinary.1.is_empty());
    let blocked = policy::binding_original("failed", false, Some((31u32, &bytes))).unwrap();
    expect(blocked.0 == 31 && blocked.1.is_empty());
    let empty: &[u8] = &[];
    let no_bytes = policy::binding_original("passed", true, Some((37u32, empty))).unwrap();
    expect(no_bytes.0 == 37 && no_bytes.1.is_empty());
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn registered_action_references_require_the_real_tool_with_no_profile_fallback() {
    let missing = policy::action_tool_allowed(true, false, false);
    let stale_copy = policy::action_tool_allowed(true, false, true);
    let registered_only = policy::action_tool_allowed(true, true, false);
    let both = policy::action_tool_allowed(true, true, true);
    assert(!missing && !stale_copy && registered_only && both);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn standalone_action_references_use_the_explicit_profile_tools() {
    let missing = policy::action_tool_allowed(false, false, false);
    let unrelated_registration = policy::action_tool_allowed(false, true, false);
    let profile_only = policy::action_tool_allowed(false, false, true);
    let both = policy::action_tool_allowed(false, true, true);
    assert(!missing && !unrelated_registration && profile_only && both);
}

fn expect_operation(
    state: &str, error: &Option<String>, exit: Option<i32>,
    expected_state: Status, expected_exit: Option<i32>,
)
    requires expected_state == policy::operation_status(state@),
        expected_exit == policy::operation_exit(state@, exit),
{
    let row = policy::operation_result("é\0operation", state, error, exit);
    assert(row.id@ == "é\0operation"@);
    assert(row.status == expected_state);
    assert(row.exit_code == expected_exit);
    assert(row.cause@ == policy::operation_cause(error));
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn operation_state_and_exit_boundaries_use_the_original_fields() {
    proof {
        reveal_strlit("passed"); reveal_strlit("blocked"); reveal_strlit("failed");
        reveal_strlit("error"); reveal_strlit("Passed"); reveal_strlit("passed\0");
        assert("passed"@[0] != "blocked"@[0]);
        assert("passed"@[0] != "failed"@[0]);
        assert("passed"@[0] != "error"@[0]);
        assert("blocked"@.len() != "failed"@.len());
        assert("blocked"@.len() != "error"@.len());
        assert("passed"@[0] != "Passed"@[0]);
        assert("blocked"@.len() != "Passed"@.len());
        assert("passed"@.len() != "passed\0"@.len());
        assert("blocked"@[0] != "passed\0"@[0]);
    }
    let error = Some("original error\0é".to_string());
    let no_error = None;
    expect_operation("passed", &no_error, Some(0), Status::Passed, Some(0));
    expect_operation("passed", &error, Some(-7), Status::Passed, Some(-7));
    expect_operation("passed", &no_error, None, Status::Passed, None);
    expect_operation("blocked", &error, Some(0), Status::Blocked, None);
    expect_operation("blocked", &no_error, Some(7), Status::Blocked, Some(7));
    expect_operation("blocked", &no_error, None, Status::Blocked, None);
    expect_operation("failed", &error, Some(0), Status::Failed, None);
    expect_operation("failed", &error, Some(i32::MIN), Status::Failed, Some(i32::MIN));
    expect_operation("error", &error, Some(i32::MAX), Status::Failed, Some(i32::MAX));
    expect_operation("Passed", &no_error, Some(0), Status::Failed, None);
    expect_operation("passed\0", &no_error, Some(1), Status::Failed, Some(1));
}

/// 任意未知完整名称都失败；错误文本和退出码不反向改写原执行状态。
fn arbitrary_operation_states_are_not_inferred_from_error_or_exit(state: &str, exit: i32)
    requires state@ != "passed"@, state@ != "blocked"@,
{
    let row = policy::operation_result("operation", state, &None, Some(exit));
    assert(row.status == Status::Failed);
    assert(row.exit_code == if exit == 0 { None } else { Some(exit) });
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn operation_cause_preserves_empty_unicode_nul_and_default() {
    let original = Some("é\0original error".to_string());
    let row = policy::operation_result("operation", "failed", &original, Some(0));
    assert(row.cause@ == "é\0original error"@);
    let empty = Some("".to_string());
    let empty_cause = policy::operation_result("operation", "passed", &empty, Some(0));
    assert(empty_cause.cause@ == ""@);
    let default_cause = policy::operation_result("operation", "passed", &None, Some(0));
    assert(default_cause.cause@ == "registered command completed with matching receipt"@);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn source_binding_failure_cannot_reuse_success_or_fabricate_process_exit() {
    proof { reveal_strlit("failed"); reveal_strlit("passed");
        assert("failed"@[0] != "passed"@[0]); }
    let zero = policy::operation_result_with_sources("proof\0é", "passed", &None, Some(0),
        Err::<(), String>("original source mismatch\0é".to_string()));
    assert(zero.id@ == "proof\0é"@ && zero.status == Status::Failed);
    assert(zero.cause@ == "original source mismatch\0é"@ && zero.exit_code.is_none());
    let nonzero = policy::operation_result_with_sources("proof", "passed", &None, Some(-7),
        Err::<(), String>("".to_string()));
    assert(nonzero.status == Status::Failed && nonzero.exit_code == Some(-7i32));
    assert(nonzero.cause@ == ""@);
    let passed = policy::operation_result_with_sources("proof", "passed", &None, Some(0), Ok(()));
    assert(passed.status == Status::Passed && passed.exit_code == Some(0i32));
    let blocked = policy::operation_result_with_sources("proof", "blocked",
        &Some("original block".to_string()), Some(0), Err::<(), String>("later binding".to_string()));
    proof {
        reveal_strlit("blocked"); reveal_strlit("passed");
        assert("blocked"@[0] != "passed"@[0]);
    }
    assert(blocked.status == Status::Blocked && blocked.exit_code.is_none());
    assert(blocked.cause@ == "original block"@);
    let rows = vec![passed, zero];
    let terminal = policy::response_status(&rows);
    assert(terminal == Status::Failed);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn a_missing_proof_original_keeps_its_specific_reason_and_operation_status() {
    let failure = CheckResult {
        id: "verify.recovery".to_string(), status: Status::Failed,
        cause: "E_VERUS_ARTIFACT: missing original".to_string(), exit_code: None,
    };
    let qualified = policy::coverage_result(failure, true);
    assert(qualified.cause@ == "E_VERUS_COVERAGE: "@ + "E_VERUS_ARTIFACT: missing original"@);
    let blocked = CheckResult {
        id: "verify.recovery".to_string(), status: Status::Blocked,
        cause: "failed prerequisite".to_string(), exit_code: None,
    };
    let qualified = policy::coverage_result(blocked, true);
    assert(qualified.status == Status::Blocked && qualified.exit_code.is_none());
    assert(qualified.cause@ == "E_VERUS_COVERAGE: "@ + "failed prerequisite"@);
    let ordinary = CheckResult {
        id: "business.test".to_string(), status: Status::Blocked,
        cause: "failed prerequisite".to_string(), exit_code: None,
    };
    let qualified = policy::coverage_result(ordinary, false);
    assert(qualified.status == Status::Blocked && qualified.exit_code.is_none());
    assert(qualified.cause@ == "failed prerequisite"@);
    let passed = policy::operation_result("verify.recovery", "passed", &None, Some(0));
    let qualified = policy::coverage_result(passed, true);
    assert(qualified.status == Status::Passed && qualified.exit_code == Some(0i32));
    let unrelated = policy::operation_result("business.test", "failed", &Some("business failure".to_string()), Some(1));
    let unchanged = policy::coverage_result(unrelated, false);
    assert(unchanged.cause@ == "business failure"@);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn terminal_status_uses_all_original_result_states() {
    let empty: Vec<CheckResult> = Vec::new();
    let empty_status = policy::response_status(&empty);
    assert(empty_status == Status::Passed);
    let first = policy::first_failure(&empty);
    assert(first.is_none());
    let success = vec![
        result("a", Status::NotRequired, Some(-7)),
        result("a", Status::Passed, None),
        result("failed", Status::Passed, Some(1)),
    ];
    let passed = policy::response_status(&success);
    assert(passed == Status::Passed);
    let failed_first = vec![
        result("a", Status::Failed, None), result("a", Status::Passed, Some(0)),
    ];
    let failed = policy::response_status(&failed_first);
    assert(failed == Status::Failed);
    let blocked_last = vec![
        result("a", Status::Passed, Some(0)), result("a", Status::Blocked, None),
    ];
    let blocked = policy::response_status(&blocked_last);
    assert(blocked == Status::Failed);
    let duplicate_failures = vec![
        result("é\0", Status::NotRequired, None),
        result("é\0", Status::Failed, Some(0)),
        result("é\0", Status::Blocked, Some(0)),
    ];
    let duplicates = policy::response_status(&duplicate_failures);
    assert(duplicates == Status::Failed);
    let first = policy::first_failure(&duplicate_failures);
    assert(first == Some(1usize));
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn diagnostic_failure_appends_the_real_record_without_replacing_prior_results() {
    let mut rows = vec![result("é\0original", Status::Passed, Some(0))];
    let status = policy::diagnostic_failure(&mut rows);
    assert(status == Status::Failed);
    assert(rows.len() == 2);
    assert(rows[0].id@ == "é\0original"@);
    assert(rows[0].status == Status::Passed);
    assert(rows[0].cause@ == "original report"@);
    assert(rows[0].exit_code == Some(0i32));
    assert(rows[1].id@ == "ci.execution-diagnostics"@);
    assert(rows[1].status == Status::Failed);
    assert(rows[1].exit_code.is_none());
    assert(rows[1].cause@ == "execution diagnostic publication failed; original errors retained"@);
    let mut empty: Vec<CheckResult> = Vec::new();
    let from_empty = policy::diagnostic_failure(&mut empty);
    assert(from_empty == Status::Failed && empty.len() == 1);
    let again = policy::diagnostic_failure(&mut empty);
    assert(again == Status::Failed && empty.len() == 2);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn inventory_failure_produces_its_own_failed_terminal_state_and_original_cause() {
    let (status, rows) = policy::inventory_failure("é\0original inventory error".to_string());
    assert(status == Status::Failed);
    assert(rows.len() == 1);
    assert(rows[0].id@ == "ci.inventory"@);
    assert(rows[0].status == Status::Failed);
    assert(rows[0].cause@ == "é\0original inventory error"@);
    assert(rows[0].exit_code.is_none());
}

fn result(id: &str, status: Status, exit_code: Option<i32>) -> (out: CheckResult)
    ensures out.id@ == id@, out.status == status, out.exit_code == exit_code,
        out.cause@ == "original report"@,
{
    CheckResult {
        id: id.to_string(), status, cause: "original report".to_string(), exit_code,
    }
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn collection_checks_preserve_a_rejected_prefix_and_both_late_causes() {
    use policy::{collection_check, CollectionCheck};
    let mut rows = vec![result("ci.inventory",Status::Passed,None)];
    let first = collection_check(&mut rows,Err("close".to_string()),CollectionCheck::Storage);
    assert(first matches Err(e) && e@ == "close"@ && rows.len() == 1);
    let (status,mut rows) = policy::rejected_collection(rows,"refused".to_string());
    rows.push(result("ci.unit.ci",Status::Passed,None));
    assert(rows.len() == 2 && rows[1].id@ == "ci.unit.ci"@);
    assert(status == Status::Failed && rows[0].status == Status::Failed);
    assert(policy::report_failure(rows@));
    let close = collection_check(&mut rows,Err("close".to_string()),CollectionCheck::Storage);
    assert(close.is_ok() && rows.len()==3 && rows[2].id@ == "ci.retained-originals"@);
    assert(rows[0].status == Status::Failed && rows[0].cause@ == "refused"@);
    assert(rows@.drop_last()[1].id@ == "ci.unit.ci"@);
    assert(rows[1].id@ == "ci.unit.ci"@);
    assert(rows[2].cause@ == "close"@);
    assert(policy::report_failure(rows@));
    let check = collection_check(&mut rows,Err("dirty".to_string()),CollectionCheck::Snapshot);
    let unchanged = collection_check(&mut rows,Ok(()),CollectionCheck::Snapshot);
    assert(check.is_ok() && unchanged.is_ok() && rows.len()==4);
    assert(rows[0].cause@ == "refused"@ && rows[1].id@ == "ci.unit.ci"@);
    assert(rows[2].cause@ == "close"@ && rows[3].cause@ == "dirty"@);
    assert(rows[3].id@ == "ci.post-snapshot"@);
    let terminal = policy::response_status(&rows);
    assert(terminal == Status::Failed);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn unit_outcome_uses_the_complete_row_set_and_actual_exit() {
    let mut rows = Vec::new();
    expect(!policy::unit_outcome_matches(&rows, Status::NotRequired, 0));
    rows.push(result("skipped", Status::NotRequired, None));
    assert(rows[0].status == Status::NotRequired);
    expect(policy::unit_outcome_matches(&rows, Status::NotRequired, 0));
    expect(!policy::unit_outcome_matches(&rows, Status::Passed, 0));
    rows.push(result("build", Status::Passed, Some(0)));
    assert(rows[1].status == Status::Passed);
    expect(policy::unit_outcome_matches(&rows, Status::Passed, 0));
    expect(!policy::unit_outcome_matches(&rows, Status::NotRequired, 0));
    expect(!policy::unit_outcome_matches(&rows, Status::Passed, -1));
    rows.push(result("preparation", Status::Blocked, None));
    assert(rows[2].status == Status::Blocked);
    expect(policy::unit_outcome_matches(&rows, Status::Blocked, -1));
    expect(policy::unit_outcome_matches(&rows, Status::Failed, 2));
    expect(!policy::unit_outcome_matches(&rows, Status::Passed, 0));
    expect(!policy::unit_outcome_matches(&rows, Status::Blocked, 0));
    rows.push(result("test", Status::Failed, Some(101)));
    assert(rows[3].status == Status::Failed);
    expect(policy::unit_outcome_matches(&rows, Status::Failed, 101));
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn operation_success_requires_all_fields_on_one_exact_result() {
    proof {
        reveal_strlit("build"); reveal_strlit("other");
        assert("build"@[0] != "other"@[0]);
    }
    let values = vec![result("build", Status::Passed, Some(0))];
    let accepted = policy::has_result(&values, "build", &Status::Passed, Some(0));
    assert(accepted);
    let wrong_id = policy::has_result(&values, "other", &Status::Passed, Some(0));
    assert(!wrong_id);
    let wrong_status = policy::has_result(&values, "build", &Status::Failed, Some(0));
    assert(!wrong_status);
    let wrong_exit = policy::has_result(&values, "build", &Status::Passed, Some(7));
    assert(!wrong_exit);
    let absent_exit = policy::has_result(&values, "build", &Status::Passed, None);
    assert(!absent_exit);
    let empty = Vec::new();
    let missing = policy::has_result(&empty, "build", &Status::Passed, Some(0));
    assert(!missing);
    let split = vec![
        result("build", Status::Failed, Some(0)),
        result("other", Status::Passed, Some(0)),
        result("build", Status::Passed, Some(7)),
        result("build", Status::NotRequired, Some(0)),
        result("build", Status::Blocked, Some(0)),
    ];
    let cannot_combine = policy::has_result(&split, "build", &Status::Passed, Some(0));
    assert(!cannot_combine);
    let aligned = policy::operation_accepted(&values, "build", Some("build"), 0, false);
    let missing_record = policy::operation_accepted(&values, "build", None, 0, false);
    let other_record = policy::operation_accepted(&values, "build", Some("other"), 0, false);
    let bad_exit = policy::operation_accepted(&values, "build", Some("build"), 1, false);
    let failed = policy::operation_accepted(&values, "build", Some("build"), 0, true);
    let inconsistent = policy::operation_accepted(&split, "build", Some("build"), 0, false);
    assert(aligned && !missing_record && !other_record && !bad_exit && !failed && !inconsistent);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn retained_descriptors_reject_truncation_and_short_batches() {
    use policy::retained_session::{descriptor_batch, descriptor_header, descriptor_offset};
    let end = descriptor_batch(0, 32);
    let full = descriptor_batch(32, 32);
    let short = descriptor_batch(31, 32);
    let too_many = descriptor_batch(33, 32);
    assert(end == Ok(None) && full == Ok(Some(true)) && short == Ok(Some(false)) && too_many.is_err());
    let marker = descriptor_header(1, 1, false);
    let wrong = descriptor_header(1, 2, false);
    let cut = descriptor_header(1, 1, true);
    let missing = descriptor_header(0, 1, false);
    assert(marker && !wrong && !cut && !missing);
    let advance = descriptor_offset(1, 33, 32, true, 32);
    let incomplete = descriptor_offset(1, 32, 32, true, 0);
    let overflow = descriptor_offset(1, 33, 32, true, usize::MAX);
    assert(advance == Ok(Some(64usize)) && incomplete.is_err() && overflow.is_err());
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn execution_receipts_must_cover_the_plan_with_one_encoded_process() {
    let valid = policy::execution_error(true, 2, 2, Some("chrono-ci-executions/v2"));
    let absent = policy::execution_error(true, 2, 2, None);
    let missing = policy::execution_error(true, 1, 2, Some("chrono-ci-executions/v2"));
    let extra = policy::execution_error(true, 3, 2, None);
    let wrong_names = policy::execution_error(false, 2, 2, Some("chrono-ci-executions/v2"));
    assert(valid.is_none());
    assert(absent.is_some() && missing.is_some() && extra.is_some() && wrong_names.is_some());
    let record = policy::receipt_error(false, true);
    let duplicate = policy::receipt_error(true, true);
    let missing_encoding = policy::receipt_error(false, false);
    assert(record.is_none() && duplicate.is_some() && missing_encoding.is_some());
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn inventory_and_unrequired_states_preserve_their_distinct_exit_contracts() {
    proof {
        reveal_strlit("ci.inventory"); reveal_strlit("test");
        assert("ci.inventory"@.len() != "test"@.len());
    }
    let unrequired = vec!["test"];
    let valid = vec![
        result("test", Status::NotRequired, Some(7)),
        result("ci.inventory", Status::Passed, None),
    ];
    let accepted = policy::matches_result_states(&valid, &unrequired);
    assert(accepted);
    let no_inventory = vec![result("test", Status::NotRequired, None)];
    let missing = policy::matches_result_states(&no_inventory, &unrequired);
    assert(!missing);
    let exited_inventory = vec![result("ci.inventory", Status::Passed, Some(0))];
    let forbidden_exit = policy::matches_result_states(&exited_inventory, &unrequired);
    assert(!forbidden_exit);
    let failed_inventory = vec![result("ci.inventory", Status::Failed, None)];
    let failed = policy::matches_result_states(&failed_inventory, &unrequired);
    assert(!failed);
    let wrong_unrequired = vec![
        result("ci.inventory", Status::Passed, None),
        result("test", Status::Passed, None),
    ];
    let wrong_status = policy::matches_result_states(&wrong_unrequired, &unrequired);
    assert(!wrong_status);
    let empty = Vec::new();
    let absent = policy::matches_result_states(&empty, &unrequired);
    assert(!absent);
    // ID 的完整覆盖由独立集合合同承担；状态合同不补造缺少的结果。
    let marker_only = vec![result("ci.inventory", Status::Passed, None)];
    let states_only = policy::matches_result_states(&marker_only, &unrequired);
    assert(states_only);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn borrowed_registered_ids_preserve_order_duplicates_unicode_nul_and_empty() {
    let values = vec!["é".to_string(), "a\0b".to_string(), "é".to_string()];
    let texts = policy::borrow_texts(&values);
    assert(texts.len() == 3);
    assert(texts[0]@ == "é"@);
    assert(texts[1]@ == "a\0b"@);
    assert(texts[2]@ == "é"@);
    let empty = Vec::new();
    let no_texts = policy::borrow_texts(&empty);
    assert(no_texts.len() == 0);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn actual_report_id_projection_preserves_order_duplicates_unicode_and_nul() {
    let values = vec![
        result("é", Status::Blocked, Some(-7)),
        result("a\0b", Status::Passed, None),
        result("é", Status::NotRequired, Some(0)),
    ];
    let ids = policy::result_ids(&values);
    assert(ids.len() == 3);
    assert(ids[0]@ == "é"@);
    assert(ids[1]@ == "a\0b"@);
    assert(ids[2]@ == "é"@);
    let empty = Vec::new();
    let no_ids = policy::result_ids(&empty);
    assert(no_ids.len() == 0);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn actual_report_coverage_uses_the_original_record_ids() {
    proof {
        reveal_strlit("ci.inventory"); reveal_strlit("build"); reveal_strlit("test");
        assert("ci.inventory"@.len() != "build"@.len());
        assert("ci.inventory"@.len() != "test"@.len());
        assert("build"@.len() != "test"@.len());
    }
    let operation_names = vec!["build".to_string()];
    let unrequired_names = vec!["test".to_string()];
    let operations = policy::borrow_texts(&operation_names);
    let unrequired = policy::borrow_texts(&unrequired_names);
    assert(policy::text_values(operations@) =~= seq!["build"@]);
    assert(policy::text_values(unrequired@) =~= seq!["test"@]);
    assert(policy::expected_result_ids(operations@, unrequired@)
        =~= seq!["ci.inventory"@, "build"@, "test"@]);
    let values = vec![
        result("test", Status::NotRequired, None),
        result("ci.inventory", Status::Passed, None),
        result("build", Status::Passed, Some(0)),
    ];
    let accepted = policy::matches_report_result_ids(&values, &operations, &unrequired);
    assert(accepted);
    let missing_operation = vec![
        result("test", Status::NotRequired, None),
        result("ci.inventory", Status::Passed, None),
    ];
    let missing = policy::matches_report_result_ids(&missing_operation, &operations, &unrequired);
    assert(!missing);
    let undeclared = policy::matches_report_result_ids(&values, &operations, &Vec::new());
    assert(!undeclared);
    let empty = Vec::new();
    let absent = policy::matches_report_result_ids(&empty, &operations, &unrequired);
    assert(!absent);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn result_membership_preserves_permutations_and_rejects_missing_or_extra_ids() {
    proof {
        reveal_strlit("ci.inventory"); reveal_strlit("build"); reveal_strlit("test");
        reveal_strlit("other");
        assert("ci.inventory"@.len() != "build"@.len());
        assert("ci.inventory"@.len() != "test"@.len());
        assert("build"@[0] != "other"@[0]);
        assert("build"@.len() != "test"@.len());
        assert("test"@.len() != "other"@.len());
        assert("ci.inventory"@.len() != "other"@.len());
    }
    let expected = vec!["ci.inventory", "build", "test"];
    let reordered = vec!["test", "ci.inventory", "build"];
    let accepted = policy::matches_text_membership(&reordered, &expected);
    assert(accepted);
    let missing = vec!["ci.inventory", "build"];
    let absent = policy::matches_text_membership(&missing, &expected);
    assert(!absent);
    let extra = vec!["ci.inventory", "build", "test", "other"];
    let unexpected = policy::matches_text_membership(&extra, &expected);
    assert(!unexpected);
    let replaced = vec!["ci.inventory", "build", "other"];
    let changed = policy::matches_text_membership(&replaced, &expected);
    assert(!changed);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn result_membership_keeps_empty_and_duplicate_set_semantics() {
    proof { reveal_strlit("test"); }
    let empty: Vec<&str> = Vec::new();
    let same_empty = policy::matches_text_membership(&empty, &empty);
    assert(same_empty);
    let one = vec!["test"];
    let missing = policy::matches_text_membership(&empty, &one);
    assert(!missing);
    let extra = policy::matches_text_membership(&one, &empty);
    assert(!extra);
    let duplicates = vec!["test", "test"];
    let same_set = policy::matches_text_membership(&duplicates, &one);
    assert(same_set);
    let reverse = policy::matches_text_membership(&one, &duplicates);
    assert(reverse);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn result_membership_preserves_exact_unicode_and_nul_identity() {
    proof {
        reveal_strlit("é"); reveal_strlit("é"); reveal_strlit("a\0b");
        reveal_strlit("a");
        assert("é"@.len() != "é"@.len());
        assert("a\0b"@.len() != "a"@.len());
    }
    let composed = vec!["é"];
    let decomposed = vec!["é"];
    let unicode_changed = policy::matches_text_membership(&composed, &decomposed);
    assert(!unicode_changed);
    let nul = vec!["a\0b"];
    let prefix = vec!["a"];
    let truncated = policy::matches_text_membership(&nul, &prefix);
    assert(!truncated);
    let exact = policy::matches_text_membership(&nul, &nul);
    assert(exact);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn registered_inventory_requires_the_marker_and_both_declared_lists() {
    proof {
        reveal_strlit("ci.inventory"); reveal_strlit("build"); reveal_strlit("test:other");
        assert("ci.inventory"@.len() != "build"@.len());
        assert("ci.inventory"@.len() != "test:other"@.len());
        assert("build"@.len() != "test:other"@.len());
    }
    let operations = vec!["build"];
    let not_required = vec!["test:other"];
    let reordered = vec!["test:other", "ci.inventory", "build"];
    assert(policy::text_values(operations@) =~= seq!["build"@]);
    assert(policy::text_values(not_required@) =~= seq!["test:other"@]);
    assert(policy::expected_result_ids(operations@, not_required@)
        =~= seq!["ci.inventory"@, "build"@, "test:other"@]);
    let accepted = policy::matches_result_ids(&reordered, &operations, &not_required);
    assert(accepted);
    let no_inventory = vec!["build", "test:other"];
    let missing_marker = policy::matches_result_ids(&no_inventory, &operations, &not_required);
    assert(!missing_marker);
    let no_operation = vec!["ci.inventory", "test:other"];
    let missing_operation = policy::matches_result_ids(&no_operation, &operations, &not_required);
    assert(!missing_operation);
    let no_unrequired = vec!["ci.inventory", "build"];
    let missing_unrequired = policy::matches_result_ids(&no_unrequired, &operations, &not_required);
    assert(!missing_unrequired);
    let undeclared = policy::matches_result_ids(&reordered, &operations, &Vec::new());
    assert(!undeclared);
}

#[cfg_attr(not(verus_keep_ghost), test)]
fn registered_inventory_preserves_empty_lists_and_exact_declared_names() {
    proof {
        reveal_strlit("ci.inventory"); reveal_strlit("é"); reveal_strlit("a\0b");
        assert("ci.inventory"@.len() != "é"@.len());
        assert("ci.inventory"@.len() != "a\0b"@.len());
        assert("é"@.len() != "a\0b"@.len());
    }
    let empty: Vec<&str> = Vec::new();
    let marker = vec!["ci.inventory"];
    assert(marker[0]@ == "ci.inventory"@);
    assert(policy::expected_result_ids(empty@, empty@) =~= seq!["ci.inventory"@]);
    assert(policy::expected_result_ids(empty@, empty@)[0] == "ci.inventory"@);
    let inventory_only = policy::matches_result_ids(&marker, &empty, &empty);
    assert(inventory_only);
    let no_marker = policy::matches_result_ids(&empty, &empty, &empty);
    assert(!no_marker);
    let operations = vec!["é", "é"];
    let not_required = vec!["a\0b", "é"];
    let actual = vec!["a\0b", "ci.inventory", "é"];
    assert(policy::text_values(operations@) =~= seq!["é"@, "é"@]);
    assert(policy::text_values(not_required@) =~= seq!["a\0b"@, "é"@]);
    assert(policy::expected_result_ids(operations@, not_required@)
        =~= seq!["ci.inventory"@, "é"@, "é"@, "a\0b"@, "é"@]);
    let exact_set = policy::matches_result_ids(&actual, &operations, &not_required);
    assert(exact_set);
}

}

verus! {

#[cfg_attr(not(verus_keep_ghost), test)]
fn routing_requires_all_blockers_to_be_cleared() {
    let none = Vec::<String>::new();
    let blocked = vec!["missing required input".to_string()];
    expect(policy::can_validate_selected_plan(&none));
    expect(!policy::can_validate_selected_plan(&blocked));
}

}

#[cfg(not(verus_keep_ghost))]
#[allow(dead_code, unexpected_cfgs)]
#[path = "../../judge-ci/src/main.rs"]
mod cli;

#[cfg(not(verus_keep_ghost))]
#[test]
fn cli_routes_requests_and_reports_flush_failures_after_a_failed_verdict() {
    use serde_json::{Value, json};
    use std::io::{self, Write};
    let request = serde_json::to_vec(&json!({
        "protocol":"invalid", "request_id":"cli-check", "host_root":".", "config_path":"profile",
        "config_sha256":"0", "candidate":"head", "initial":true
    }))
    .unwrap();
    let run = |args: &[&str], input: &[u8]| {
        let mut bytes = Vec::new();
        let mut errors = Vec::new();
        let args = args
            .iter()
            .map(|s| std::ffi::OsString::from(s))
            .collect::<Vec<_>>();
        let code = cli::run(&args, input, || &mut bytes, || &mut errors);
        (code, bytes, String::from_utf8(errors).unwrap())
    };
    let (code, bytes, errors) = run(&[], &request);
    assert_eq!(code, 1);
    assert!(errors.is_empty());
    assert!(bytes.ends_with(b"\n"));
    let response: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(response["request_id"], "cli-check");
    assert_eq!(response["status"], "failed");
    for args in [
        &["requirements-v1"][..],
        &["requirements-v1", "--full-evidence"],
    ] {
        let (code, bytes, error) = run(args, br#"{"operation":"unknown"}"#);
        assert_eq!(code, 2);
        assert!(bytes.is_empty());
        assert!(error.starts_with("E_REQUIREMENTS: "), "{error}");
    }
    // A truncated read would admit this valid JSON prefix and ignore the extra byte.
    let mut excess = request.clone();
    excess.resize(1048576, b' ');
    assert_eq!(run(&[], &excess).0, 1);
    excess.push(b'x');
    assert_eq!(
        run(&[], &excess),
        (2, vec![], "E_REQUEST: request too large\n".into())
    );
    assert_eq!(
        run(&["requirements-v1"], &excess).2,
        "E_REQUIREMENTS: request too large\n"
    );
    assert_eq!(
        run(&["requirements-v1", "--bad"], &excess).2,
        "E_REQUEST: request too large\n"
    );
    assert_eq!(run(&["--version"], &excess).0, 0);
    assert_eq!(run(&["--help"], &excess).0, 0);
    struct FlushFail(Vec<u8>);
    impl Write for FlushFail {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flush failure"))
        }
    }
    let mut output = FlushFail(Vec::new());
    let mut errors = Vec::new();
    let code = cli::run(&[], request.as_slice(), || &mut output, || &mut errors);
    assert_eq!(code, 2);
    assert_eq!(output.0, bytes);
    assert_eq!(errors, b"E_REQUEST: flush failure\n");
    let mut output = FlushFail(Vec::new());
    assert_eq!(
        cli::write_response(&mut output, &json!([1])).unwrap_err(),
        "flush failure"
    );
    assert_eq!(output.0, b"[1]\n");
    assert_eq!(
        cli::query_payload(true, 3, |_| -> Result<_, ()> { panic!("detailed") }),
        Ok(3)
    );
    assert_eq!(
        cli::query_payload(false, 3, |_| Err("compact")),
        Err("compact")
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn observed_reader_binds_actual_stream_bytes_and_rejects_trailing_frames() {
    use chrono_judge_ci::observed::receive;
    let frame = |tag: u8, bytes: &[u8]| {
        let mut data = vec![tag];
        data.extend((bytes.len() as u64).to_be_bytes());
        data.extend_from_slice(bytes);
        data
    };
    let payload = [frame(b'O', b"a"), frame(b'E', b"xy"), frame(b'O', b"b")].concat();
    let mut terminal = serde_json::json!({
        "sha256":"program","exit_code":9,"stdout_size":2,"stderr_size":2,
        "stdout_sha256":"fb8e20fc2e4c3f248c60c39bd652f3c1347298bb977b8b4d5903b85055620603",
        "stderr_sha256":"769a4e6d0003189c7e96c5d9b7e810a0d11c3a12832527ec94b0f86d277f51ca"
    });
    let stream = |terminal: &serde_json::Value| {
        [
            payload.clone(),
            frame(b'T', &serde_json::to_vec(terminal).unwrap()),
        ]
        .concat()
    };
    let mut bytes = stream(&terminal);
    let observed = receive(bytes.as_slice(), 2).unwrap();
    assert_eq!(observed.stdout_bytes, b"ab");
    assert_eq!(observed.stderr_bytes, b"xy");
    assert_eq!(observed.exit_code, 9);
    assert_eq!(
        receive(bytes.as_slice(), 1).err().unwrap(),
        "observed output exceeds command bound"
    );
    assert!(receive(&bytes[..bytes.len() - 1], 2).is_err());
    bytes.push(0);
    assert_eq!(
        receive(bytes.as_slice(), 2).err().unwrap(),
        "observed command stream identity differs"
    );
    terminal["stderr_sha256"] = serde_json::json!("wrong");
    assert_eq!(
        receive(stream(&terminal).as_slice(), 2).err().unwrap(),
        "observed command stream identity differs"
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn missing_logging_is_optional_but_other_failures_and_lookup_errors_survive() {
    use policy::{diagnostic_status::logging_enabled, observation::local_program};
    assert_eq!(logging_enabled(Ok::<_, (bool, &str)>(())), Ok(true));
    assert_eq!(logging_enabled(Err((true, "absent"))), Ok(false));
    assert_eq!(
        logging_enabled(Err((false, "permission"))),
        Err("permission")
    );
    assert_eq!(
        local_program(true, "host", || -> Result<_, ()> { panic!("PATH") }),
        Ok("host")
    );
    assert_eq!(
        local_program(false, "host", || Ok::<_, ()>("path")),
        Ok("path")
    );
    assert_eq!(
        local_program(false, "host", || Err("missing")),
        Err("missing")
    );
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn terminal_status_and_request_limit_control_the_process_result() {
    for (status, code) in [
        (Status::Passed, 0),
        (Status::Failed, 1),
        (Status::Blocked, 1),
        (Status::NotRequired, 0),
    ] {
        assert_eq!(cli::response_exit(status), code);
    }
    assert!(cli::request_bytes(vec![0; 1048576]).is_ok());
    assert_eq!(
        cli::request_bytes(vec![0; 1048577]),
        Err("request too large")
    );
    assert!(matches!(
        cli::command(2, "requirements-v1", "--full-evidence"),
        cli::Command::Requirements(true)
    ));
    assert!(matches!(
        cli::command(2, "requirements-v1", "--bad"),
        cli::Command::Judge
    ));
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn help_selects_one_language_only_for_explicit_requests() {
    let help = |args: &[std::ffi::OsString]| cli::help_text(&cli::invocation(args));
    let en = help(&["--help".into()]).unwrap();
    assert_eq!(Some(en), help(&["--help".into(), "en".into()]));
    let zh = help(&["--help".into(), "zh-CN".into()]).unwrap();
    assert!(en.contains("README.md") && !en.contains("README.zh-CN.md"));
    assert!(zh.contains("README.zh-CN.md") && !zh.contains("README.md"));
    assert!(help(&[]).is_none());
    assert!(help(&["--help".into(), "fr".into()]).is_none());
    assert!(help(&["requirements-v1".into(), "--help".into()]).is_none());
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn diagnostics_preserve_request_status_with_open_and_closed_writers() {
    use std::io::{self, Write};
    struct Closed;
    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut bytes = Vec::new();
    struct NoRead;
    impl io::Read for NoRead {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("display command read stdin")
        }
    }
    for flag in ["--help", "--version"] {
        let mut errors = Vec::new();
        assert_eq!(
            cli::run(&[flag.into()], NoRead, || Closed, || &mut errors),
            2
        );
        assert!(errors.starts_with(b"E_OUTPUT: "));
    }
    for code in ["E_REQUEST", "E_REQUIREMENTS"] {
        bytes.clear();
        assert_eq!(
            cli::finish(Err("invalid"), |msg| cli::write_diagnostic(
                &mut bytes, code, msg
            )),
            2
        );
        assert_eq!(bytes, format!("{code}: invalid\n").as_bytes());
        let mut attempted = false;
        assert_eq!(
            cli::finish(Err("invalid"), |msg| {
                attempted = true;
                cli::write_diagnostic(&mut Closed, code, msg)
            }),
            2
        );
        assert!(attempted);
    }
    for code in [0u8, 1] {
        assert_eq!(
            cli::finish(Ok(code), |_: &str| panic!("unexpected diagnostic")),
            code
        );
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn response_checks_the_first_bad_row_before_the_aggregate_exit() {
    use chrono_judge_ci::unit_response;
    use serde_json::json;
    let first = json!({"id":"compile","status":"passed","cause":"ok","exit_code":0});
    let second = json!({"id":"test","status":"passed","cause":"ok","exit_code":0});
    let mut reply = json!({"protocol":"chrono-ci-judge/v2","request_id":"job","status":"passed",
        "results":[first,second],"evidence":{"unit":"admission"}});
    let accepted = unit_response(&reply, "job", 0).unwrap();
    assert_eq!(accepted.results[1].id, "test");
    let error = |input: &serde_json::Value| unit_response(input, "job", 9).err().unwrap();
    assert_eq!(error(&reply), "judge exit/status/results disagreement");
    reply["results"].as_array_mut().unwrap().push(first);
    assert_eq!(error(&reply), "invalid/duplicate judge result");
    reply["results"][1]["exit_code"] = json!(1);
    assert_eq!(error(&reply), "passed result has failing exit");
    reply["evidence"] = json!({});
    assert_eq!(error(&reply), "empty or mismatched judge response");
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn collected_rows_report_the_first_protocol_violation() {
    use chrono_judge_ci::unit_response;
    use serde_json::json;
    let row = json!({"id":"编译", "status":"passed", "cause":"ok", "exit_code":0});
    let original = json!({"protocol":"chrono-ci-judge/v2", "request_id":"host", "status":"passed",
                         "results":[row], "evidence":{"unit":"build"}});
    for (field, value, error) in [
        ("id", json!(""), "invalid/duplicate judge result"),
        ("cause", json!(""), "invalid/duplicate judge result"),
        ("exit_code", json!(7), "passed result has failing exit"),
        (
            "status",
            json!("failed"),
            "failed result has successful exit",
        ),
        (
            "status",
            json!("not-required"),
            "not-required result must have null exit_code",
        ),
    ] {
        let mut report = original.clone();
        report["results"][0][field] = value;
        assert_eq!(unit_response(&report, "host", 0).err().unwrap(), error);
    }
    let mut duplicate = original.clone();
    let mut invalid = row;
    invalid["exit_code"] = json!(1);
    duplicate["results"].as_array_mut().unwrap().push(invalid);
    assert_eq!(
        unit_response(&duplicate, "host", 0).err().unwrap(),
        "invalid/duplicate judge result"
    );
    for (field, value) in [
        ("protocol", json!("chrono-ci-judge/v1")),
        ("request_id", json!("Host")),
        ("results", json!([])),
        ("evidence", json!({})),
        ("evidence", json!([])),
    ] {
        let mut report = duplicate.clone();
        report[field] = value;
        assert_eq!(
            unit_response(&report, "host", 0).err().unwrap(),
            "empty or mismatched judge response"
        );
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn public_queries_preserve_the_selected_tool_stream() {
    use chrono_judge_ci::{impact_query::Query, project_pairs};
    use serde_json::{Value, json};
    use std::collections::BTreeSet;
    use std::path::Path;
    let config = json!({"protocol":{"timeout_seconds":1, "stdout_limit_bytes":64}});
    let query = Query::full(Path::new("."), &config).unwrap();
    for (code, out, err) in [
        (0, b"null".as_slice(), b"ignored".as_slice()),
        (17, b"null", b"failure\n"),
    ] {
        let run = || Ok((code, out.to_vec(), err.to_vec()));
        let found = query.read_with::<Value>("registered", "approach", &json!({}), |_, _| run());
        let paired = project_pairs::check(
            &json!({}),
            &BTreeSet::new(),
            None,
            String::new(),
            1,
            64,
            |_, _| run(),
        );
        if code == 0 {
            assert_eq!(found.unwrap(), Value::Null);
            assert_eq!(paired.unwrap_err(), "unexpected check-pairs-v1 response");
        } else {
            assert_eq!(found.unwrap_err(), "registered approach exited 17: failure");
            assert_eq!(paired.unwrap_err(), "failure");
        }
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn full_oid_accepts_only_nonzero_lower_hex_at_supported_lengths() {
    use chrono_judge_ci::full_oid;
    for length in [40, 64] {
        assert!(full_oid(&"a".repeat(length)).is_ok());
        assert!(full_oid(&"0".repeat(length)).is_err());
        assert!(full_oid(&format!("{}F", "1".repeat(length - 1))).is_err());
        assert!(full_oid(&"a".repeat(length - 1)).is_err());
    }
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn unit_environment_identities_verify_the_producers_program_offline() {
    use chrono_judge_ci::{codec::digest, unit_originals};
    use serde_json::{Value, json};
    use std::path::Path;

    let config = serde_json::from_str(include_str!("fixtures/unit-profile.json")).unwrap();
    let root = Path::new("/producer");
    let executable = "/producer/tools/judge";
    let candidates = json!([
        digest(&"/other/judge").unwrap(),
        digest(&executable).unwrap()
    ]);
    let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let original_env = json!({"PATH": "/other:tools"});
    let identities =
        json!({"PATH":"9f4b30d25acc829a89a4e3f5c3ac3d06fff4223cbeb6fe9d3c6006dfacb7ec1b"});
    let mut record = json!({
        "argv":[executable],"cwd":root,"environment":identities,
        "environment_digest":digest(&original_env).unwrap(),"environment_representation":"sha256",
        "unit_environment_digest":digest(&json!([digest(&original_env).unwrap(),identities,candidates])).unwrap(),"program_candidates_sha256":candidates,
        "stdin_sha256":empty,"stdout_bytes":[],"stderr_bytes":[],"stdout_sha256":empty,
        "stderr_sha256":empty,"failure":null,"exit_code":0,"stdout":"","stderr":"",
        "executable":executable,"sha256":"a".repeat(64)
    });
    let validate = |judge: &Value, prepared: bool| {
        let raw = json!({"schema":"chrono-check-report/v1","judge":judge,
            "request":{"scope":{"kind":"unit","unit":"unit-a"},"protocol":"chrono-ci-judge/v2",
            "request_id":"unit","host_root":root,"config_path":"profile","config_sha256":"b".repeat(64),
            "candidate":"c".repeat(40),"initial":true}});
        let mut originals = unit_originals(
            root,
            &config,
            "unit-a",
            &serde_json::to_vec(&raw).unwrap(),
            None,
            |_, _| panic!("inline original"),
        )
        .unwrap();
        if prepared {
            originals.request.observations = json!({"preparation":{}});
        }
        originals.validate_producer(&config)
    };
    validate(&record, false).unwrap();
    assert!(validate(&record, true).is_err());
    // Recompute the commitment so these cases reach the actual candidate
    // checks instead of failing the earlier process binding.
    for (path, env, candidates) in [
        (
            executable,
            identities.clone(),
            json!([digest(&executable).unwrap(), "invalid"]),
        ),
        (
            executable,
            identities.clone(),
            json!([digest(&"/other/judge").unwrap()]),
        ),
        (executable, json!({}), candidates.clone()),
        (
            "tools/judge",
            identities.clone(),
            json!([digest(&"tools/judge").unwrap()]),
        ),
        (
            "/producer/tools/other",
            identities.clone(),
            json!([digest(&"/producer/tools/other").unwrap()]),
        ),
    ] {
        let mut bad = record.clone();
        bad["executable"] = json!(path);
        bad["argv"] = json!([path]);
        bad["environment"] = env;
        bad["program_candidates_sha256"] = candidates;
        bad["unit_environment_digest"] = json!(
            digest(&json!([
                bad["environment_digest"],
                bad["environment"],
                bad["program_candidates_sha256"]
            ]))
            .unwrap()
        );
        assert_eq!(
            validate(&bad, false).unwrap_err(),
            "unit judge command differs from profile"
        );
    }
    let mut ambiguous = record.clone();
    ambiguous["stdout"] = json!("different");
    ambiguous
        .as_object_mut()
        .unwrap()
        .remove("environment_representation");
    assert_eq!(
        validate(&ambiguous, false).unwrap_err(),
        "unit environment representation missing"
    );
    ambiguous["environment_representation"] = json!(false);
    assert_eq!(
        validate(&ambiguous, false).unwrap_err(),
        "unit environment representation must be a string"
    );
    ambiguous["environment_representation"] = json!("sha256");
    assert_eq!(
        validate(&ambiguous, true).unwrap_err(),
        "unsupported unit environment representation"
    );
    assert_eq!(
        validate(&ambiguous, false).unwrap_err(),
        "unit original process bytes or identity mismatch"
    );
    let mut invalid = record.clone();
    invalid["environment"]["PATH"] = json!("plaintext");
    invalid["program_candidates_sha256"] = Value::Null;
    invalid["unit_environment_digest"] = json!(
        digest(&json!([
            invalid["environment_digest"],
            invalid["environment"],
            null
        ]))
        .unwrap()
    );
    assert_eq!(
        validate(&invalid, false).unwrap_err(),
        "invalid unit environment identity"
    );
    invalid["environment"] = identities.clone();
    invalid["unit_environment_digest"] = json!(
        digest(&json!([
            invalid["environment_digest"],
            invalid["environment"],
            null
        ]))
        .unwrap()
    );
    assert_eq!(
        validate(&invalid, false).unwrap_err(),
        "unit program candidate identities missing"
    );
    for (field, bad_value) in [
        ("environment_representation", json!("unknown")),
        ("unit_environment_digest", json!("1".repeat(64))),
        ("environment_digest", json!("2".repeat(64))),
        (
            "program_candidates_sha256",
            json!([digest(&"/other/judge").unwrap()]),
        ),
        ("argv", json!(["/other/judge"])),
        ("environment", json!({"PATH":"plaintext"})),
        ("stdout", json!("different")),
    ] {
        let mut bad = record.clone();
        bad[field] = bad_value;
        assert!(validate(&bad, false).is_err(), "{field}");
    }
    let map = record.as_object_mut().unwrap();
    for field in [
        "environment_representation",
        "unit_environment_digest",
        "program_candidates_sha256",
    ] {
        map.remove(field);
    }
    record["environment"] = original_env;
    validate(&record, false).unwrap();
    validate(&record, true).unwrap();
}

#[cfg(not(verus_keep_ghost))]
#[test]
fn collected_stdout_and_inline_response_bind_the_original_before_plan_replay() {
    use chrono_judge_ci::{
        codec::digest,
        originals::ReportInput,
        unit_originals,
        wire::{CheckConfig, Request},
    };
    use policy::unit_admission::decode_unit_input;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    let hash = |bytes: &[u8]| -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    };
    let mut config: CheckConfig =
        serde_json::from_str(include_str!("fixtures/unit-profile.json")).unwrap();
    config.judge.program = "tools/judge".into();
    let input = ReportInput {
        unit: "unit-a".into(),
        path: "unit.json".into(),
        sha256: "a".repeat(64),
        runner_sha256: "b".repeat(64),
        judge_sha256: "c".repeat(64),
        artifacts: None,
    };
    let request: Request = serde_json::from_value(json!({
        "scope":{"kind":"unit","unit":"unit-a"},"protocol":"chrono-ci-judge/v2","request_id":"job",
        "host_root":"/producer","config_path":"profile","config_sha256":"d".repeat(64),
        "candidate":"e".repeat(40),"initial":true
    }))
    .unwrap();
    let reply = json!({"protocol":"chrono-ci-judge/v2","request_id":"job","status":"passed",
        "results":[{"id":"compile","status":"passed","cause":"ok","exit_code":0}],"evidence":{"unit":"unit-a"}});
    let stdout = serde_json::to_vec(&reply).unwrap();
    let env = json!({});
    let report = json!({"schema":"chrono-check-report/v1","request":request,
        "response":reply,"runner":{"sha256":input.runner_sha256},
        "judge":{"argv":["/producer/tools/judge"],"executable":"/producer/tools/judge","cwd":"/producer",
            "environment":env,"environment_digest":digest(&env).unwrap(),"environment_representation":"sha256",
            "unit_environment_digest":digest(&json!([digest(&env).unwrap(),env,null])).unwrap(),
            "stdin_sha256":hash(&serde_json::to_vec(&request).unwrap()),"stdout_bytes":stdout,
            "stdout_sha256":hash(&stdout),"stdout":std::str::from_utf8(&stdout).unwrap(),
            "stderr_bytes":[255],"stderr_sha256":hash(&[255]),"stderr":"\u{fffd}","exit_code":0,
            "sha256":input.judge_sha256}});
    let mut originals = unit_originals(
        &request.host_root,
        &config,
        &input.unit,
        &serde_json::to_vec(&report).unwrap(),
        None,
        |_, _| panic!("inline"),
    )
    .unwrap();
    originals.validate_producer(&config).unwrap();
    let decode = |unit: &chrono_judge_ci::UnitOriginals, retained| {
        decode_unit_input(
            &request,
            &input,
            &unit.report,
            &unit.request,
            &unit.producer,
            retained,
        )
    };
    assert_eq!(decode(&originals, false).unwrap().results[0].id, "compile");
    originals.report["judge"]["program_candidates_sha256"] = json!(null);
    assert_eq!(
        originals.validate_producer(&config).unwrap_err(),
        "unit judge command differs from profile"
    );
    originals.report["response"]["results"][0]["cause"] = json!("changed");
    let mismatch = "unit endpoints/config/scope/executable/original response mismatch: unit-a";
    assert_eq!(decode(&originals, false).unwrap_err(), mismatch);
    assert_eq!(decode(&originals, true).unwrap().results[0].cause, "ok");
    originals.producer.stdin_sha256 = "0".repeat(64);
    assert_eq!(decode(&originals, true).unwrap_err(), mismatch);
    originals.report["response"]["results"][0]["exit_code"] = json!(1);
    assert_eq!(
        decode(&originals, false).unwrap_err(),
        "passed result has failing exit"
    );
    originals.producer.stdout_bytes.clear();
    originals.request.observations = json!({"preparation":{"result":{
        "schema":"binding","request_sha256":"a".repeat(64),"source":"source","profile":"another",
        "candidate":request.candidate,"initial":true,"scope":request.scope,"evidence":{},"originals":[]}}});
    assert_eq!(
        decode(&originals, false).unwrap_err(),
        "original preparation differs from collected unit"
    );
}
