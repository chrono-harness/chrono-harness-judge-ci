//! Transfer the accepted state between rows and stop on the first refusal.
use vstd::prelude::*;

verus! {
/// Exactly the successful prefix, including the state passed between rows.
#[verifier::prophetic]
pub(crate) open spec fn row_prefix<'a,T:'a,S,C,F:Fn(S,C,&'a T)->Result<S,String>>(
    rows:Seq<T>,start:S,context:C,step:&F,n:nat,state:S)->bool
    decreases n,
{
    if n==0 {state==start} else {
        n<=rows.len() && exists|prior:S| row_prefix(rows,start,context,step,(n-1) as nat,prior) &&
            #[trigger] step.ensures((prior,context,&rows[n-1]),Ok(state))
    }
}

#[verifier::prophetic]
pub(crate) open spec fn row_result<'a,T:'a,S,C,F:Fn(S,C,&'a T)->Result<S,String>>(
    rows:Seq<T>,start:S,context:C,step:&F,out:Result<S,String>)->bool
{
    match out {
        Ok(state)=>row_prefix(rows,start,context,step,rows.len(),state),
        Err(e)=>exists|i:nat,prior:S| i<rows.len() &&
            #[trigger] row_prefix(rows,start,context,step,i,prior) &&
            step.ensures((prior,context,&rows[i as int]),Err(e)),
    }
}

/// File indexes, edge buckets and startup installations all consume rows in document order.
pub(crate) fn fold_rows<'a,T,S,C:Copy,F:Fn(S,C,&'a T)->Result<S,String>>(
    rows:&'a [T],start:S,context:C,step:&F)->(out:Result<S,String>)
    requires forall|s:S,t:&'a T| step.requires((s,context,t)),
    ensures row_result(rows@,start,context,step,out),
{
    let mut state=start;
    for i in 0..rows.len()
        invariant forall|s:S,t:&'a T| step.requires((s,context,t)),
            row_prefix(rows@,start,context,step,i as nat,state),
    {
        let ghost prior=state;
        state=match step(state,context,&rows[i]) {
            Ok(next)=>next,Err(e)=>return Err(e),
        };
        assert(row_prefix(rows@,start,context,step,i as nat,prior));
        assert(step.ensures((prior,context,&rows@[i as int]),Ok(state)));
        assert(row_prefix(rows@,start,context,step,(i+1) as nat,state)) by {reveal_with_fuel(row_prefix,2);}
    }
    Ok(state)
}
}
