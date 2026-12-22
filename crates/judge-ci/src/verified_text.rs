//! Exact UTF-8 comparisons and directory claims shared by CI admission and preparation.
use vstd::prelude::*;

verus! {
pub open spec fn artifact_match(name: Seq<u8>, path: Seq<u8>, directory: bool) -> bool {
    (!directory && name == path) || (0 < name.len() <= path.len() && name.last() == 47
        && name == path.take(name.len() as int))
}

pub fn artifact_matches(name: &[u8], path: &[u8], directory: bool) -> (ok: bool)
    ensures ok == artifact_match(name@, path@, directory),
{
    if name.len() > path.len() { return false; }
    let exact = !directory && name.len() == path.len();
    if !exact && (name.len() == 0 || name[name.len()-1] != b'/') { return false; }
    let mut i = 0usize;
    while i < name.len()
        invariant i <= name.len() <= path.len(),
            forall|j:int| 0 <= j < i ==> name@[j] == path@[j],
        decreases name.len() - i,
    {
        if name[i] != path[i] {
            assert(path@.take(name.len() as int)[i as int] == path@[i as int]);
            return false;
        }
        i += 1;
    }
    assert(name@ =~= path@.take(name.len() as int));
    if exact { assert(name@ =~= path@); }
    true
}

pub fn equal_text(left: &str, right: &str) -> (equal: bool)
    ensures equal == (left@ == right@),
{
    let left_bytes = left.as_bytes();
    let right_bytes = right.as_bytes();
    if left_bytes.len() != right_bytes.len() { return false; }
    let mut index = 0;
    while index < left_bytes.len()
        invariant
            left_bytes@ == vstd::utf8::encode_utf8(left@),
            right_bytes@ == vstd::utf8::encode_utf8(right@),
            index <= left_bytes.len() == right_bytes.len(),
            forall|prior: int| 0 <= prior < index ==> left_bytes@[prior] == right_bytes@[prior],
        decreases left_bytes.len() - index,
    {
        if left_bytes[index] != right_bytes[index] { return false; }
        index += 1;
    }
    proof {
        assert(left_bytes@ =~= right_bytes@);
        vstd::utf8::encode_utf8_decode_utf8(left@);
        vstd::utf8::encode_utf8_decode_utf8(right@);
    }
    true
}
}
