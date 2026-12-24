//! Reject repeated JSON members before binding the scoped request, raw receipts, or host declarations.
#[path = "strict_value.rs"]
mod strict_value;
#[cfg(not(verus_keep_ghost))]
use serde_json::Value;
pub use strict_value::read_member;
#[cfg(not(verus_keep_ghost))]
use strict_value::strict_json_value;
#[cfg(not(verus_keep_ghost))]
// verus-boundary 40580cf39f87156ec18d99ad6bceac13d81c354ba4ea1758af5b59fd9844e926 Feed the strict Serde result and end-of-stream check to admit_ordered.
pub fn json(bytes: &[u8]) -> Result<Value, String> {
    let mut d = serde_json::Deserializer::from_slice(bytes);
    let value = strict_json_value(&mut d).map_err(|e| e.to_string());
    crate::route_query::admit_ordered(value, |_| d.end().map_err(|e| e.to_string()))
}
#[cfg(not(verus_keep_ghost))]
// verus-boundary 07e84e8af8a192d4d1a18cf88b8da235243cdbd3c171297d4a66008963552655 Decode the strict JSON value into the caller's Serde type.
pub fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    serde_json::from_value(json(bytes)?).map_err(|e| e.to_string())
}

#[cfg(not(verus_keep_ghost))]
// verus-boundary 14f04dfb1251e849451f3f32a63f34783c98581ebbf6038be24e82f89cabca0c Hash the canonical bytes returned by serde_jcs.
pub fn digest<T: serde::Serialize>(value: &T) -> Result<String, String> {
    Ok(crate::files::sha256(
        &serde_jcs::to_vec(value).map_err(|e| e.to_string())?,
    ))
}

use vstd::prelude::*;
verus! {
pub fn complete_line(bytes: &[u8]) -> (complete: bool)
    ensures complete == (bytes.len() > 0 && bytes@[bytes.len()-1] == 10u8),
{
    bytes.len() > 0 && bytes[bytes.len()-1] == 10u8
}
}
