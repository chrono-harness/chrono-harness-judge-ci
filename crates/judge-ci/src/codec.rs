//! Reject repeated JSON members before binding the scoped request, raw receipts, or host declarations.
#[cfg(not(verus_keep_ghost))]
use serde::Deserialize;
#[cfg(not(verus_keep_ghost))]
use serde_json::Value;
#[cfg(not(verus_keep_ghost))]
// verus-boundary 2627fa86dad7719f62acdb7ed5c4c39bdedd9e277897a012aa7ca0535b052515 Use the Serde visitor protocol to deserialize a JSON value recursively.
fn strict_json_value<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Value, D::Error> {
    struct Strict;
    impl<'de> serde::de::Visitor<'de> for Strict {
        type Value = Value;
        // verus-boundary d82ec62c2257e083d1b0bb7e7d331e84aa5f171a912ebe4fffe4aca30665dc43 Format the required type for Serde diagnostics.
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("JSON without duplicate members")
        }
        // verus-boundary 01df692c410b31fe786d38e8db0aed44a36f1a10e0e9ab5636227094ef99a6ef Convert the Serde boolean token into a JSON value.
        fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Value, E> {
            Ok(v.into())
        }
        // verus-boundary 6703af9fba5886822910f1a0de6e08b7c029447140c17d6bdf894d009c06100e Preserve the signed Serde integer in a JSON number.
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Value, E> {
            Ok(v.into())
        }
        // verus-boundary 0776df192b09ae7e9a02d913b04c1b5132dfa06395934269b44481c600a0e65a Preserve the unsigned Serde integer in a JSON number.
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Value, E> {
            Ok(v.into())
        }
        // verus-boundary 5e0100cab85183a7b7b747b8dea83887c2eef9efbcb7d4a48ab28f77e803c4bd Use serde_json's finite number conversion and return its decoding error on failure.
        fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
            serde_json::Number::from_f64(v)
                .map(Value::Number)
                .ok_or_else(|| E::custom("nonfinite number"))
        }
        // verus-boundary 9e300d75693c7fad9e7cbc35c2210c84be5632f3515c453979319e57ddb0e112 Decode a borrowed Serde string into a JSON value.
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Value, E> {
            Ok(v.into())
        }
        // verus-boundary 44b29059d12a92d8d9ed1c9f9bba174ae675ee9bc36f909a177bc81bfdffef1b Move a Serde string into a JSON value.
        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Value, E> {
            Ok(v.into())
        }
        // verus-boundary abaa73e1eda03c02903614696d89d8a4cc529a9d77d260a468c355751eabd226 Translate the Serde unit token to JSON null.
        fn visit_unit<E: serde::de::Error>(self) -> Result<Value, E> {
            Ok(Value::Null)
        }
        // verus-boundary a906a0efb0760855a1205f904ad471bbb0b7d82177bc8e32799aaaf08cc4c796 Translate the Serde absent token to JSON null.
        fn visit_none<E: serde::de::Error>(self) -> Result<Value, E> {
            Ok(Value::Null)
        }
        // verus-boundary 41c4aab503329c82017df0b0b829d073f04715a09f190213fc04ab44c9744476 Read the Serde sequence recursively through StrictValue.
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
            let mut out = vec![];
            while let Some(v) = a.next_element::<StrictValue>()? {
                out.push(v.0)
            }
            Ok(out.into())
        }
        // verus-boundary d3165c1b3febe4932013bff4680978cb2168062efab7db22e4d2d93f5513bb5b Supply the Serde entry or duplicate diagnostic to read_member before requesting the nested value.
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
            let mut out = serde_json::Map::new();
            while let Some(k) = a.next_key::<String>()? {
                let slot = match out.entry(k) {
                    serde_json::map::Entry::Occupied(entry) => Err(serde::de::Error::custom(
                        format!("duplicate JSON member {}", entry.key()),
                    )),
                    serde_json::map::Entry::Vacant(entry) => Ok(entry),
                };
                let (entry, value) = read_member(slot, || a.next_value::<StrictValue>())?;
                entry.insert(value.0);
            }
            Ok(Value::Object(out))
        }
    }
    struct StrictValue(Value);
    impl<'de> Deserialize<'de> for StrictValue {
        // verus-boundary fe92e2d69791f827d56ef4ae64e1b0cb91b586392b8100295693cf957b23cf97 Invoke the recursive Strict visitor through the deserializer interface.
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_any(Strict).map(StrictValue)
        }
    }
    d.deserialize_any(Strict)
}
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
/// A repeated name rejects the member before asking Serde for its value.
pub fn read_member<K,V,E,F:FnOnce()->Result<V,E>>(slot: Result<K,E>, read:F)
    -> (out:Result<(K,V),E>)
    requires slot is Ok ==> read.requires(()),
    ensures match slot {
        Err(e) => out == Err(e),
        Ok(k) => match out {
            Ok((key,v)) => key == k && read.ensures((),Ok(v)),
            Err(e) => read.ensures((),Err(e)),
        },
    },
{
    let key = slot?;
    Ok((key, read()?))
}

pub fn complete_line(bytes: &[u8]) -> (complete: bool)
    ensures complete == (bytes.len() > 0 && bytes@[bytes.len()-1] == 10u8),
{
    bytes.len() > 0 && bytes[bytes.len()-1] == 10u8
}
}
