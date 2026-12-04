//! The object `orgkeys/<org>`: the org key wrapped by the root, and during a rotation the key it
//! replaces beside it.
//!
//! ```text
//! 0x01 ‖ count (1 or 2) ‖ { length (u16 BE) ‖ root_version (u32 BE) ‖ the service's ciphertext }…
//! ```
//!
//! The first key is the current one: every new data key is wrapped under it. The second, when
//! there is one, is the previous key of a rotation that has not finished: data keys not yet
//! re-wrapped still open under it. One object, so one compare-and-swap starts a rotation and one
//! ends it, and deleting it makes every backup of the org's secrets unreadable.

use bma_keysvc::Generation;
use bma_types::Code;
use bma_vault::managed::{DataKey, ManagedAddress, OrgKey, unwrap_data_key};

const FORMAT: u8 = 0x01;

/// The stored wraps of an org's keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OrgKeyObject {
    /// The current key's stored wrap.
    pub(crate) current: Vec<u8>,
    /// The previous key's stored wrap, during a rotation.
    pub(crate) previous: Option<Vec<u8>>,
}

impl OrgKeyObject {
    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>, Code> {
        let wraps: Vec<&Vec<u8>> = std::iter::once(&self.current)
            .chain(&self.previous)
            .collect();
        let mut out = vec![FORMAT, if wraps.len() == 2 { 2 } else { 1 }];
        for wrap in wraps {
            let length = u16::try_from(wrap.len()).map_err(|_| Code::SecretValueInvalid)?;
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(wrap);
        }
        Ok(out)
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, Code> {
        let refused = Code::SecretFormatUnsupported;
        let (count, mut rest) = match bytes {
            [FORMAT, count @ (1 | 2), rest @ ..] => (*count, rest),
            _ => return Err(refused),
        };
        let mut wraps = Vec::new();
        for _ in 0..count {
            let (length, tail) = rest.split_first_chunk::<2>().ok_or(refused)?;
            let (wrap, tail) = tail
                .split_at_checked(usize::from(u16::from_be_bytes(*length)))
                .ok_or(refused)?;
            wraps.push(wrap.to_vec());
            rest = tail;
        }
        let mut wraps = wraps.into_iter();
        match (wraps.next(), wraps.next(), rest.is_empty()) {
            (Some(current), previous, true) => Ok(Self { current, previous }),
            _ => Err(refused),
        }
    }
}

/// An org's keys in memory, with the object they were read from. Zeroized when dropped; `Debug`
/// prints no key.
#[derive(Debug)]
pub(crate) struct OrgKeys {
    /// The current key.
    pub(crate) current: OrgKey,
    /// The key a rotation in flight replaces.
    pub(crate) previous: Option<OrgKey>,
    /// The stored wraps.
    pub(crate) object: OrgKeyObject,
    /// The object's generation when it was read or written.
    pub(crate) generation: Generation,
}

impl OrgKeys {
    /// Opens a wrapped data key under the current key, else under the previous one. Answers
    /// whether it was the previous one.
    pub(crate) fn unwrap(
        &self,
        address: &ManagedAddress,
        wrapped: &[u8],
    ) -> Result<(DataKey, bool), Code> {
        match (
            unwrap_data_key(&self.current, address, wrapped),
            &self.previous,
        ) {
            (Ok(key), _) => Ok((key, false)),
            (Err(_), Some(previous)) => {
                unwrap_data_key(previous, address, wrapped).map(|key| (key, true))
            }
            (Err(code), None) => Err(code),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_object_reads_back_in_one_spelling_only() {
        let one = OrgKeyObject {
            current: vec![1, 2, 3, 4, 5],
            previous: None,
        };
        let two = OrgKeyObject {
            current: vec![9; 40],
            previous: Some(vec![8; 7]),
        };
        for object in [&one, &two] {
            let bytes = object.to_bytes().unwrap();
            assert_eq!(&OrgKeyObject::from_bytes(&bytes).unwrap(), object);
            let mut longer = bytes.clone();
            longer.push(0);
            let refused = Code::SecretFormatUnsupported;
            assert_eq!(OrgKeyObject::from_bytes(&longer).unwrap_err(), refused);
            assert_eq!(
                OrgKeyObject::from_bytes(&bytes[..bytes.len() - 1]).unwrap_err(),
                refused
            );
        }
        for bad in [&[][..], &[2, 1, 0, 0], &[1, 0], &[1, 3, 0, 0, 0, 0, 0, 0]] {
            assert!(OrgKeyObject::from_bytes(bad).is_err());
        }
    }
}
