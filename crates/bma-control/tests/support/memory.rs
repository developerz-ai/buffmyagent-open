//! Scanning this process's own memory for a canary (Linux): every readable mapping of
//! `/proc/self/maps`, read through `/proc/self/mem`. The canary is made at run time (it is in no
//! binary), and the needle the scan compares with is kept masked, so the needle is not itself a
//! copy of the canary. The scan's buffer is zeroized after use.

use std::collections::hash_map::RandomState;
use std::fs::File;
use std::hash::BuildHasher;
use std::os::unix::fs::FileExt;

use bma_broker::SecretBytes;
use zeroize::Zeroizing;

const MASK: u8 = 0x5a;
const CHUNK: usize = 1 << 20;

/// A fresh canary held only by the returned `SecretBytes`, and its masked needle.
pub fn canary() -> (SecretBytes, Vec<u8>) {
    let prefix = b"bma-canary-";
    let mut bytes = Vec::with_capacity(prefix.len() + 32);
    bytes.extend_from_slice(prefix);
    for _ in 0..2 {
        let random = RandomState::new().hash_one(std::time::Instant::now());
        for shift in (0..64).step_by(4) {
            let nibble = ((random >> shift) & 0xf) as u8;
            bytes.push(if nibble < 10 {
                b'0' + nibble
            } else {
                b'a' + nibble - 10
            });
        }
    }
    let needle = bytes.iter().map(|b| b ^ MASK).collect();
    (SecretBytes::new(bytes), needle)
}

fn matches_at(window: &[u8], needle: &[u8]) -> bool {
    window.len() >= needle.len() && window.iter().zip(needle).all(|(b, n)| b ^ MASK == *n)
}

/// True when the masked `needle`'s plain bytes are anywhere in readable memory.
pub fn found(needle: &[u8]) -> bool {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mem = File::open("/proc/self/mem").unwrap();
    let mut buffer = Zeroizing::new(vec![0_u8; CHUNK + needle.len()]);
    let mut hit = false;
    for line in maps.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(range), Some(perms)) = (fields.first(), fields.get(1)) else {
            continue;
        };
        if !perms.starts_with('r') || line.contains("[vvar") || line.contains("[vsyscall]") {
            continue;
        }
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16))
        else {
            continue;
        };
        let mut at = start;
        while at < end && !hit {
            let len = usize::try_from((end - at).min((CHUNK + needle.len()) as u64)).unwrap();
            let Ok(read) = mem.read_at(&mut buffer[..len], at) else {
                at += CHUNK as u64;
                continue;
            };
            hit = (0..read).any(|i| matches_at(&buffer[i..read], needle));
            at += CHUNK as u64;
        }
        if hit {
            break;
        }
    }
    buffer.iter_mut().for_each(|b| *b = 0);
    hit
}
