//! A compact hash index: a 64-bit hash maps to the position of an item kept elsewhere,
//! so the key text is stored once. Every hit is checked against the real key by the
//! caller; hashes that collide are kept in a small overflow list.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

/// The keys are already hashes, so the map does not hash them again.
#[derive(Default)]
pub struct PassThrough(u64);

impl Hasher for PassThrough {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 << 8) | u64::from(b);
        }
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = n;
    }
}

#[derive(Default)]
pub struct HashIndex {
    first: HashMap<u64, u32, BuildHasherDefault<PassThrough>>,
    overflow: Vec<(u64, u32)>,
}

impl HashIndex {
    pub fn insert(&mut self, h: u64, at: u32) {
        match self.first.entry(h) {
            std::collections::hash_map::Entry::Occupied(_) => self.overflow.push((h, at)),
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(at);
            }
        }
    }

    /// Every position stored under hash `h`, first inserted first.
    pub fn candidates(&self, h: u64) -> impl Iterator<Item = u32> + '_ {
        self.first
            .get(&h)
            .copied()
            .into_iter()
            .chain(self.overflow.iter().filter(move |x| x.0 == h).map(|x| x.1))
    }

    pub fn is_empty(&self) -> bool {
        self.first.is_empty()
    }
}

/// FNV-1a over the bytes as given.
pub fn hash(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}
