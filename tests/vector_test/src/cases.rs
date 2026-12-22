// Copyright 2026 The rsa-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// The cases of the vector test, and what the library gives for them, as text. This file compiles against this library
// and against the Rust crate, so what it writes says where they differ. Each side's `Shim` turns bytes into its own
// types, and its answers into text.

use crate::keys::{Key, KEYS};

pub const GROUPS: usize = 6;

pub const NAMES: [&str; 6] = [
    "public keys",
    "private keys",
    "PKCS#1 v1.5 signing",
    "PKCS#1 v1.5 verification",
    "PSS signing",
    "PSS verification",
];

// The hashes, by number: SHA-224, SHA-256, SHA-384, SHA-512. Number 4 is PKCS#1 v1.5 without a prefix.
pub const HASH_LENS: [usize; 5] = [28, 32, 48, 64, 0];

/// A key, as bytes.
pub struct Parts {
    pub n: Vec<u8>,
    pub e: u64,
    pub d: Vec<u8>,
    pub primes: Vec<Vec<u8>>,
}

/// What the library and the crate do in their own ways. Errors are given by their names, as `Debug` writes them.
pub trait Shim {
    fn public(n: &[u8], e: u64, limits: Option<(usize, usize)>) -> String;
    fn private(parts: &Parts) -> String;
    fn pkcs1v15_sign(parts: &Parts, hash: usize, hashed: &[u8]) -> Result<Vec<u8>, String>;
    fn pkcs1v15_verify(parts: &Parts, hash: usize, hashed: &[u8], sig: &[u8]) -> String;
    fn pss_sign(parts: &Parts, hash: usize, hashed: &[u8], salt: &[u8]) -> Result<Vec<u8>, String>;
    fn pss_verify(parts: &Parts, hash: usize, salt_len: Option<usize>, hashed: &[u8], sig: &[u8]) -> String;
}

struct Random {
    state: u64,
}

impl Random {
    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        while out.len() < len {
            out.push((self.next() % 256) as u8);
        }
        out
    }
}

fn digit(c: u8) -> u8 {
    if c <= b'9' {
        c - b'0'
    } else {
        c - b'a' + 10
    }
}

/// The bytes of a number written in hexadecimal, high first.
pub fn of_hex(text: &str) -> Vec<u8> {
    let t = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    if t.len() % 2 == 1 {
        out.push(digit(t[0]));
        i = 1;
    }
    while i + 1 < t.len() {
        out.push(digit(t[i]) * 16 + digit(t[i + 1]));
        i += 2;
    }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn parts(key: &Key) -> Parts {
    let mut primes = Vec::new();
    let mut i = 0;
    while i < key.count {
        primes.push(of_hex(key.primes[i]));
        i += 1;
    }
    Parts { n: of_hex(key.n), e: key.e, d: of_hex(key.d), primes }
}

fn result_text(result: &Result<Vec<u8>, String>) -> String {
    match result {
        Ok(bytes) => hex(bytes),
        Err(name) => name.clone(),
    }
}

// The number one more or less than `bytes`, which is odd and above 1.
fn nudged(bytes: &[u8], up: bool) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let last = out.len() - 1;
    if up {
        out[last] = out[last].wrapping_add(2);
    } else {
        out[last] = out[last] - 1;
    }
    out
}

fn flipped(bytes: &[u8], at: usize, bit: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[at] ^= 1 << bit;
    out
}

pub fn group<S: Shim>(number: usize) -> Vec<String> {
    let mut random = Random { state: number as u64 + 1 };
    let mut out = Vec::new();
    let keys: Vec<Parts> = KEYS.iter().map(parts).collect();
    if number == 0 {
        let exponents: [u64; 9] = [0, 1, 2, 3, 17, 65537, (1 << 33) - 1, 1 << 33, u64::MAX];
        let limits: [Option<(usize, usize)>; 6] =
            [None, Some((0, 8192)), Some((1025, 4096)), Some((0, 1024)), Some((2048, 1024)), Some((512, 512))];
        for (k, key) in keys.iter().enumerate() {
            let small = {
                let mut n = key.n[..64].to_vec();
                n[63] |= 1;
                n
            };
            let candidates: [Vec<u8>; 4] = [key.n.clone(), nudged(&key.n, false), small, Vec::new()];
            for (c, n) in candidates.iter().enumerate() {
                for e in exponents.iter() {
                    for limit in limits.iter() {
                        out.push(format!("{} {} {} {:?}: {}", k, c, e, limit, S::public(n, *e, *limit)));
                    }
                }
            }
        }
    } else if number == 1 {
        for (k, key) in keys.iter().enumerate() {
            out.push(format!("{} good: {}", k, S::private(key)));
            let mut variants: Vec<(&str, Parts)> = Vec::new();
            let copy = |p: &Parts| Parts { n: p.n.clone(), e: p.e, d: p.d.clone(), primes: p.primes.clone() };
            let mut v = copy(key);
            v.d = nudged(&key.d, true);
            variants.push(("d plus 2", v));
            let mut v = copy(key);
            v.d = key.n.clone();
            variants.push(("d is n", v));
            let mut v = copy(key);
            v.e = 3;
            variants.push(("e is 3", v));
            let mut v = copy(key);
            v.e = 1;
            variants.push(("e is 1", v));
            let mut v = copy(key);
            v.primes.reverse();
            variants.push(("primes turned", v));
            let mut v = copy(key);
            v.primes.truncate(1);
            variants.push(("one prime", v));
            let mut v = copy(key);
            v.primes[0] = nudged(&key.primes[0], true);
            variants.push(("first prime plus 2", v));
            let mut v = copy(key);
            v.primes = vec![key.n.clone(), vec![1]];
            variants.push(("n and 1", v));
            let mut v = copy(key);
            v.n = nudged(&key.n, false);
            variants.push(("n less 1", v));
            for (name, v) in variants.iter() {
                out.push(format!("{} {}: {}", k, name, S::private(v)));
            }
        }
    } else if number == 2 || number == 3 {
        for (k, key) in keys.iter().enumerate() {
            let size = key.n.len();
            for hash in 0..5 {
                let rounds = if k == 1 { 8 } else { 20 };
                for round in 0..rounds {
                    let len = if hash < 4 {
                        if round == 0 { HASH_LENS[hash] + 1 } else { HASH_LENS[hash] }
                    } else if round == 0 {
                        size - 10
                    } else if round == 1 {
                        size - 11
                    } else {
                        (random.next() % 40) as usize
                    };
                    let hashed = random.bytes(len);
                    let signed = S::pkcs1v15_sign(key, hash, &hashed);
                    if number == 2 {
                        out.push(format!("{} {} {}: {}", k, hash, hex(&hashed), result_text(&signed)));
                        continue;
                    }
                    let sig = match signed {
                        Ok(sig) => sig,
                        Err(_) => random.bytes(size),
                    };
                    let at = (random.next() % sig.len() as u64) as usize;
                    let bit = (random.next() % 8) as u8;
                    let other = (hash + 1) % 5;
                    let mut longer = sig.clone();
                    longer.insert(0, 0);
                    let tries: [(&str, usize, Vec<u8>, Vec<u8>); 6] = [
                        ("as signed", hash, hashed.clone(), sig.clone()),
                        ("flipped", hash, hashed.clone(), flipped(&sig, at, bit)),
                        ("digest flipped", hash, if hashed.is_empty() { Vec::new() } else { flipped(&hashed, 0, bit) }, sig.clone()),
                        ("other hash", other, hashed.clone(), sig.clone()),
                        ("longer", hash, hashed.clone(), longer),
                        ("n itself", hash, hashed.clone(), key.n.clone()),
                    ];
                    for (name, h, digest, s) in tries.iter() {
                        out.push(format!("{} {} {} {}: {}", k, hash, round, name, S::pkcs1v15_verify(key, *h, digest, s)));
                    }
                }
            }
        }
    } else {
        for (k, key) in keys.iter().enumerate() {
            let bits = {
                let mut b = key.n.len() * 8;
                let mut top = key.n[0];
                while top < 128 {
                    top *= 2;
                    b -= 1;
                }
                b
            };
            let em_len = (bits - 1 + 7) / 8;
            for hash in 0..4 {
                let h_len = HASH_LENS[hash];
                let most = em_len - h_len - 2;
                let lens: [usize; 6] = [0, 1, 20, h_len, most, most + 1];
                let rounds = if k == 1 { 2 } else { 4 };
                for salt_len in lens.iter() {
                    for round in 0..rounds {
                        let hashed = random.bytes(if round == 0 && *salt_len == 1 { h_len - 1 } else { h_len });
                        let salt = random.bytes(*salt_len);
                        let signed = S::pss_sign(key, hash, &hashed, &salt);
                        if number == 4 {
                            out.push(format!("{} {} {} {}: {}", k, hash, hex(&hashed), hex(&salt), result_text(&signed)));
                            continue;
                        }
                        let sig = match signed {
                            Ok(sig) => sig,
                            Err(_) => random.bytes(key.n.len()),
                        };
                        let at = (random.next() % sig.len() as u64) as usize;
                        let bit = (random.next() % 8) as u8;
                        let tries: [(&str, Option<usize>, Vec<u8>, Vec<u8>); 6] = [
                            ("as signed", Some(*salt_len), hashed.clone(), sig.clone()),
                            ("any salt", None, hashed.clone(), sig.clone()),
                            ("longer salt", Some(*salt_len + 1), hashed.clone(), sig.clone()),
                            ("flipped", Some(*salt_len), hashed.clone(), flipped(&sig, at, bit)),
                            ("digest flipped", None, flipped(&hashed, 0, bit), sig.clone()),
                            ("n itself", None, hashed.clone(), key.n.clone()),
                        ];
                        for (name, s_len, digest, s) in tries.iter() {
                            out.push(format!(
                                "{} {} {} {} {}: {}",
                                k,
                                hash,
                                salt_len,
                                round,
                                name,
                                S::pss_verify(key, hash, *s_len, digest, s)
                            ));
                        }
                    }
                }
            }
        }
    }
    out
}
