// Copyright 2026 The rsa-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Times signing and verification with a 2048-bit key and SHA-256. This file also compiles against the Rust crate
// `rsa`, with which it compares: see README.md. Each side's `Shim` hides where the two have different types.

use crate::keys::KEYS;
use std::hint::black_box;
use std::time::Instant;

pub trait Shim {
    type Private;
    type Public;
    fn load(n: &[u8], e: u64, d: &[u8], p: &[u8], q: &[u8]) -> Self::Private;
    fn public(key: &Self::Private) -> Self::Public;
    fn digest(bytes: &[u8]) -> Vec<u8>;
    fn pkcs1v15_sign(key: &Self::Private, hashed: &[u8]) -> Vec<u8>;
    fn pkcs1v15_verify(key: &Self::Public, hashed: &[u8], sig: &[u8]) -> bool;
    fn pss_sign(key: &Self::Private, hashed: &[u8], salt: &[u8]) -> Vec<u8>;
    fn pss_verify(key: &Self::Public, hashed: &[u8], sig: &[u8]) -> bool;
}

fn digit(c: u8) -> u8 {
    if c <= b'9' {
        c - b'0'
    } else {
        c - b'a' + 10
    }
}

fn of_hex(text: &str) -> Vec<u8> {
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

const RUNS: usize = 5;

// The best of the runs, each of `count` calls, in microseconds for one call.
fn time(name: &str, count: usize, mut f: impl FnMut()) {
    let mut best = u128::MAX;
    for _ in 0..RUNS {
        let start = Instant::now();
        for _ in 0..count {
            f();
        }
        let took = start.elapsed().as_nanos();
        if took < best {
            best = took;
        }
    }
    let hundredths = best / 10 / count as u128;
    println!("{:<34} {:>9}.{:02} us", name, hundredths / 100, hundredths % 100);
}

pub fn all<S: Shim>() {
    let k = &KEYS[1];
    let key = S::load(&of_hex(k.n), k.e, &of_hex(k.d), &of_hex(k.primes[0]), &of_hex(k.primes[1]));
    let public = S::public(&key);
    let hashed = S::digest(b"a message to sign");
    let salt = [9u8; 32];
    let sig = S::pkcs1v15_sign(&key, &hashed);
    let pss = S::pss_sign(&key, &hashed, &salt);
    assert!(S::pkcs1v15_verify(&public, &hashed, &sig));
    assert!(S::pss_verify(&public, &hashed, &pss));
    time("SHA-256 of 1 KiB", 2000, || {
        black_box(S::digest(black_box(&[5u8; 1024])));
    });
    time("PKCS#1 v1.5 sign, 2048 bits", 20, || {
        black_box(S::pkcs1v15_sign(black_box(&key), black_box(&hashed)));
    });
    time("PKCS#1 v1.5 verify, 2048 bits", 2000, || {
        black_box(S::pkcs1v15_verify(black_box(&public), black_box(&hashed), black_box(&sig)));
    });
    time("PSS sign, 2048 bits", 20, || {
        black_box(S::pss_sign(black_box(&key), black_box(&hashed), black_box(&salt)));
    });
    time("PSS verify, 2048 bits", 2000, || {
        black_box(S::pss_verify(black_box(&public), black_box(&hashed), black_box(&pss)));
    });
}
