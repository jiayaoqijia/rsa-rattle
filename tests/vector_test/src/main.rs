// Copyright 2026 The rsa-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Goes over the cases and compares each line with that of the file named on the command line, which tests/oracle
// wrote.

mod cases;
mod keys;

use cases::Parts;
use rsa::{BoxedUint, Hash, Pkcs1v15Sign, PrivateKey, PublicKey, Pss};

const HASHES: [Hash; 4] = [Hash::Sha224, Hash::Sha256, Hash::Sha384, Hash::Sha512];

fn private_key(parts: &Parts) -> Result<PrivateKey, String> {
    let mut primes = Vec::new();
    for p in parts.primes.iter() {
        primes.push(BoxedUint::from_be_slice_vartime(p));
    }
    PrivateKey::from_components(
        BoxedUint::from_be_slice_vartime(&parts.n),
        BoxedUint::from_u64(parts.e),
        BoxedUint::from_be_slice_vartime(&parts.d),
        primes,
    )
    .map_err(|e| format!("{:?}", e))
}

fn pkcs1v15(hash: usize) -> Pkcs1v15Sign {
    if hash < 4 { Pkcs1v15Sign::new(HASHES[hash]) } else { Pkcs1v15Sign::new_unprefixed() }
}

fn text(result: rsa::Result<()>) -> String {
    match result {
        Ok(()) => "ok".to_string(),
        Err(e) => format!("{:?}", e),
    }
}

struct Side;

impl cases::Shim for Side {
    fn public(n: &[u8], e: u64, limits: Option<(usize, usize)>) -> String {
        let n = BoxedUint::from_be_slice_vartime(n);
        let e = BoxedUint::from_u64(e);
        let key = match limits {
            None => PublicKey::new(n, e),
            Some((min, max)) => PublicKey::new_with_size_limits(n, e, min, max),
        };
        text(key.map(|_| ()))
    }

    fn private(parts: &Parts) -> String {
        match private_key(parts) {
            Ok(_) => "ok".to_string(),
            Err(e) => e,
        }
    }

    fn pkcs1v15_sign(parts: &Parts, hash: usize, hashed: &[u8]) -> Result<Vec<u8>, String> {
        let key = private_key(parts)?;
        pkcs1v15(hash).sign(&key, hashed).map_err(|e| format!("{:?}", e))
    }

    fn pkcs1v15_verify(parts: &Parts, hash: usize, hashed: &[u8], sig: &[u8]) -> String {
        match private_key(parts) {
            Ok(key) => text(pkcs1v15(hash).verify(&key.to_public_key(), hashed, sig)),
            Err(e) => e,
        }
    }

    fn pss_sign(parts: &Parts, hash: usize, hashed: &[u8], salt: &[u8]) -> Result<Vec<u8>, String> {
        let key = private_key(parts)?;
        Pss::new_with_salt(HASHES[hash], salt.len()).sign_with_salt(&key, hashed, salt).map_err(|e| format!("{:?}", e))
    }

    fn pss_verify(parts: &Parts, hash: usize, salt_len: Option<usize>, hashed: &[u8], sig: &[u8]) -> String {
        match private_key(parts) {
            Ok(key) => text(Pss { hash: HASHES[hash], salt_len }.verify(&key.to_public_key(), hashed, sig)),
            Err(e) => e,
        }
    }
}

// The end of the line that starts at `from`.
fn line_end(data: &[u8], from: usize) -> usize {
    let mut i = from;
    while i < data.len() && data[i] != b'\n' {
        i += 1;
    }
    i
}

fn main() {
    let path = match std::env::args().nth(1) {
        Some(path) => path,
        None => {
            println!("name the file that tests/oracle wrote");
            std::process::exit(2);
        }
    };
    let data = match std::fs::read(&path) {
        Ok(data) => data,
        Err(_) => {
            println!("cannot read {}", path);
            std::process::exit(2);
        }
    };
    let mut passed = 0;
    let mut failed = 0;
    let mut from = 0;
    for number in 0..cases::GROUPS {
        let lines = cases::group::<Side>(number);
        let mut wrong = 0;
        for line in &lines {
            let end = line_end(&data, from);
            if from < data.len() && line.as_bytes() == &data[from..end] {
                passed += 1;
            } else {
                failed += 1;
                wrong += 1;
                if wrong <= 3 {
                    println!("wrong: {}", line);
                    if from < data.len() {
                        println!("   not: {}", String::from_utf8_lossy(&data[from..end]));
                    }
                }
            }
            from = end + 1;
        }
        println!("{:<28} {:>8} cases, {} wrong", cases::NAMES[number], lines.len(), wrong);
    }
    if from < data.len() {
        println!("the file has more lines than there are cases");
        failed += 1;
    }
    println!("vector_test: {} passed, {} failed", passed, failed);
    if failed != 0 || passed < 2 {
        std::process::exit(1);
    }
}
