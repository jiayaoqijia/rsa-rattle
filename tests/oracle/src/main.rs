// Copyright 2026 The rsa-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

//! Writes what the Rust crate `rsa` 0.10.0 gives for each case of `tests/vector_test/src/cases.rs`, one line for each
//! case.

use rsa::{BoxedUint, Pkcs1v15Sign, PrivateKey, PublicKey, Pss};
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use std::convert::Infallible;
use std::io::Write;

#[path = "../../vector_test/src/cases.rs"]
mod cases;
#[path = "../../vector_test/src/keys.rs"]
mod keys;

use cases::Parts;

/// Gives the salt first, then bytes for blinding. The crate takes the salt of PSS from its generator, and blinding
/// doesn't change a signature.
struct Given {
    bytes: Vec<u8>,
    state: u64,
}

impl rand_core::TryRng for Given {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.try_next_u64()? as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.state = self.state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        Ok(self.state >> 1)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for b in dst.iter_mut() {
            *b = if self.bytes.is_empty() { self.try_next_u64()? as u8 } else { self.bytes.remove(0) };
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for Given {}

fn number(bytes: &[u8]) -> BoxedUint {
    BoxedUint::from_be_slice_vartime(bytes)
}

fn private_key(parts: &Parts) -> Result<PrivateKey, String> {
    let primes = parts.primes.iter().map(|p| number(p)).collect();
    PrivateKey::from_components(number(&parts.n), BoxedUint::from(parts.e), number(&parts.d), primes)
        .map_err(|e| format!("{:?}", e))
}

fn pkcs1v15(hash: usize) -> Pkcs1v15Sign {
    match hash {
        0 => Pkcs1v15Sign::new::<Sha224>(),
        1 => Pkcs1v15Sign::new::<Sha256>(),
        2 => Pkcs1v15Sign::new::<Sha384>(),
        3 => Pkcs1v15Sign::new::<Sha512>(),
        _ => Pkcs1v15Sign::new_unprefixed(),
    }
}

fn pss<D: Digest>(salt_len: Option<usize>) -> Pss<D> {
    Pss { blinded: false, digest: D::new(), salt_len }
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
        let n = number(n);
        let e = BoxedUint::from(e);
        let key = match limits {
            None => PublicKey::new(n, e),
            Some((min, max)) => PublicKey::new_with_size_limits(n, e, min..=max),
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
        let mut rng = Given { bytes: Vec::new(), state: 7 };
        key.sign_with_rng(&mut rng, pkcs1v15(hash), hashed).map_err(|e| format!("{:?}", e))
    }

    fn pkcs1v15_verify(parts: &Parts, hash: usize, hashed: &[u8], sig: &[u8]) -> String {
        match private_key(parts) {
            Ok(key) => text(key.to_public_key().verify(pkcs1v15(hash), hashed, sig)),
            Err(e) => e,
        }
    }

    fn pss_sign(parts: &Parts, hash: usize, hashed: &[u8], salt: &[u8]) -> Result<Vec<u8>, String> {
        let key = private_key(parts)?;
        let mut rng = Given { bytes: salt.to_vec(), state: 7 };
        let len = Some(salt.len());
        let signed = match hash {
            0 => key.sign_with_rng(&mut rng, pss::<Sha224>(len), hashed),
            1 => key.sign_with_rng(&mut rng, pss::<Sha256>(len), hashed),
            2 => key.sign_with_rng(&mut rng, pss::<Sha384>(len), hashed),
            _ => key.sign_with_rng(&mut rng, pss::<Sha512>(len), hashed),
        };
        signed.map_err(|e| format!("{:?}", e))
    }

    fn pss_verify(parts: &Parts, hash: usize, salt_len: Option<usize>, hashed: &[u8], sig: &[u8]) -> String {
        let key = match private_key(parts) {
            Ok(key) => key.to_public_key(),
            Err(e) => return e,
        };
        text(match hash {
            0 => key.verify(pss::<Sha224>(salt_len), hashed, sig),
            1 => key.verify(pss::<Sha256>(salt_len), hashed, sig),
            2 => key.verify(pss::<Sha384>(salt_len), hashed, sig),
            _ => key.verify(pss::<Sha512>(salt_len), hashed, sig),
        })
    }
}

fn main() {
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for number in 0..cases::GROUPS {
        for line in cases::group::<Side>(number) {
            writeln!(out, "{line}").unwrap();
        }
    }
    out.flush().unwrap();
}
