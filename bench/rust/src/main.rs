// Copyright 2026 The rsa-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

use rsa::{BoxedUint, Pkcs1v15Sign, PrivateKey, PublicKey, Pss};
use sha2::{Digest, Sha256};
use std::convert::Infallible;

#[path = "../../src/keys.rs"]
mod keys;
#[path = "../../src/times.rs"]
mod times;

/// Gives the salt first, then bytes for blinding.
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

struct Side;

impl times::Shim for Side {
    type Private = PrivateKey;
    type Public = PublicKey;

    fn load(n: &[u8], e: u64, d: &[u8], p: &[u8], q: &[u8]) -> PrivateKey {
        let number = |bytes: &[u8]| BoxedUint::from_be_slice_vartime(bytes);
        PrivateKey::from_components(number(n), BoxedUint::from(e), number(d), vec![number(p), number(q)]).unwrap()
    }

    fn public(key: &PrivateKey) -> PublicKey {
        key.to_public_key()
    }

    fn digest(bytes: &[u8]) -> Vec<u8> {
        Sha256::digest(bytes).to_vec()
    }

    fn pkcs1v15_sign(key: &PrivateKey, hashed: &[u8]) -> Vec<u8> {
        key.sign_with_rng(&mut Given { bytes: Vec::new(), state: 3 }, Pkcs1v15Sign::new::<Sha256>(), hashed).unwrap()
    }

    fn pkcs1v15_verify(key: &PublicKey, hashed: &[u8], sig: &[u8]) -> bool {
        key.verify(Pkcs1v15Sign::new::<Sha256>(), hashed, sig).is_ok()
    }

    fn pss_sign(key: &PrivateKey, hashed: &[u8], salt: &[u8]) -> Vec<u8> {
        let scheme = Pss { blinded: false, digest: Sha256::new(), salt_len: Some(salt.len()) };
        key.sign_with_rng(&mut Given { bytes: salt.to_vec(), state: 3 }, scheme, hashed).unwrap()
    }

    fn pss_verify(key: &PublicKey, hashed: &[u8], sig: &[u8]) -> bool {
        key.verify(Pss::<Sha256>::new(), hashed, sig).is_ok()
    }
}

fn main() {
    times::all::<Side>();
}
