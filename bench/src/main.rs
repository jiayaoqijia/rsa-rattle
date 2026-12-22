// Copyright 2026 The rsa-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

mod keys;
mod times;

use rsa::{BoxedUint, Hash, Pkcs1v15Sign, PrivateKey, PublicKey, Pss};

struct Side;

impl times::Shim for Side {
    type Private = PrivateKey;
    type Public = PublicKey;

    fn load(n: &[u8], e: u64, d: &[u8], p: &[u8], q: &[u8]) -> PrivateKey {
        let number = |bytes: &[u8]| BoxedUint::from_be_slice_vartime(bytes);
        PrivateKey::from_components(number(n), BoxedUint::from_u64(e), number(d), vec![number(p), number(q)]).unwrap()
    }

    fn public(key: &PrivateKey) -> PublicKey {
        key.to_public_key()
    }

    fn digest(bytes: &[u8]) -> Vec<u8> {
        Hash::Sha256.digest(bytes)
    }

    fn pkcs1v15_sign(key: &PrivateKey, hashed: &[u8]) -> Vec<u8> {
        Pkcs1v15Sign::new(Hash::Sha256).sign(key, hashed).unwrap()
    }

    fn pkcs1v15_verify(key: &PublicKey, hashed: &[u8], sig: &[u8]) -> bool {
        Pkcs1v15Sign::new(Hash::Sha256).verify(key, hashed, sig).is_ok()
    }

    fn pss_sign(key: &PrivateKey, hashed: &[u8], salt: &[u8]) -> Vec<u8> {
        Pss::new(Hash::Sha256).sign_with_salt(key, hashed, salt).unwrap()
    }

    fn pss_verify(key: &PublicKey, hashed: &[u8], sig: &[u8]) -> bool {
        Pss::new(Hash::Sha256).verify(key, hashed, sig).is_ok()
    }
}

fn main() {
    times::all::<Side>();
}
