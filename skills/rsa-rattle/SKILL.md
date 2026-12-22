---
name: rsa-rattle
description: "Use rsa-rattle, proved RSA signatures of RFC 8017 for Rattle. Use when Rattle code (.rt files) has to check or make an RSA signature with PKCS#1 v1.5 or PSS and SHA-224, SHA-256, SHA-384 or SHA-512, or take an RSA key from its numbers; when porting Rust code that uses the `rsa` crate for signatures; or when a proof has to say which signatures are valid."
license: GPL-3.0-only
---

# rsa-rattle

`PublicKey`, `PrivateKey`, `Pkcs1v15Sign`, `Pss`, `Hash` and `BoxedUint`. The contracts are proved from definitions
written from RFC 8017, so your own proofs can build on them.

**Timing is not proved.** In the source, signing doesn't branch or index by the key, but nobody has proved or measured
that the compiled program keeps to it, and signing isn't blinded and doesn't use the primes. Check signatures with it.
Don't sign with keys that matter.

## Set up

Rattle builds on x86-64 Linux only. On another system, work in a Linux machine that has a built checkout of
[Rattle](https://github.com/anthropics/rattle). This library is proved with Rattle's commit `3237c1496`.

1. Look for a checkout of `rsa-rattle`. If there is none, clone `https://github.com/jiayaoqijia/rsa-rattle.git`
   beside the project.
2. Add this to the project's `MODULE.bazel`, with the real paths. Every module has to use the same `rattle`.

   ```starlark
   bazel_dep(name = "rattle")
   local_path_override(module_name = "rattle", path = "../rattle/rattle")

   bazel_dep(name = "rsa_rattle")
   local_path_override(module_name = "rsa_rattle", path = "../rsa-rattle")
   ```

3. Add `"@rsa_rattle//rsa"` to the `deps` of the target in `BUILD.bazel`, beside `"@rattle//library/std"`.

[`example`](../../example) is a whole program with a contract and its proof. Copy from it, since every build of the
library checks it.

## Call it

```rattle
use rsa::{BoxedUint, Hash, Pkcs1v15Sign, PrivateKey, PublicKey, Pss};

let n = BoxedUint::from_be_slice_vartime(&n_bytes);            // the highest byte first
let key = PublicKey::new(n, BoxedUint::from_u64(65537))?;     // 1024 to 8192 bits, as in the crate
let hashed = Hash::Sha256.digest(&message);

Pkcs1v15Sign::new(Hash::Sha256).verify(&key, &hashed, &sig)?;
Pss::new(Hash::Sha256).verify(&key, &hashed, &sig)?;           // the salt as long as the digest
Pss { hash: Hash::Sha256, salt_len: None }.verify(&key, &hashed, &sig)?;   // any salt

let private = PrivateKey::from_components(n, e, d, vec![p, q])?;
let sig = Pss::new(Hash::Sha256).sign_with_salt(&private, &hashed, &salt)?;
```

- **The hash is a value** of `Hash`, where the crate takes a type: `Pkcs1v15Sign::new(Hash::Sha256)`.
- **`sign` and `verify` are methods of the scheme**, and take the key.
- **PSS signs with the salt that you give**, by `sign_with_salt`. There is no generator.
- **`verify` takes the digest**, not the message. Hash it first with `Hash::digest`.
- `new_with_size_limits(n, e, min, max)` takes the least and the most bits, where the crate takes a range.
- `from_components` needs the primes. With none it gives `NprimesTooSmall`.

## Prove with it

A clause sees a `BoxedUint` as its number, a `PublicKey` as the triple of `n`, `e` and the width of `n` in bits, and a
`PrivateKey` as `n`, `e`, `d` and that width. A `Pkcs1v15Sign` is the pair of the length of the digest and the prefix,
and a `Pss` the pair of the hash and the length of the salt.

| Function | Promise |
|:--|:--|
| `Pkcs1v15Sign::verify` | `result ≡ Ok tt ↔ (specs.not_hashed self.now.0 hashed.now ≡ false) × specs.Pkcs1v15Accepts key.now.0 key.now.1 key.now.2 (self.now.1 ++ hashed.now) sig.now`, and the result is `Ok`, `InputNotHashed` or `Verification` |
| `Pss::verify` | `result ≡ Ok tt ↔ specs.PssAccepts self.now.0 key.now.0 key.now.1 key.now.2 hashed.now sig.now self.now.1`, and the result is `Ok` or `Verification` |
| `Pkcs1v15Sign::sign` | `result ≡ specs.pkcs1v15_sign key.now.0 key.now.1 key.now.2 key.now.3 self.now.0 (self.now.1 ++ hashed.now) hashed.now` |
| `Pss::sign_with_salt` | `result ≡ specs.pss_sign self.now.0 key.now.0 key.now.1 key.now.2 key.now.3 hashed.now salt.now` |
| `PublicKey::new` | For the width `w` of `n`, `specs.forget result ≡ specs.public_key_check n e w 1024 8192` |
| `PrivateKey::from_components` | For the width `w` of `n`, `specs.forget result ≡ specs.private_key_check n e d w primes` |
| `Pkcs1v15Sign::new(h)`, `Pss::new(h)` | `(Some (specs.hash_len h), specs.digest_prefix h)`, `(h, Some (specs.hash_len h))` |
| `Hash::digest` | `specs.hash h bytes`, SHA-2 of FIPS 180-4 |
| `BoxedUint::from_be_slice_vartime` | `specs.os2ip bytes` |

`Pkcs1v15Accepts n e w t sig` says: `sig` has `k = specs.octets w` bytes, its number is below `n`, `t` and 11 bytes fit
into `k`, and `specs.i2osp (specs.rsa (specs.os2ip sig) e n) k` is `specs.pkcs1v15_em t k`. The other definitions are
in [`rsa/specs/Lib.antt`](../../rsa/specs/Lib.antt). To use `verify` in a contract of your own, import the names in a
`ghost { from Rattle.rsa.specs use ... };` line, as [`example/src/main.rt`](../../example/src/main.rt) does.

Rattle's own [skills](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills) say
how to write the proofs.
