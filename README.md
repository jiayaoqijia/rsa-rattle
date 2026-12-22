<p align="center">
  <img src="docs/logo.svg" width="112" alt="" />
</p>

<h1 align="center">rsa-rattle</h1>

<p align="center">
  <strong>RSA signatures of RFC 8017, PKCS#1 v1.5 and PSS, proved correct</strong>
  <br />
  The Rust crate <a href="https://github.com/RustCrypto/RSA"><code>rsa</code></a>, rewritten in <a href="https://github.com/anthropics/rattle">Rattle</a>
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/proofs-machine--checked-brightgreen" alt="proofs: machine-checked" /></a>
  <img src="https://img.shields.io/badge/unsafe-none-brightgreen" alt="unsafe: none" />
  <img src="https://img.shields.io/badge/axioms-none-brightgreen" alt="axioms: none" />
  <a href="#tests"><img src="https://img.shields.io/badge/tested%20against%20rsa%200.10.0-5%2C636%20cases-blue" alt="tested against rsa 0.10.0: 5,636 cases" /></a>
  <img src="https://img.shields.io/badge/constant%20time-signing%2C%20in%20the%20source-yellow" alt="constant time: signing, in the source" />
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C%20unaudited-orange" alt="status: research, unaudited" /></a>
</p>

<p align="center">
  <a href="https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56"><img src="https://img.shields.io/badge/Rattle-3237c1496-blue?logo=anthropic&amp;logoColor=white" alt="Rattle: 3237c1496" /></a>
  <a href="https://github.com/RustCrypto/RSA"><img src="https://img.shields.io/badge/port%20of-rsa-dea584?logo=rust&amp;logoColor=white" alt="port of: rsa" /></a>
  <img src="https://img.shields.io/badge/platform-x86--64%20Linux-555555?logo=linux&amp;logoColor=white" alt="platform: x86-64 Linux" />
  <a href="#use-it-with-an-ai-model"><img src="https://img.shields.io/badge/AI%20skill-included-d97757?logo=claude&amp;logoColor=white" alt="AI skill: included" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-a42e2b?logo=gnu&amp;logoColor=white" alt="license: GPL-3.0" /></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#formal-verification">Formal verification</a> &middot;
  <a href="#what-it-took">What it took</a> &middot;
  <a href="#design">Design</a> &middot;
  <a href="#api">API</a> &middot;
  <a href="#tests">Tests</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#use-it-with-an-ai-model">AI skill</a> &middot;
  <a href="#faq">FAQ</a>
</p>

---

> [!WARNING]
> **This is a research project, and it isn't ready for production.** Rattle is itself a research preview, and nobody
> has audited this code for security.

> [!IMPORTANT]
> **Proved:** signing and checking with PKCS#1 v1.5 and PSS, MGF1, the conversions between numbers and bytes, and the
> checks of keys, errors included, against definitions written from RFC 8017. **Only tested:** that the results are also
> those of the Rust crate, in 5,636 cases.
> **Timing:** in the source, signing doesn't branch or read memory by the bits of the key: it takes every bit of the
> words of `d`, reads its whole table of 16 powers each time, and undoes a subtraction by a mask. How many words `d`
> has does show, and `from_components` isn't written that way. That the compiled program keeps to it is neither proved
> nor measured. Signing isn't blinded and doesn't use the primes, so it is up to 3.4 times slower than the crate.
> **Check signatures with it; don't sign with keys that matter.**
> **Missing:** key generation, encryption, PEM and DER, and random salts. [The list](#what-is-missing).

`rsa` is RustCrypto's RSA. Its main use is to check a signature: a certificate, a JSON Web Token, a package. It signs
too, with PKCS#1 v1.5 or PSS, and it checks a key before it takes it. Here it is proved that checking says yes exactly
for the signatures that RFC 8017 accepts, that a signature is the one that RFC 8017 computes, and that a key is taken
or refused with the same error as the crate's checks give.

```rust
use rsa::{BoxedUint, Hash, Pkcs1v15Sign, PrivateKey, Pss};

let key = PrivateKey::from_components(n, e, d, vec![p, q])?;     // checked as the crate checks it
let public = key.to_public_key();
let hashed = Hash::Sha256.digest(b"a message");

let sig = Pkcs1v15Sign::new(Hash::Sha256).sign(&key, &hashed)?;
Pkcs1v15Sign::new(Hash::Sha256).verify(&public, &hashed, &sig)?;

let sig = Pss::new(Hash::Sha256).sign_with_salt(&key, &hashed, &salt)?;  // the salt is yours to choose
Pss::new(Hash::Sha256).verify(&public, &hashed, &sig)?;
```

| Claim | Basis |
|:--|:--|
| `verify` says yes exactly if the signature is valid by RFC 8017, for every key, digest and signature | **Proved** |
| `sign` and `sign_with_salt` give the signature of RFC 8017, or the error of the crate | **Proved** |
| `PublicKey::new` and `PrivateKey::from_components` take a key exactly if it passes the checks of the crate, and give the same error otherwise | **Proved**, from the checks as they are written in the crate |
| Nothing panics or reads memory that it shouldn't | **Proved** |
| It gives the same results as the Rust crate, in 5,636 cases | **Tested** |
| It checks a 2048-bit signature in 0.6 to 1 times the time the crate takes, and signs in 1.9 to 3.4 times as long | **Measured**, on one busy machine |
| In the source, signing doesn't branch, loop or read memory by the private key | **Written so**, and checked by reading; not proved |
| The compiled program takes the same time for every key | **Neither proved nor measured** |

The Rust crate is widely used. On 23 December 2026, crates.io counted 319 million downloads of it and 1,523 crates
that depend on it.

## Features

- **Proved from RFC 8017.** The contracts speak of numbers and lists of bytes, as the RFC does: I2OSP, OS2IP, RSASP1,
  RSAVP1, EMSA-PKCS1-v1_5, EMSA-PSS and MGF1.
- **PKCS#1 v1.5** signing and checking, with the DigestInfo prefix of SHA-224, SHA-256, SHA-384 or SHA-512, or without
  one.
- **PSS**, with a salt of any length, and checking with a given length of the salt or with any.
- **The checks of keys** of `PublicKey::new`, `new_with_size_limits` and `PrivateKey::from_components`, with the same
  errors.
- **SHA-224, SHA-256, SHA-384 and SHA-512**, proved against FIPS 180-4 in openssl-rattle.
- **The interface of the Rust crate**, with the same names where it can. [Below](#what-is-different) says where not.

## Quickstart

You need x86-64 Linux with AVX2, gcc, Python 3 and [Bazelisk](https://bazel.build/install/bazelisk), installed as
`bazel`. Rattle has no package manager and no binary release, so build its compiler from source first. That takes four
to six hours, needs [rustup](https://rustup.rs) and 32 GiB of memory, and has to be done once. Rattle's
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source)
says more.

```bash
# Rattle, at the commit that this repository is proved with
git clone https://github.com/anthropics/rattle.git
git -C rattle checkout 3237c1496
(cd rattle/antt && rustup target add x86_64-unknown-linux-musl)
(cd rattle/rattle && ./bootstrap.sh)
```

Then get this repository beside it:

```bash
git clone https://github.com/jiayaoqijia/rsa-rattle.git
cd rsa-rattle
```

Check every proof, run the example, and compare with the Rust crate:

```bash
bazel build //...
bazel run //example

# Write what the Rust crate gives for each test case. This needs only Rust.
mkdir -p tests/vectors
cargo run --release --manifest-path tests/oracle/Cargo.toml > tests/vectors/rsa.txt

# Compare the proved program with it
bazel run //tests/vector_test -- $PWD/tests/vectors/rsa.txt
```

The first build also checks the proofs of Rattle's standard library, which took about half an hour on 8 cores. This
library's own proofs, with those of `digits`, `sha256` and `sha512`, take about fifteen minutes more.

### In your own project

Add both modules to your `MODULE.bazel`, with the paths of your checkouts:

```starlark
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "../rattle/rattle")

bazel_dep(name = "rsa_rattle")
local_path_override(module_name = "rsa_rattle", path = "../rsa-rattle")
```

and depend on the library in your `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "app",
    deps = [
        "@rattle//library/std",
        "@rsa_rattle//rsa",
    ],
)
```

## Formal verification

`bazel build` checks the proof of every contract, and makes no executable if one fails. The contracts rest on these
definitions, from [`rsa/specs/Lib.antt`](rsa/specs/Lib.antt). `×` means "and", and `k` is the length of the modulus
in bytes, `octets w` for a modulus of `w` bits:

```
i2osp x len = the len bytes of x, the highest first                    -- section 4.1
os2ip bytes = the number that the bytes write, the highest first       -- section 4.2
rsa x e n   = x ^ e % n                                                -- RSASP1 and RSAVP1

pkcs1v15_em t k = 0 ∷ 1 ∷ (replicate (k - length t - 3) 255 ++ 0 ∷ t) -- EMSA-PKCS1-v1_5, t = prefix ++ digest

Pkcs1v15Accepts n e w t sig =                                         -- section 8.2.2
    (length sig ≡ octets w) × (os2ip sig < n) × (length t + 11 ≤ octets w)
    × (i2osp (rsa (os2ip sig) e n) (octets w) ≡ pkcs1v15_em t (octets w))

pss_em h m_hash salt len bits =                                        -- EMSA-PSS-ENCODE, section 9.1.1
    clear_top (xor (replicate (len - length salt - hash_len h - 2) 0 ++ 1 ∷ salt)
                   (mgf1 h (pss_h h m_hash salt) (len - hash_len h - 1)))
              (8 * len - bits)
    ++ pss_h h m_hash salt ++ [ 188 ]

PssAccepts h n e w m_hash sig salt_len =                               -- section 8.1.2
    (length m_hash ≡ hash_len h) × (length sig ≡ octets w) × (os2ip sig < n)
    × (rsa (os2ip sig) e n < 256 ^ em_len w)
    × PssConsistent h m_hash (i2osp (rsa (os2ip sig) e n) (em_len w)) (em_bits w) salt_len
```

`PssConsistent` is EMSA-PSS-VERIFY from step 3 on: the length, the trailer `0xbc`, the cleared top bits, then DB from
MGF1, the zeros and the 1 before the salt, and H again from the salt. With no length of the salt, the salt starts
after the first 1. `hash` is SHA-2 by the definitions of FIPS 180-4.

And these are some of the contracts, from [`rsa/src`](rsa/src):

```rust
pub fn verify(&self, key: &PublicKey, hashed: &[u8], sig: &[u8]) -> Result<()>      // of Pkcs1v15Sign
    ensures hashed { (result ≡ Err types.InputNotHashed) ↔ (specs.not_hashed self.now.0 hashed.now ≡ true) }
    ensures accepts {
        (result ≡ Ok tt)
          ↔ (specs.not_hashed self.now.0 hashed.now ≡ false)
            × specs.Pkcs1v15Accepts key.now.0 key.now.1 key.now.2 (self.now.1 ++ hashed.now) sig.now
    }
    ensures { (result ≡ Ok tt) ⊎ (result ≡ Err types.InputNotHashed) ⊎ (result ≡ Err types.Verification) }

pub fn verify(&self, key: &PublicKey, hashed: &[u8], sig: &[u8]) -> Result<()>      // of Pss
    ensures {
        (result ≡ Ok tt)
          ↔ specs.PssAccepts self.now.0 key.now.0 key.now.1 key.now.2 hashed.now sig.now self.now.1
    }
    ensures { (result ≡ Ok tt) ⊎ (result ≡ Err types.Verification) }

pub fn sign_with_salt(&self, key: &PrivateKey, hashed: &[u8], salt: &[u8]) -> Result<Vec<u8>>
    ensures { result ≡ specs.pss_sign self.now.0 key.now.0 key.now.1 key.now.2 key.now.3 hashed.now salt.now }

pub fn from_components(n: BoxedUint, e: BoxedUint, d: BoxedUint, primes: Vec<BoxedUint>) -> Result<PrivateKey>
    ensures { (w : ℕ) → specs.IsWidth w n → specs.forget result ≡ specs.private_key_check n e d w primes }
```

A public key keeps, as its invariant, that its modulus is odd and has `bits` bits. So `key.now.2` above is the width
of the modulus.

```mermaid
flowchart LR
    src["<b>rsa/src</b><br/>code with contracts"] --> rattle["<b>rattle</b><br/>the compiler"]
    specs["<b>rsa/specs</b><br/>RFC 8017"] --> rattle
    digits["<b>digits</b><br/>numbers, proved"] --> rattle
    sha["<b>sha256, sha512</b><br/>FIPS 180-4, proved"] --> rattle
    rattle --> goals["proof goals"]
    goals --> antt{"<b>AnTT</b><br/>the proof checker"}
    proofs["<b>rsa/proofs</b><br/>answers to the goals"] --> antt
    antt -- "each goal is proved" --> exe["x86-64 executable"]
    antt -- "a goal is open" --> stop["no executable"]
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    classDef bad fill:#ffe3e3,stroke:#c92a2a,color:#1b1b1b
    class exe good
    class stop bad
```

### What is proved

| Function | Promise |
|:--|:--|
| `Pkcs1v15Sign::verify` | `Ok` exactly if `Pkcs1v15Accepts`; `InputNotHashed` exactly if the digest has the wrong length; else `Verification` |
| `Pkcs1v15Sign::sign` | `pkcs1v15_sign`: `InputNotHashed`, `MessageTooLong`, or RSASP1 of the encoding as `k` bytes |
| `Pss::verify` | `Ok` exactly if `PssAccepts`, else `Verification` |
| `Pss::sign_with_salt` | `pss_sign`: the signature of EMSA-PSS-ENCODE with this salt, or the error |
| `PublicKey::new`, `new_with_size_limits` | `public_key_check`: the checks and errors of the crate, in its order |
| `PrivateKey::from_components` | `private_key_check`: the checks of the crate's `from_components` and `validate`, in its order |
| `n`, `e`, `d`, `size`, `to_public_key` | The parts of the key, and `k` |
| `Pkcs1v15Sign::new`, `new_unprefixed`, `Pss::new`, `new_with_salt` | The length of the digest, and the DER prefix of RFC 8017 for each hash |
| `Hash::digest`, `output_size` | SHA-2 of FIPS 180-4, and its length |
| `BoxedUint::from_be_slice_vartime`, `from_u64`, `bits`, `is_zero`, `is_odd` | The number that the bytes write, and its width |

Inside, `mgf1`, `xor`, `pow_mod`, `to_octets` and the encodings have contracts of their own, which the ones above use.
Signing checks that `s ^ e % n` gives the encoding back before it returns, as the crate does, and gives `Internal` if
not.

Nothing panics. Every call ends. Keys of 2<sup>32</sup> bits or more are refused with `ModulusTooLarge`.

### What the proofs rest on

> [!NOTE]
> Formal verification is never absolute. It moves the trust from the code to a smaller set of things.

- **The definitions and the contracts.** A proof shows that the code does what they say, not that they say what you
  want. They are the part to review: the ones in [`rsa/src`](rsa/src), and the definitions in
  [`rsa/specs/Lib.antt`](rsa/specs/Lib.antt), about 200 lines. The checks of keys follow the crate's code, not a
  standard.
- **Rattle.** The proof is as good as AnTT's checker, the front end that reads the source, the contracts of the
  standard library, and the model of the processor and of Linux. Rattle's [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
  lists these, with the holes that are known.
- **The whole program.** Rattle gives its guarantee to an executable, and the contracts of a library hold in one that
  it has verified. [`tests/vector_test`](tests/vector_test) is such a program.

The proofs say nothing about how long a call takes, and here it depends on the values. Nor do they say that a key is
secure: a key of 1024 bits passes the checks, as in the crate.

[SOUNDNESS.md](SOUNDNESS.md) has the whole list.

## What it took

Lines, without comments and blank ones:

| Part | Code | Contracts and specification | Proofs |
|:--|--:|--:|--:|
| `rsa` | 584 | 277 | 936 |
| `digits`, from [crypto-bigint-rattle](https://github.com/jiayaoqijia/crypto-bigint-rattle) | 1,209 | 580 | 5,725 |
| `sha256`, from [openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle) | 213 | 148 | 939 |
| `sha512`, from [openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle) | 276 | 182 | 1,086 |

The numbers, with Montgomery's powers, came with their proofs from the port of `num-bigint`, by way of the port of
`crypto-bigint`, which added the power for a secret exponent. The hashes came from the port of OpenSSL. What is new is RFC 8017. The longest proofs are those of PSS: that the code finds DB and the salt
where the RFC says, and that checking with any length of the salt finds the same salt as the definition does.

## Design

A `BoxedUint` is a `digits` number: limbs of 64 bits, the lowest first, with no zero at the top. A key keeps its
modulus, its exponents and the width of its modulus.

```mermaid
flowchart LR
    sig["signature"] --> os2ip["<b>OS2IP</b>"]
    os2ip --> vp["<b>RSAVP1</b><br/>s ^ e % n"]
    vp --> i2osp["<b>I2OSP</b><br/>k bytes"]
    i2osp --> em["EM"]
    digest["digest"] --> enc["<b>EMSA-PKCS1-v1_5</b><br/>prefix and padding"]
    enc --> cmp{"the same?"}
    em --> cmp
    em --> pss["<b>EMSA-PSS-VERIFY</b><br/>MGF1, DB, salt, H"]
    digest --> pss
    cmp --> ok["Ok or Verification"]
    pss --> ok
    classDef step fill:#d0ebff,stroke:#1971c2,color:#1b1b1b
    classDef done fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    class os2ip,vp,i2osp,enc,pss step
    class ok done
```

Signing goes the other way, with `m ^ d % n`. It uses neither the primes nor the Chinese remainder theorem, which is
why it is slower than the crate. The power comes from `digits::constant::power_mod_secret`, shared with
[crypto-bigint-rattle](https://github.com/jiayaoqijia/crypto-bigint-rattle): it first writes `m^0` to `m^15` in
Montgomery's form into a table, then for each group of 4 bits of `d`, from the top, squares 4 times and multiplies by
the row of that group, which it reads by going over all 16 rows and keeping one by a mask. Every word of `d` is read,
zeros too, and the result keeps as many words as `n`, so the bytes of the signature are written from all of them. Only
then is a copy trimmed, to check the signature with `e`, which is public. Checking keeps the faster code, since a
signature, a key and a digest are public.

## API

| Part | Available |
|:--|:--|
| `PublicKey` | `new`, `new_with_size_limits`, `n`, `e`, `size`, and `MIN_SIZE` and `MAX_SIZE` |
| `PrivateKey` | `from_components`, `n`, `e`, `d`, `size`, `to_public_key` |
| `Pkcs1v15Sign` | `new`, `new_unprefixed`, `sign`, `verify`, and its fields `hash_len` and `prefix` |
| `Pss` | `new`, `new_with_salt`, `sign_with_salt`, `verify`, and its fields `hash` and `salt_len` |
| `Hash` | `Sha224`, `Sha256`, `Sha384`, `Sha512`, `output_size`, `digest` |
| `BoxedUint` | `from_be_slice_vartime`, `from_u64`, `bits`, `is_zero`, `is_odd` |
| `Error`, `Result` | The errors that these give, with the crate's names |

### What is missing

- Key generation, `from_p_q`, `from_primes`, and finding the primes from `d` when `from_components` gets none. Here
  it gives `NprimesTooSmall`.
- Encryption and decryption: OAEP and PKCS#1 v1.5 encryption.
- `precompute`, the Chinese remainder theorem, and blinding.
- Random salts and generators: PSS signs with the salt that you give.
- `SigningKey`, `VerifyingKey`, and the traits of `signature` and `digest`.
- PEM and DER, `pkcs1` and `pkcs8`.
- Hashes other than SHA-2, such as SHA-1 and SHA-3.
- `hazmat`, `serde`, `zeroize`, and a `no_std` build.

### What is different

- **Only signing is written for constant time**, and only in the source. It isn't blinded, as the box above says.
- The hash is a value of the enum `Hash`, where the crate takes a type: `Pkcs1v15Sign::new(Hash::Sha256)` for
  `Pkcs1v15Sign::new::<Sha256>()`.
- PSS signs by `sign_with_salt(&key, hashed, salt)`, where the crate takes a generator and draws the salt from it.
  Checking with any length of the salt is `Pss { hash, salt_len: None }`.
- `sign` and `verify` are methods of the scheme, where the crate has `key.sign(scheme, hashed)` and
  `key.verify(scheme, hashed, sig)`.
- `new_with_size_limits` takes the least and the most bits, where the crate takes a range.
- `BoxedUint` is this library's own, with what keys need. The crate uses that of `crypto-bigint`.
- A modulus of 2<sup>32</sup> bits or more is refused with `ModulusTooLarge`. The crate's limit of 8192 bits is in
  `new`; `new_with_size_limits` can ask for more.

## Use it with an AI model

[`skills/rsa-rattle`](skills/rsa-rattle/SKILL.md) is a skill for Claude Code and other tools that read
[Agent Skills](https://agentskills.io). It tells the model how to add the library to a project, what each function
promises, and how to use that in a proof. In Claude Code:

```
/plugin marketplace add jiayaoqijia/rsa-rattle
/plugin install rsa-rattle@rsa-rattle
```

Or copy the folder into your tool's folder of skills:

```bash
mkdir -p ~/.claude/skills
cp -r skills/rsa-rattle ~/.claude/skills/
```

Then ask for what you need, for example:

> Check a PKCS#1 v1.5 signature of a file with SHA-256, and prove that the program prints "valid" only for a signature
> that RFC 8017 accepts.

Rattle's own [two skills](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills)
help with the language and its proofs, so install them too.

## Layout

| Folder | Contents |
|:--|:--|
| [`rsa/src`](rsa/src) | The code, with its contracts |
| [`rsa/specs`](rsa/specs) | The definitions of RFC 8017, and lemmas |
| [`rsa/proofs`](rsa/proofs) | The proofs |
| [`digits`](digits) | Numbers as slices of limbs, with their proofs, from num-bigint-rattle |
| [`sha256`](sha256), [`sha512`](sha512) | SHA-2, with its proofs, from openssl-rattle |
| [`example`](example) | Signing and checking, and `accepts` with a contract, to start from |
| [`skills`](skills) | The [skill for AI models](#use-it-with-an-ai-model) |
| [`tests/oracle`](tests/oracle) | A Rust program that writes what the Rust crate gives |
| [`tests/vector_test`](tests/vector_test) | The test cases and keys, and the proved program that compares |
| [`bench`](bench) | The benchmarks, here and in Rust |

## Tests

The same [source](tests/vector_test/src/cases.rs) is compiled with the Rust crate and with this library. It goes over
5,636 cases and writes a line about each, and the proved program compares its lines with those of the Rust crate
0.10.0. Each line names the result, or the error. There are four keys, of 1024, 2048, 1025 and 1100 bits, the last
with three primes and `e = 3`.

- 864 public keys: each modulus, one less, half of one and none, with 9 exponents from 0 to 2<sup>64</sup> - 1 and 6
  sizes allowed
- 40 private keys: each key, and one with a wrong `d`, `e`, prime, number of primes or modulus
- 340 signatures with PKCS#1 v1.5, by every hash and without a prefix, with digests of the right and the wrong length
  and inputs too long
- 2,040 checks of them: as signed, with a bit changed in the signature or the digest, with another hash, a byte longer,
  and the modulus as the signature
- 336 signatures with PSS, with salts of 0, 1 and 20 bytes, as long as the digest, the longest that fits and one longer
- 2,016 checks of them: with the length of the salt, with any, with one more, and changed as above

The [quickstart](#quickstart) has the commands.

<details>
<summary><b>Planted bugs</b></summary>

A contract that is too weak can still be proved. So bugs were planted in the proved code, one at a time, and the build
had to refuse each with a goal of the contract left open, or a proof that fails over a value. All 17 below count. Where
the planted bug sat under an answer written by hand, that answer was taken out for the run, so that the refusal shows
the goal itself. After each, the originals were restored and built again with exit status 0.

| Planted bug | Refused at |
|---|---|
| `to_octets` writes the low byte first | `returns` of `to_octets` |
| `from_be_slice_vartime` reads the low byte first | `returns` of `from_be_slice_vartime` |
| MGF1 repeats a byte of its counter | the `i2osp` of the counter |
| MGF1 makes one block too few | the start of its loop |
| the masked bytes are or-ed, not xor-ed | the bytes of the mask, over `bit_or` |
| clearing the top bits clears one more | `returns` of the clearing |
| counting the leading zeros counts ones too | the invariant of its loop, and `returns` |
| PKCS#1 v1.5 pads with `0xfe` | the padding, `255 ≟ 254` |
| PKCS#1 v1.5 verification takes `s` at or above `n` | `returns-clause-accepts` of `verify` |
| PSS ends with `0xbd` | the trailer byte, over 189 |
| PSS puts the salt a byte late | the proof of the encoded message |
| a public key forgets the largest size | `returns` of `new_with_size_limits` |
| `from_components` skips the check of `d` | `returns` of `from_components` |
| `sign_number` skips its check of the result | `returns` of `sign_number` |
| signing raises to `e` in place of `d` | `returns` of `sign_number`, with every answer left in place |
| the secret power fills row 0 of its table with the base, not 1 | the proof of the table, with every answer left in place |
| the secret power leaves its result in Montgomery's form | `returns` of `power_mod_secret`, with every answer left in place |

One more doesn't count: writing the signature's bytes the lowest first was refused only because an answer no longer
fitted ("has no field"), and with that answer taken out the goal stays open for right code too.

</details>

## Benchmarks

One call, and the lower the better. `Rust` is `rsa` 0.10.0, compiled by rustc 1.97 with LTO. Rattle always assumes a
processor with AVX2, and the last column lets rustc assume it too. The key has 2048 bits, and the hash is SHA-256.

| Operation | This crate | Rust | Rust with AVX2 |
|:--|--:|--:|--:|
| SHA-256 of 1 KiB | 5.36 µs | 11.2 µs | 9.77 µs |
| PKCS#1 v1.5 sign | 6.48 ms | 5.70 ms | 3.48 ms |
| PKCS#1 v1.5 verify | 53.7 µs | 150 µs | 94.8 µs |
| PSS sign | 6.73 ms | 2.05 ms | 1.96 ms |
| PSS verify | 98.8 µs | 157 µs | 99.0 µs |

Measured on an Intel Xeon at 2.2 GHz with 32 cores, while other programs kept it busy (a load of 20 to 45), so the
numbers vary by up to two times from run to run. Each is the least of 5 runs.

Checking is about as fast as the crate's, since `e` is small and both multiply in Montgomery's form. Signing here
raises to `d` modulo `n` over every bit of `d`'s words, in windows of 4 bits, with the whole table read each time;
the crate works modulo each prime, with numbers of half the size, and blinds.

`cargo run --release --manifest-path bench/rust/Cargo.toml` and `bazel run //bench` time the same source.

## FAQ

### Is it ready for production?

No. Rattle is a research preview, and this code has had no security audit and has no users yet.

### Can I check signatures with it?

That is what it is proved for. A signature, a key and a digest are public, so the time it takes leaks nothing. The
proof says that `verify` agrees with RFC 8017; whether you trust the key is up to you.

### Can I sign with it?

Not with keys that matter. In the source, signing doesn't branch or read memory by `d`, but nothing proves or
measures that the compiled program keeps to it, and the key isn't blinded. See [SOUNDNESS.md](SOUNDNESS.md) for why
this matters.

### Can I use it from Rust or C?

No. Rattle looks like Rust, but it's a language of its own, and there is no C interface. Use `rsa` there.

### Do I have to read the proofs?

No. Each build checks them, and refuses a proof with a hole or with an axiom that the build file doesn't list. None
is listed here. Read the contracts in `src` and the definitions in `specs`.

### What happens if I change the code?

The build fails until the proofs fit again. `bazel run //rsa:rsa.dev` is faster than a build and lists the goals that
are open, but it gives no verdict.

### Why is there no CI badge?

There is no CI. Checking the proofs needs a large machine, so each version is built and tested on a Linux machine
before it is pushed.

## Security

Nobody has audited this code. If you think that you have found a security bug, please report it
[privately](https://github.com/jiayaoqijia/rsa-rattle/security/advisories/new), and not in a public issue.
[SECURITY.md](SECURITY.md) says what counts as one. A contract that is proved but says the wrong thing does.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says what a change needs.

## License and credits

rsa-rattle is free software under the [GNU General Public License, version 3](LICENSE). You may use, study, change and
share it. If you distribute a program that contains it, that program has to be under a compatible license, with its
source.

The interface follows [`rsa`](https://github.com/RustCrypto/RSA), which is under the MIT or Apache-2.0 license, as you
choose. Its authors have no part in this port. [THIRD_PARTY.md](THIRD_PARTY.md) says what comes from where.

The layout of this page follows [mlkem-native](https://github.com/pq-code-package/mlkem-native) and
[ETH2030](https://github.com/alt-research/eth2030).
