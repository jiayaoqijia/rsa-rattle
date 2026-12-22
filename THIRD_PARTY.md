# Third-party sources

What is new here is under the [GNU General Public License, version 3](LICENSE). This page lists what comes from
elsewhere, and whose terms still hold for it.

## The Rust crate `rsa`

By the RustCrypto Developers, under the [MIT](licenses/rsa/LICENSE-MIT) or [Apache-2.0](licenses/rsa/LICENSE-APACHE)
license, as you choose. Its source is at [RustCrypto/RSA](https://github.com/RustCrypto/RSA).

| Files | Follow |
|:--|:--|
| `rsa/src` | The interface of version 0.10.0: the names, the signatures, the checks of keys and what each function does |

The code inside is new. `tests/oracle` and `bench/rust` depend on the crate, and `cargo` downloads it. No copy of it is
in this repository.

## `digits`, from crypto-bigint-rattle and num-bigint-rattle

The package `digits`, with its code, contracts and proofs, is a copy of the one in
[crypto-bigint-rattle](https://github.com/jiayaoqijia/crypto-bigint-rattle), unchanged, by the same authors as this
repository and under the same license. That one came from
[num-bigint-rattle](https://github.com/jiayaoqijia/num-bigint-rattle), and adds a modulus whose top digits may be 0 and
the module `constant`, for secrets. `num-bigint-rattle` follows the interface of the Rust crate `num-bigint`, Copyright
(c) 2014 The Rust Project Developers, under the [MIT](licenses/num-bigint/LICENSE-MIT) or
[Apache-2.0](licenses/num-bigint/LICENSE-APACHE) license.

## `sha256` and `sha512`, from openssl-rattle

The packages `sha256` and `sha512`, with their code, contracts and proofs, are copies of `crypto/sha256` and
`crypto/sha512` in [openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle), unchanged, by the same authors and
under the same license. Their code is a modified port of `crypto/sha` in OpenSSL, Copyright The OpenSSL Project
Authors, under the [Apache License 2.0](licenses/openssl/LICENSE). Their definitions were written from
[FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final).

## Standards

`rsa/specs/Lib.antt` was written from [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017), PKCS #1 version 2.2:
I2OSP and OS2IP from section 4, RSASP1 and RSAVP1 from section 5.2, the schemes of section 8, the encodings of
section 9 and MGF1 of appendix B.2.1. The prefixes of DigestInfo are those of note 1 in section 9.2.

## The test keys and the random numbers of the tests

`tests/vector_test/src/keys.rs` and `bench/src/keys.rs` have four RSA keys, made for these tests from fixed numbers.
They guard nothing. `tests/vector_test/src/cases.rs` has SplitMix64, by Sebastiano Vigna, which is in the public
domain.

## Needed to build

[Rattle](https://github.com/anthropics/rattle) and its standard library are under the Apache License 2.0. They aren't
part of this repository, but a program that you build contains parts of them.
