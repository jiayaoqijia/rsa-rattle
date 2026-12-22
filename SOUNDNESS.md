# What the proofs show

Rattle checks a proof about each program that it builds. This page says what the proofs here claim, what they rest on
and what they leave open. Rattle's own [threat
model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
has the details.

## What is proved

**Checking a signature agrees with RFC 8017.** `Pkcs1v15Sign::verify` gives `Ok` exactly if `Pkcs1v15Accepts` holds,
and `Pss::verify` exactly if `PssAccepts` holds, for every key, digest and signature. Both are defined in
[`rsa/specs/Lib.antt`](rsa/specs/Lib.antt) from sections 5.2.2, 8.1.2, 8.2.2, 9.1.2 and 9.2 of the RFC and MGF1 of
appendix B.2.1. The hashes are SHA-2 by the definitions of FIPS 180-4 in `sha256/specs` and `sha512/specs`.

**A signature is the one of RFC 8017.** `Pkcs1v15Sign::sign` gives `pkcs1v15_sign` and `Pss::sign_with_salt` gives
`pss_sign`: the encoding, RSASP1 as `m ^ d % n`, and I2OSP into `k` bytes, or the error that the crate gives. A
signature comes out only if `s ^ e % n` is the encoding again.

**Keys are checked as the crate checks them.** `PublicKey::new`, `new_with_size_limits` and
`PrivateKey::from_components` give `Ok` or the error of `public_key_check` and `private_key_check`. These two follow
the crate's code, step by step: they are a description of the crate, not of a standard, and the tests compare them
with it.

**Nothing panics, and everything ends.** Where a function needs something, it has a `requires`, which each caller has
to prove.

**Every program that Bazel builds here has no undefined behaviour, whatever its input.** Those are the ones in
`example`, `tests/vector_test` and `bench`. None reads or writes out of bounds, or uses freed or uninitialised memory.

- The proof covers a program with every crate below it, and with Rattle's standard library.
- It reaches down to the x86-64 executable.
- No crate here has an `unsafe` block, calls foreign code, sets `proved = False`, lists modules as `unproved` or adds an
  axiom.

A program of yours that uses the library needs its own build, and gets its own proof.

## What is not proved

| Question | What there is instead |
|:--|:--|
| **Does signing take the same time for every key?** | **Not proved, and not measured.** In the source, `m ^ d % n` reads every bit of the words of `d` in windows of 4, reads all 16 rows of its table each time and keeps one by a mask, always makes the last subtraction of a reduction and undoes it by a mask, and writes the bytes of the signature from as many words as `n`. Whether the compiler keeps that, and whether the processor takes as long for every word, is not known. Signing isn't blinded and doesn't use the primes. This matters: [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html), the Marvin attack, found that the time of the Rust crate's private-key operations, which isn't constant, leaks information about the key over the network, from which an attacker may be able to recover it. Don't sign with keys that matter. Checking a signature uses faster code that does depend on the values, which are public |
| Does it behave as the Rust crate does? | 5,636 cases give the same results. The contracts say nothing of the crate |
| Is a key that passes the checks secure, or are its primes prime? | Nothing. The checks are those of the crate, which takes keys of 1024 bits |
| Is it fast? | [Benchmarks](README.md#benchmarks), and nothing is proved |
| Can a program run out of memory or stack? | Nothing. Either one ends the program, and the theorem allows that |

## What the proofs rest on

- **The definitions.** About 200 lines in `rsa/specs/Lib.antt`, those of numbers and bytes in `digits`, and those of
  SHA-2 in `sha256` and `sha512`. They were written from the RFC and from FIPS 180-4, by hand.
- **The contracts.** A proof shows that the code does what they say, not that they say what you want.
- **AnTT**, which checks the proofs. It is new.
- **Rattle's front end**, which turns the source into the form that the proofs are about. It isn't proved correct, and
  is known to compile some programs wrongly. Such a program still gets its proof, but of something other than what the
  source says. The tests run a program that was proved, so they would show a wrong result.
- **The definitions** of what that form means, the logic, and the contracts of the standard library.
- **The machine model**: an x86-64-v3 processor and Linux, as Rattle describes them.
- **The build**: Rattle's own executable, Bazel and its caches.

## Known problems

- Rattle is a research preview. Its authors list known holes, such as stale proof caches, and expect more.
- The proofs were checked with commit `3237c1496` of Rattle only, and on one kind of machine.

## Check it yourself

The [quickstart](README.md#quickstart) has the steps. Trust Bazel's exit status: `bazel build //...` ends with 0 only
if every proof was accepted. If any axiom was used, Rattle prints it and lists it in `NAME.verdict.axioms`. There
should be none.
