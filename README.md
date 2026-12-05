# ed25519_dalek for Makoto

This [Apache-2.0](LICENSE) Kamotsu library creates and verifies ordinary Ed25519 signatures. The runtime consists entirely of Makoto. It streams
`SHA-512(R || A || message)` using the original wire bytes and passes the
digest to `curve25519_dalek` for reduction and point arithmetic.

## Choosing a verifier

Both functions take a 32-byte public key, a 64-byte signature and a message
slice, in that order, and return a boolean.

* `ed25519_dalek::verify_strict` follows Rust `ed25519-dalek` 3.0.0
  single-signature strict verification. It requires a canonical scalar,
  excludes small-order public keys and nonce points, and checks the equation
  against the canonical encoding of the nonce point. A point with both a
  prime-order component and a torsion component can still pass.
* **Use `ed25519_dalek::verify_prime_order` for Iroha signature admission.**
  This also requires a canonical, nonidentity public key in the prime-order
  subgroup. For such a key A, both terms of `[s]B − [k]A` belong to that
  subgroup. Strict verification checks that R equals this point, uses its
  canonical encoding and excludes the identity. This proves subgroup
  membership of R without a second subgroup multiplication. The function
  calls `edwards::verify_prime_order`, which decodes the key once for both
  admission and the equation and never decodes R.

## Signing

`public_key(seed)` derives the verification key from a 32-byte Ed25519 seed. `sign(seed, message, used, out)` produces the deterministic 64-byte ordinary Ed25519 signature over the first `used` bytes of the message. An invalid extent preserves the output. Public keys are derived from the same seed for signing; `sign` computes the key and nonce points together, sharing one inversion.

A long-lived signer can expand the seed once: `expand_seed(seed)` returns 96 bytes, the clamped secret scalar, the nonce prefix (the two halves of SHA-512 of the seed, secret) and the public key. `sign_expanded(key, message, used, out)` then signs with one fixed-base multiplication and no seed hash; its signature equals `sign` with the same seed. The stored public key is trusted, as in the signer's own key store.

The Rust comparison checks complete signatures and public keys across SHA-512 padding boundaries, including RFC 8032 test 1, from the seed and from `expand_seed`. It then signs random messages of 0, 1, 63, 64, 65 and 4096 bytes under 210 fresh random seeds (1260 signatures; `--signing-seed` replays a run) and requires `sign`, `sign_expanded`, both halves of `expand_seed` and `public_key` to equal Rust's ed25519-dalek bytes exactly, and over-long prefixes to be refused with the output untouched.

The verifier uses variable-time arithmetic on public inputs. The signing path uses fixed scalar schedules, mask-based selections and a fixed-count divsteps inversion in the Makoto source. Generated code timing and erasure of compiler-generated copies of secrets have not undergone independent review.

## Batch verification

`verify_batch_admitted(keys, xs, signatures, messages, ends, lo, hi)` returns
the verdict of the Rust node's `ed25519_verify_batch_preparsed_deterministic`
(iroha_crypto, with an empty success cache) for entries `lo..hi`. Entry i is
the key at `keys[32 i]`, the 64-byte signature at `signatures[64 i]` and the
message `messages[ends[i - 1]..ends[i]]`. Keys are first admitted once with
`admit_key`, which stores the canonical x coordinate in `xs`. One entry uses
the single equation with the node's zero-weight rule. Two or more entries
require a prime-order R for each and then ed25519-dalek 3.0.0's
`verify_batch` equation with the 128-bit weights drawn from the same Merlin
transcript (STROBE-128 over Keccak-f[1600], from the `keccak` package), so
the verdicts are identical and not merely equally likely. Batches above
1024 entries are summed in groups of 1024 into one accumulator.
`first_bad_admitted` reproduces the node's first-bad bisection, and
`verify_batch` admits raw keys first, like
`ed25519_verify_batch_deterministic`. Signatures are fixed at 64 bytes, so a
caller rejects other lengths before the call. Everything here is variable
time and only for public inputs.

The comparison runs 128 batches against the Rust node's functions: valid
batches of 1, 2, 3, 8, 64, 256 and 1024 entries, each also with a bad
message, s or R at the first, middle and last position; 1500 entries, valid
and with a bad s at those positions; every rejected
single-signature vector inside a 40-entry batch, all of them together,
repeated keys and an empty batch. For each it compares the raw and preparsed
verdicts, the first bad index, the per-entry decisions of the gossip path
(chunks of 64, first bad entry rejected, the rest verified singly) and the
block verdict.

## Build and test

Clone the dependencies into sibling directories matching the manifest.

```sh
git clone https://github.com/soramitsu/makoto-curve25519-dalek.git curve25519_dalek
git clone https://github.com/soramitsu/makoto-ed25519.git ed25519
git clone https://github.com/soramitsu/makoto-keccak.git keccak
git clone https://github.com/soramitsu/makoto-sha2.git sha2
git clone https://github.com/soramitsu/makoto-ed25519-dalek.git ed25519_dalek
cd ed25519_dalek
kamotsu check
kamotsu test
python3 conformance/compare.py
```

The initialized-prefix API `verify_prime_order_prefix` authenticates exactly the supplied byte count in a reusable buffer, including an empty message. A count beyond the buffer fails before group operations.

The interpreter tests exercise the hash transcript and early rejection paths.
Full scalar multiplication can exceed its ten-million-step budget. The
comparison uses a checked native Makoto executable and a separate locked Rust
oracle. It requires Python 3.10 or newer, Cargo, a C compiler and Kamotsu.
The Rust oracle independently checks subgroup membership for both A and R.

The corpus includes [RFC 8032 section 7.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1),
mutated messages and signatures, malformed encodings, and
[CCTV vector 7](https://github.com/C2SP/CCTV/tree/5ea85644bd035c555900a2f707f7e4c31ea65ced/ed25519vectors).
That vector distinguishes the two policies and retains its
[original license](conformance/CCTV-LICENSE).
