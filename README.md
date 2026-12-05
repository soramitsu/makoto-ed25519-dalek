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

`public_key(seed)` derives the verification key from a 32-byte Ed25519 seed. `sign(seed, message, used, out)` produces the deterministic 64-byte ordinary Ed25519 signature over the first `used` bytes of the message. An invalid extent preserves the output. Public keys are derived from the same seed for signing. The Rust comparison checks complete signatures and public keys across SHA-512 padding boundaries, including RFC 8032 test 1.

The verifier uses variable-time arithmetic on public inputs. The signing path uses fixed scalar schedules and mask-based selections in the Makoto source. Generated code timing and erasure of compiler-generated copies of secrets have not undergone independent review.

## Build and test

Clone the dependencies into sibling directories matching the manifest.

```sh
git clone https://github.com/soramitsu/makoto-curve25519-dalek.git curve25519_dalek
git clone https://github.com/soramitsu/makoto-ed25519.git ed25519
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
