#!/usr/bin/env python3
"""Compare checked native Makoto against the Rust versions used by Iroha."""
import argparse
from hashlib import sha512
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent


def cases():
    # RFC 8032 section 7.1. The last message crosses a SHA-512 block boundary
    # when prefixed by the signature point and public key.
    key = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    yield "RFC 1", key, sig, b"", "11"
    key2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    yield "RFC 2", key2, bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    ), b"r", "11"
    yield "RFC 3", bytes.fromhex(
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
    ), bytes.fromhex(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
    ), bytes.fromhex("af82"), "11"
    yield "RFC SHA(abc)", bytes.fromhex(
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf"
    ), bytes.fromhex(
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
        "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"
    ), sha512(b"abc").digest(), "11"

    # C2SP CCTV ed25519vectors #7, revision 5ea85644bd035c555900a2f707f7e4c31ea65ced.
    # Both points have a nonzero torsion component. See CCTV-LICENSE.
    yield "mixed order", bytes.fromhex(
        "10eb7c3acfb2bed3e0d6ab89bf5a3d6afddd1176ce4812e38d9fd485058fdb1f"
    ), bytes.fromhex(
        "36684ea91032ba5b1dbab2d02f4debc74c3327f2b3802e2e4d371aa42b12b56b"
        "bbfd00bd9c259d8d222d15e67a3d8228585050dbb9b9585be20d8fadc721da03"
    ), b"ed25519vectors", "10"

    def le(n):
        return n.to_bytes(32, "little")

    r, s = sig[:32], sig[32:]
    order = 2**252 + 27742317777372353535851937790883648493
    yield "wrong message", key, sig, b"\0", "00"
    yield "wrong key", key2, sig, b"", "00"
    yield "changed R", key, bytes([r[0] ^ 1]) + sig[1:], b"", "00"
    yield "changed S", key, r + bytes([s[0] ^ 1]) + s[1:], b"", "00"
    yield "S = L", key, r + le(order), b"", "00"
    yield "S + L", key, r + le(int.from_bytes(s, "little") + order), b"", "00"
    for name, point in [
        ("identity", le(1)),
        ("small order", le(0)),
        ("invalid point", le(2)),
        ("noncanonical identity", le(2**255 - 18)),
    ]:
        yield f"{name} key", point, sig, b"", "00"
        yield f"{name} R", key, point + s, b"", "00"


def native(kamotsu, vectors, signing):
    # Generate fixed-size arrays so each message reaches the slice API at its
    # exact length, including zero. There is no external codec in this path.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root / "src").mkdir()
        dependency = os.path.relpath(HERE.parent, root)
        (root / "Kamotsu.toml").write_text(f'''[package]
name = "ed_vectors"
version = "0.1.0"
edition = "2027"

[toolchain]
makoto = "0.1.0"

[dependencies]
ed25519_dalek = {{ path = "{dependency}" }}

[capabilities]
io = true
''')
        source = ["fn main() -> u8 uses io {"]
        for i, (_, key, sig, message, _) in enumerate(vectors):
            for name, data in [("key", key), ("sig", sig), ("msg", message)]:
                value = list(data) if data else "[0u8; 0]"
                source.append(f"let {name}{i}: [u8; {len(data)}] = {value};")
            for policy in ("strict", "prime_order"):
                source.append(
                    f"let {policy}{i} = ed25519_dalek::verify_{policy}"
                    f"(&key{i}, &sig{i}, &msg{i});"
                )
                source.append(f"print_uint(if {policy}{i} {{ 1 }} else {{ 0 }});")
            padded = message + b"unread capacity"
            source.append(f"let padded{i}: [u8; {len(padded)}] = {list(padded)};")
            source.append(f"let prefix{i} = ed25519_dalek::verify_prime_order_prefix(&key{i}, &sig{i}, &padded{i}, {len(message)});")
            source.append(f"if prefix{i} != prime_order{i} {{ return 1; }}")
            surrounded = b"prefix" + message + b"suffix"
            source.append(f"let window{i}: [u8; {len(surrounded)}] = {list(surrounded)};")
            source.append(f"let range{i} = ed25519_dalek::verify_prime_order_range(&key{i}, &sig{i}, &window{i}, 6, {6+len(message)});")
            source.append(f"if range{i} != prime_order{i} {{ return 1; }}")
            source.append("println();")
        for i, (seed, msg, expected) in enumerate(signing):
            for name, data in [("seed", seed), ("body", msg + b"ignored tail"),
                               ("pk", expected[:32]), ("expected", expected[32:])]:
                source.append(f"let {name}{i}: [u8; {len(data)}] = {list(data)};")
            source += [f"let got{i} = ed25519_dalek::public_key(&seed{i});",
                       f"let mut out{i} = [0u8; 64];",
                       f"let ok{i} = ed25519_dalek::sign(&seed{i}, &body{i}, {len(msg)}, &mut out{i});",
                       f"if !ok{i} || got{i} != pk{i} || out{i} != expected{i} {{ return 1; }}",
                       f"let expanded{i} = ed25519_dalek::expand_seed(&seed{i});",
                       f"let mut outx{i} = [0u8; 64];",
                       f"let okx{i} = ed25519_dalek::sign_expanded(&expanded{i}, &body{i}, {len(msg)}, &mut outx{i});",
                       f"if !okx{i} || outx{i} != expected{i} {{ return 1; }}"]
        source.append("0\n}")
        (root / "src/main.mkt").write_text("\n".join(source))
        subprocess.run([kamotsu, "--package", root, "build"], check=True)
        return subprocess.check_output([root / "target/debug/ed_vectors"], text=True).splitlines()


def batch_cases(sign, rejected):
    """Batches for the node's batch verifier. sign(seed, message) returns key + signature."""
    lengths = [0, 1, 63, 64, 65, 200, 32, 4096]
    def entry(n, seed_tag="batch"):
        seed = sha512(f"{seed_tag} {n}".encode()).digest()[:32]
        message = bytes((i * 7 + n) % 256 for i in range(lengths[n % len(lengths)]))
        return seed, message
    requests = [entry(n) for n in range(1500)]
    requests += [entry(0, "repeated")[0:1] + (bytes([n % 256, n // 256]),) for n in range(64)]
    requests += [entry(n % 2, "alternating")[0:1] + (bytes([n % 256, n // 256, 1]),) for n in range(256)]
    signed = sign(requests)
    pool = [(row[:32], row[32:], msg) for (_, msg), row in zip(requests, signed)]
    valid, repeated, alternating = pool[:1500], pool[1500:1564], pool[1564:]

    def broken(item, kind, other):
        key, sig, msg = item
        if kind == "message":
            return key, sig, msg + b"\0"
        if kind == "s":
            return key, sig[:32] + bytes([sig[32] ^ 1]) + sig[33:], msg
        return key, other[1][:32] + sig[32:], msg  # another entry's R

    yield "empty", []
    for n in (1, 2, 3, 8, 64, 256, 1024, 1500):
        batch = valid[:n]
        yield f"valid {n}", batch
        kinds = ("message", "s", "R") if n < 1500 else ("s",)
        for where, at in (("first", 0), ("middle", n // 2), ("last", n - 1)):
            for kind in kinds:
                changed = list(batch)
                changed[at] = broken(batch[at], kind, valid[(at + 1) % 1500])
                yield f"{n} bad {kind} {where}", changed
    base = valid[:40]
    key_level = []
    for name, item in rejected:
        for at in (0, 17, 39):
            changed = list(base)
            changed[at] = item
            yield f"40 with {name} at {at}", changed
        if name in ("identity key", "small order key", "invalid point key",
                    "noncanonical identity key", "mixed order"):
            key_level.append(item)
    every = list(base)
    for i, (_, item) in enumerate(rejected):
        every[2 * i + 1] = item
    yield "40 with every rejected case", every
    compacted = [item for item in every if item not in key_level]
    yield "every rejected case without rejected keys", compacted
    signature_level = [item for _, item in rejected if item not in key_level]
    yield "only rejected signatures", signature_level
    yield "repeated key 64", repeated
    changed = list(repeated)
    changed[31] = broken(repeated[31], "s", None)
    yield "repeated key 64 bad middle", changed
    yield "two alternating keys 256", alternating
    yield "one entry repeated 8 times", [valid[5]] * 8
    yield "one bad entry repeated 3 times", [broken(valid[5], "message", None)] * 3


def batch_input(batch):
    keys = b"".join(k for k, _, _ in batch)
    sigs = b"".join(s for _, s, _ in batch)
    ends, total = [], 0
    for _, _, m in batch:
        total += len(m)
        ends.append(total)
    body = b"".join(m for _, _, m in batch)
    return keys, sigs, ends, body


def oracle(kamotsu, main_file, name, packet):
    """Build a conformance/*.mkt oracle against this package and feed it packet."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        (root / "src").mkdir()
        dependency = os.path.relpath(HERE.parent, root)
        (root / "Kamotsu.toml").write_text(f"""[package]
name = "{name}"
version = "0.1.0"
edition = "2027"

[toolchain]
makoto = "0.1.0"

[dependencies]
ed25519_dalek = {{ path = "{dependency}" }}

[capabilities]
io = true
""")
        shutil.copy(HERE / main_file, root / "src/main.mkt")
        subprocess.run([kamotsu, "--package", root, "build"], check=True)
        out = subprocess.run([root / "target/debug" / name], input=packet, capture_output=True, check=True)
        return out.stdout.decode().splitlines()


def batch_native(kamotsu, batches):
    packet = b""
    for batch in batches:
        keys, sigs, ends, body = batch_input(batch)
        packet += struct.pack("<I", len(batch)) + keys + sigs
        packet += b"".join(struct.pack("<I", e) for e in ends) + body
    return oracle(kamotsu, "batch_main.mkt", "ed_batch", packet)


SIGNING_LENGTHS = (0, 1, 63, 64, 65, 4096)
REFUSED_LENGTHS = (8193, 65536)  # over sign_main.mkt's 8192-byte buffer


def random_signing(sign, kamotsu, seed, count):
    """count random seeds, each signing a random message of every SIGNING_LENGTHS
    length; sign, sign_expanded, expand_seed and public_key must reproduce
    Rust's ed25519-dalek bytes exactly."""
    rng = random.Random(seed)
    requests = [(rng.randbytes(32), rng.randbytes(n)) for _ in range(count) for n in SIGNING_LENGTHS]
    signed = sign(requests)
    packet = b""
    for (secret_seed, message), row in zip(requests, signed, strict=True):
        h = bytearray(sha512(secret_seed).digest())
        h[0] &= 248
        h[31] = (h[31] & 63) | 64
        packet += secret_seed + struct.pack("<I", len(message)) + message + bytes(h) + row
    for n in REFUSED_LENGTHS:
        packet += rng.randbytes(32) + struct.pack("<I", n) + bytes(160)
    makoto = oracle(kamotsu, "sign_main.mkt", "ed_sign", packet)
    if len(makoto) != len(requests) + len(REFUSED_LENGTHS):
        raise SystemExit(f"signing oracle answered {len(makoto)} of {len(requests) + len(REFUSED_LENGTHS)} cases")
    checks = ("public_key", "sign", "expand_seed secret", "expand_seed public key", "sign_expanded")
    for n, line in enumerate(makoto):
        if line != "11111":
            what = [c for c, d in zip(checks, line) if d != "1"]
            case = f"seed {requests[n][0].hex()} length {len(requests[n][1])}" if n < len(requests) else "refused length"
            raise SystemExit(f"signing {case}: {', '.join(what)} differ from Rust (random seed {seed})")
    return len(requests)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", default="kamotsu")
    parser.add_argument("--reference", type=Path, help="use an already built reference.rs binary")
    parser.add_argument("--batch-only", action="store_true", help="run only the batch comparison")
    parser.add_argument("--signing-seed", type=int, help="replay the random signing cases of an earlier run")
    parser.add_argument("--signing-count", type=int, default=210, help="random signing seeds (default 210)")
    args = parser.parse_args()
    vectors = list(cases())
    lines = "".join(
        f"{key.hex()} {sig.hex()} {msg.hex()}\n" for _, key, sig, msg, _ in vectors
    )
    cmd = [args.reference.resolve()] if args.reference else ["cargo", "run", "--locked", "--quiet"]
    rust = subprocess.check_output(cmd, cwd=HERE, text=True, input=lines).splitlines()
    rfc_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    seeds = [(rfc_seed, b"")] + [
        (sha512(f"public signing fixture {n}".encode()).digest()[:32],
         bytes((i * 19 + n) % 256 for i in range(n)))
        for n in (1, 2, 47, 48, 79, 80, 111, 112, 127, 128, 129, 257, 1024)]
    requests = "".join(f"sign {seed.hex()} {msg.hex()}\n" for seed, msg in seeds)
    reference = subprocess.check_output(cmd, cwd=HERE, text=True, input=requests).splitlines()
    signing = [(seed, msg, bytes.fromhex(row)) for (seed, msg), row in zip(seeds, reference, strict=True)]
    _, key, sig, _, _ = vectors[0]
    if signing[0][2] != key + sig:
        raise AssertionError("Rust output differs from RFC 8032 test 1")
    kamotsu = shutil.which(args.kamotsu) or args.kamotsu
    if not args.batch_only:
        makoto = native(kamotsu, vectors, signing)
        for (name, _, _, _, expected), a, b in zip(vectors, rust, makoto, strict=True):
            if a != expected or b != expected:
                raise SystemExit(f"{name}: expected {expected}, Rust {a}, Makoto {b}")
        print(f"{len(vectors)} cases agree for both strict and prime-order verification; {len(signing)} full signatures (from the seed and from expand_seed) and derived keys matched Rust")

    def sign(requests):
        lines = "".join(f"sign {seed.hex()} {msg.hex()}\n" for seed, msg in requests)
        rows = subprocess.check_output(cmd, cwd=HERE, text=True, input=lines).splitlines()
        return [bytes.fromhex(row) for row in rows]

    if not args.batch_only:
        seed = args.signing_seed if args.signing_seed is not None else int.from_bytes(os.urandom(8), "little")
        count = random_signing(sign, kamotsu, seed, args.signing_count)
        print(f"{count} random signatures ({args.signing_count} seeds x lengths {list(SIGNING_LENGTHS)}; random seed {seed}): "
              f"sign, sign_expanded, expand_seed and public_key matched Rust byte for byte; "
              f"{len(REFUSED_LENGTHS)} over-long prefixes refused with the output untouched")

    rejected = [(name, (key, sig, msg)) for name, key, sig, msg, expected in vectors if expected != "11"]
    named = list(batch_cases(sign, rejected))
    lines = "".join(
        "batch {} {} {} {}\n".format(keys.hex(), sigs.hex(), body.hex(), ",".join(map(str, ends)))
        for keys, sigs, ends, body in (batch_input(batch) for _, batch in named))
    rust = subprocess.check_output(cmd, cwd=HERE, text=True, input=lines).splitlines()
    makoto = batch_native(kamotsu, [batch for _, batch in named])
    entries = decisions = 0
    for (name, batch), a, b in zip(named, rust, makoto, strict=True):
        if a != b:
            raise SystemExit(f"batch {name}: Rust {a}, Makoto {b}")
        entries += len(batch)
        decisions += a.split()[3].count("0") + a.split()[3].count("1")
    accepted = sum(line.split()[0] == "1" for line in rust)
    print(f"{len(named)} batches agree with the Rust node ({accepted} accepted, {len(named) - accepted} rejected; "
          f"{entries} entries; {decisions} per-entry gossip decisions)")


if __name__ == "__main__":
    main()
