//! Public verification oracle. Input lines contain hex key, signature and message.
//! A line `batch <keys> <signatures> <messages> <ends>` (hex, hex, hex and
//! comma-separated message end offsets) prints the Rust node's batch verdicts.
use curve25519_dalek::{edwards::EdwardsPoint, scalar::Scalar};
use ed25519_dalek::{Digest, Sha512, Signature, Signer, SigningKey, VerifyingKey};
use std::io::{self, BufRead};

fn bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

// Check both points independently, as in Iroha signature admission.
fn admitted(encoded: &[u8; 32]) -> bool {
    VerifyingKey::from_bytes(encoded).is_ok_and(|key| {
        let point = key.to_edwards();
        point.compress().to_bytes() == *encoded
            && !point.is_small_order()
            && point.is_torsion_free()
    })
}

/// iroha_crypto signature/ed25519.rs singleton_weight (feature ecc-batch).
fn singleton_weight(hram: &[u8; 64], s: &[u8; 32]) -> u128 {
    use strobe_rs::{SecParam, Strobe};

    let mut transcript = Strobe::new(b"Merlin v1.0", SecParam::B128);
    for (label, value) in [
        (b"dom-sep".as_slice(), b"ed25519 batch verification".as_slice()),
        (b"hram".as_slice(), hram.as_slice()),
        (b"sig.s".as_slice(), s.as_slice()),
    ] {
        transcript.meta_ad(label, false);
        let len = u32::try_from(value.len()).unwrap();
        transcript.meta_ad(&len.to_le_bytes(), true);
        transcript.ad(value, false);
    }
    transcript.meta_ad(b"rng", false);
    transcript.key(&[0; 32], false);
    let mut weight = [0; 16];
    transcript.meta_ad(&16_u32.to_le_bytes(), false);
    transcript.prf(&mut weight, false);
    u128::from_le_bytes(weight)
}

/// ValidatedPublicPoint::verify_equation: BATCH_SINGLETON selects the
/// zero-weight rule of verify_batch_singleton; without it this is the
/// ordinary single verification of a parsed key.
fn single(key: &VerifyingKey, message: &[u8], sig: &Signature, batch_singleton: bool) -> bool {
    let mut identity = [0u8; 32];
    identity[0] = 1;
    if *sig.r_bytes() == identity {
        return false;
    }
    let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(*sig.s_bytes())) else {
        return false;
    };
    let digest: [u8; 64] = Sha512::new()
        .chain_update(sig.r_bytes())
        .chain_update(key.as_bytes())
        .chain_update(message)
        .finalize()
        .into();
    let k = Scalar::from_bytes_mod_order_wide(&digest);
    let r = EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &-key.to_edwards(), &s);
    if r.compress().as_bytes() == sig.r_bytes() {
        return true;
    }
    batch_singleton && singleton_weight(&digest, sig.s_bytes()) == 0 && admitted(sig.r_bytes())
}

/// ed25519_verify_batch_inner with an empty success cache and no evidence.
fn preparsed(messages: &[&[u8]], sigs: &[Signature], keys: &[VerifyingKey]) -> bool {
    match messages.len() {
        0 => false,
        1 => single(&keys[0], messages[0], &sigs[0], true),
        _ => {
            sigs.iter().all(|sig| admitted(sig.r_bytes()))
                && ed25519_dalek::verify_batch(messages, sigs, keys).is_ok()
        }
    }
}

/// ed25519_first_bad_preparsed_deterministic_with_scratch.
fn first_bad(messages: &[&[u8]], sigs: &[Signature], keys: &[VerifyingKey]) -> Option<usize> {
    if messages.is_empty() || preparsed(messages, sigs, keys) {
        return None;
    }
    if messages.len() == 1 {
        return Some(0);
    }
    let split = messages.len() / 2;
    first_bad(&messages[..split], &sigs[..split], &keys[..split]).or_else(|| {
        first_bad(&messages[split..], &sigs[split..], &keys[split..]).map(|i| i + split)
    })
}

fn batch(line: &str) -> String {
    let mut fields = line.split(' ');
    let keys = bytes(fields.next().unwrap());
    let sigs = bytes(fields.next().unwrap());
    let body = bytes(fields.next().unwrap());
    let ends: Vec<usize> = fields
        .next()
        .unwrap_or("")
        .split(',')
        .filter(|f| !f.is_empty())
        .map(|f| f.parse().unwrap())
        .collect();
    let n = ends.len();
    assert_eq!((keys.len(), sigs.len()), (32 * n, 64 * n));
    let messages: Vec<&[u8]> = (0..n)
        .map(|i| &body[if i == 0 { 0 } else { ends[i - 1] }..ends[i]])
        .collect();
    let sigs: Vec<Signature> =
        (0..n).map(|i| Signature::from_slice(&sigs[64 * i..64 * i + 64]).unwrap()).collect();
    let key_bytes: Vec<[u8; 32]> =
        (0..n).map(|i| keys[32 * i..32 * i + 32].try_into().unwrap()).collect();
    // Ed25519Sha512::verify_batch_deterministic parses every key first.
    if !key_bytes.iter().all(admitted) {
        return "0 - - - -".to_string();
    }
    let keys: Vec<VerifyingKey> =
        key_bytes.iter().map(|k| VerifyingKey::from_bytes(k).unwrap()).collect();
    let verdict = preparsed(&messages, &sigs, &keys);
    let bad = first_bad(&messages, &sigs, &keys).map_or("n".to_string(), |i| i.to_string());
    // Gossip (iroha_core gossiper/signature_batches.rs): chunks of the default
    // signature_batch_max_ed25519 = 64; a failed chunk rejects its first bad
    // entry and the rest are verified singly at admission.
    let mut gossip = String::new();
    let mut block = true;
    for start in (0..n).step_by(64) {
        let end = (start + 64).min(n);
        let (m, s, k) = (&messages[start..end], &sigs[start..end], &keys[start..end]);
        if preparsed(m, s, k) {
            gossip.push_str(&"1".repeat(end - start));
            continue;
        }
        block = false;
        let bad = first_bad(m, s, k).unwrap_or(0);
        for i in 0..end - start {
            let ok = i != bad && single(&k[i], m[i], &s[i], false);
            gossip.push(if ok { '1' } else { '0' });
        }
    }
    if gossip.is_empty() {
        gossip.push('-');
    }
    format!("{} {} {} {} {}", u8::from(verdict), u8::from(verdict), bad, gossip, u8::from(block))
}

fn main() {
    for n in [0, 63, 65] {
        assert!(Signature::from_slice(&vec![0; n]).is_err());
    }
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        if let Some(rest) = line.strip_prefix("batch ") {
            println!("{}", batch(rest));
            continue;
        }
        let mut fields = line.split(' ');
        if let Some(rest) = line.strip_prefix("sign ") {
            let (seed, message) = rest.split_once(' ').unwrap();
            let secret = SigningKey::from_bytes(&bytes(seed).try_into().unwrap());
            let signature = secret.sign(&bytes(message));
            for byte in secret.verifying_key().as_bytes().iter().chain(signature.to_bytes().iter()) {
                print!("{byte:02x}");
            }
            println!();
            continue;
        }
        let key: [u8; 32] = bytes(fields.next().unwrap()).try_into().unwrap();
        let wire = bytes(fields.next().unwrap());
        let message = bytes(fields.next().unwrap());
        assert!(fields.next().is_none());

        let sig = Signature::from_slice(&wire).unwrap();
        let joined = Signature::from_components(*sig.r_bytes(), *sig.s_bytes());
        assert_eq!(joined.to_bytes().as_slice(), wire);

        let strict =
            VerifyingKey::from_bytes(&key).is_ok_and(|pk| pk.verify_strict(&message, &sig).is_ok());
        let prime = strict && admitted(&key) && admitted(sig.r_bytes());
        println!("{}{}", u8::from(strict), u8::from(prime));
    }
}
