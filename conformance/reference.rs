//! Public verification oracle. Input lines contain hex key, signature and message.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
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

fn main() {
    for n in [0, 63, 65] {
        assert!(Signature::from_slice(&vec![0; n]).is_err());
    }
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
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
