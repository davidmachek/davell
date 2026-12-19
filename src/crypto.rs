//! Cryptographic primitives, chosen to match the Python version exactly:
//! P-384 keys, ECDSA with SHA-256 (DER signatures), ECDH + HKDF-SHA256 and
//! AES-256-GCM.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hkdf::Hkdf;
use p384::ecdh::EphemeralSecret;
use p384::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p384::ecdsa::{DerSignature, Signature, SigningKey, VerifyingKey};
use p384::elliptic_curve::Generate;
use p384::elliptic_curve::sec1::ToSec1Point;
use p384::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use p384::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).expect("the operating system's random number generator failed");
    out
}

/// 16 random bytes as hex: the nonce format used in every protocol message.
pub fn random_nonce_hex() -> String {
    hex::encode(random_bytes::<16>())
}

/// The long-term identity key ("persistent certificate").
pub struct Identity {
    secret: SecretKey,
}

impl Identity {
    pub fn generate() -> Self {
        Identity { secret: SecretKey::generate() }
    }

    pub fn from_pkcs8_pem(pem: &str) -> Option<Self> {
        SecretKey::from_pkcs8_pem(pem).ok().map(|secret| Identity { secret })
    }

    pub fn to_pkcs8_pem(&self) -> Zeroizing<String> {
        let pem = self.secret.to_pkcs8_pem(LineEnding::LF).expect("PKCS#8 encoding of a P-384 key");
        Zeroizing::new(pem.as_str().to_string())
    }

    pub fn public_key(&self) -> PublicKey {
        self.secret.public_key()
    }

    /// ECDSA P-384 over SHA-256, DER encoded (what Python's
    /// `key.sign(data, ec.ECDSA(hashes.SHA256()))` produces and verifies).
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        let signing_key = SigningKey::from(&self.secret);
        let sig: DerSignature = signing_key.sign_prehash(&Sha256::digest(data)).expect("ECDSA signing");
        sig.as_bytes().to_vec()
    }
}

pub fn verify(public_key: &PublicKey, data: &[u8], der_signature: &[u8]) -> bool {
    let Ok(sig) = Signature::from_der(der_signature) else { return false };
    VerifyingKey::from(public_key).verify_prehash(&Sha256::digest(data), &sig).is_ok()
}

pub fn public_key_pem(public_key: &PublicKey) -> String {
    public_key.to_public_key_pem(LineEnding::LF).expect("SPKI encoding of a P-384 key")
}

/// Keys travel and are stored as base64 of the PEM text (Python format).
pub fn public_key_to_b64(public_key: &PublicKey) -> String {
    STANDARD.encode(public_key_pem(public_key))
}

pub fn public_key_from_pem_bytes(pem: &[u8]) -> Option<PublicKey> {
    PublicKey::from_public_key_pem(std::str::from_utf8(pem).ok()?).ok()
}

pub fn public_key_from_b64(b64: &str) -> Option<PublicKey> {
    public_key_from_pem_bytes(&STANDARD.decode(b64.trim()).ok()?)
}

pub fn keys_match(a: &PublicKey, b: &PublicKey) -> bool {
    a.to_sec1_point(false) == b.to_sec1_point(false)
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    STANDARD.decode(s).ok()
}

pub fn b64_encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

pub struct Ephemeral {
    secret: EphemeralSecret,
}

impl Ephemeral {
    pub fn generate() -> Self {
        Ephemeral { secret: EphemeralSecret::generate() }
    }

    pub fn public_key(&self) -> PublicKey {
        self.secret.public_key()
    }

    /// Session key: HKDF-SHA256 over the ECDH x-coordinate (`derive_shared_key`).
    pub fn session_key(&self, peer: &PublicKey) -> Zeroizing<[u8; 32]> {
        let shared = self.secret.diffie_hellman(peer);
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf_sha256(Some(b"davell_session_salt_v2"), shared.raw_secret_bytes().as_slice(), b"davell_session_key", &mut key[..]);
        key
    }
}

pub fn hkdf_sha256(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha256>::new(salt, ikm).expand(info, out).expect("HKDF output length");
}

/// AES-256-GCM. Output is ciphertext || 16-byte tag (same layout as Python).
pub fn aes_gcm_encrypt(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    cipher
        .encrypt(&Nonce::from(*nonce), Payload { msg: plaintext, aad })
        .expect("AES-GCM encryption")
}

pub fn aes_gcm_decrypt(key: &[u8; 32], nonce: &[u8], ciphertext_and_tag: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let nonce: [u8; 12] = nonce.try_into().ok()?;
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    cipher.decrypt(&Nonce::from(nonce), Payload { msg: ciphertext_and_tag, aad }).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_pem_roundtrip() {
        let id = Identity::generate();
        let sig = id.sign(b"hello");
        assert!(verify(&id.public_key(), b"hello", &sig));
        assert!(!verify(&id.public_key(), b"hellO", &sig));
        let pk = public_key_from_b64(&public_key_to_b64(&id.public_key())).unwrap();
        assert!(keys_match(&pk, &id.public_key()));
        let id2 = Identity::from_pkcs8_pem(&id.to_pkcs8_pem()).unwrap();
        assert!(keys_match(&id2.public_key(), &id.public_key()));
    }

    #[test]
    fn ecdh_agrees() {
        let (a, b) = (Ephemeral::generate(), Ephemeral::generate());
        assert_eq!(*a.session_key(&b.public_key()), *b.session_key(&a.public_key()));
    }
}
