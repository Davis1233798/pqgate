use aes_gcm::{Aes256Gcm, KeyInit};
use sha2::{Sha384, Digest};
use ed25519_dalek::SigningKey;

pub fn hash_telemetry(input: &[u8]) -> Vec<u8> {
    Sha384::digest(input).to_vec()
}
