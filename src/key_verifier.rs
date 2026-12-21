use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use std::fmt;

pub const KEY_VERIFIER_VERSION: u16 = 1;
pub const KEY_VERIFIER_SALT_BYTES: usize = 16;
pub const KEY_VERIFIER_PROOF_BYTES: usize = 32;

/// Client-generated metadata used to check a bucket key locally.
///
/// This module validates and stores the verifier; it never receives the key or
/// derives this value. Version 1 is reserved for the agreed PassSec client KDF
/// profile and must not be changed after clients begin creating buckets.
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyVerifier {
    pub version: u16,
    pub salt: String,
    pub verifier: String,
}

impl fmt::Debug for KeyVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyVerifier")
            .field("version", &self.version)
            .field("salt", &"[REDACTED]")
            .field("verifier", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyVerifierError {
    UnsupportedVersion,
    InvalidSaltEncoding,
    InvalidVerifierEncoding,
    InvalidSaltLength,
    InvalidVerifierLength,
}

impl KeyVerifier {
    pub fn from_bytes(
        version: u16,
        salt: &[u8],
        verifier: &[u8],
    ) -> Result<Self, KeyVerifierError> {
        if version != KEY_VERIFIER_VERSION {
            return Err(KeyVerifierError::UnsupportedVersion);
        }
        if salt.len() != KEY_VERIFIER_SALT_BYTES {
            return Err(KeyVerifierError::InvalidSaltLength);
        }
        if verifier.len() != KEY_VERIFIER_PROOF_BYTES {
            return Err(KeyVerifierError::InvalidVerifierLength);
        }
        Ok(Self {
            version,
            salt: URL_SAFE_NO_PAD.encode(salt),
            verifier: URL_SAFE_NO_PAD.encode(verifier),
        })
    }

    pub fn decode(&self) -> Result<(Vec<u8>, Vec<u8>), KeyVerifierError> {
        if self.version != KEY_VERIFIER_VERSION {
            return Err(KeyVerifierError::UnsupportedVersion);
        }
        let salt = URL_SAFE_NO_PAD
            .decode(&self.salt)
            .map_err(|_| KeyVerifierError::InvalidSaltEncoding)?;
        let verifier = URL_SAFE_NO_PAD
            .decode(&self.verifier)
            .map_err(|_| KeyVerifierError::InvalidVerifierEncoding)?;
        if salt.len() != KEY_VERIFIER_SALT_BYTES {
            return Err(KeyVerifierError::InvalidSaltLength);
        }
        if verifier.len() != KEY_VERIFIER_PROOF_BYTES {
            return Err(KeyVerifierError::InvalidVerifierLength);
        }
        Ok((salt, verifier))
    }
}
