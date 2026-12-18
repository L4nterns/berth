use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, Context, Result};
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow!("Password hashing failed: {e}"))?
        .to_string();
    Ok(hash)
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn random_token(kind: berth_common::TokenKind) -> String {
    let prefix = kind.prefix();
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    format!("{prefix}{encoded}")
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

#[derive(Clone)]
pub struct MasterKey {
    key: [u8; 32],
}

impl MasterKey {
    pub fn load(path: &Path) -> Result<Self> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.len() > 128 {
            return Err(anyhow!("Expected a regular master key file."));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read master key from {}", path.display()))?;
        let decoded = hex::decode(content.trim()).context("Invalid hex master key")?;
        if decoded.len() != 32 {
            return Err(anyhow!(
                "Master key must be exactly 32 bytes (64 hex chars)"
            ));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&decoded);
        Ok(Self { key })
    }

    pub fn load_or_create(path: &Path) -> Result<Self> {
        if path.try_exists()? {
            return Self::load(path);
        }

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        let hex_key = hex::encode(key);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        use std::io::Write;
        let mut file = options
            .open(path)
            .with_context(|| format!("Failed to create master key at {}", path.display()))?;
        file.write_all(format!("{hex_key}\n").as_bytes())?;
        file.sync_all()?;
        Ok(Self { key })
    }

    #[cfg(test)]
    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub fn encrypt(&self, plaintext: &str) -> Result<String> {
        let cipher =
            Aes256Gcm::new_from_slice(&self.key).map_err(|e| anyhow!("Cipher init failed: {e}"))?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|e| anyhow!("Encryption failed: {e}"))?;
        let mut combined = Vec::with_capacity(12 + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(base64::engine::general_purpose::STANDARD.encode(combined))
    }

    pub fn decrypt(&self, encoded: &str) -> Result<String> {
        let combined = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .context("Invalid encrypted secret encoding")?;
        if combined.len() < 12 + 16 {
            return Err(anyhow!("Corrupted ciphertext"));
        }
        let (nonce_bytes, ciphertext) = combined.split_at(12);
        let cipher =
            Aes256Gcm::new_from_slice(&self.key).map_err(|e| anyhow!("Cipher init failed: {e}"))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
            .map_err(|_| anyhow!("Secret decryption failed (wrong master key or tampered data)"))?;
        String::from_utf8(plaintext).context("Decrypted secret is not valid UTF-8")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_and_verify() {
        let hash = hash_password("super-secret-pass-123").unwrap();
        assert!(verify_password("super-secret-pass-123", &hash));
        assert!(!verify_password("wrong-password", &hash));
    }

    #[test]
    fn aes_gcm_roundtrip_and_tamper_detection() {
        let key = MasterKey::from_bytes([42u8; 32]);
        let enc = key.encrypt("postgres://secret@db/prod").unwrap();
        assert_ne!(enc, "postgres://secret@db/prod");
        assert_eq!(key.decrypt(&enc).unwrap(), "postgres://secret@db/prod");

        let other_key = MasterKey::from_bytes([7u8; 32]);
        assert!(other_key.decrypt(&enc).is_err());
    }
}
