//! The password of AUTH_USER: an Argon2 hash (AUTH_PASSWORD_HASH, made by
//! `caddy-sites-ui hash-password`), or the password itself (AUTH_PASSWORD).

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub enum Stored {
    Hash(String),
    Plain(String),
}

impl Stored {
    /// Refuses a hash that cannot be read, at startup rather than at login
    pub fn new(hash: Option<&str>, plain: Option<&str>) -> anyhow::Result<Stored> {
        match (hash, plain) {
            (Some(h), _) => {
                PasswordHash::new(h).map_err(|e| anyhow::anyhow!("AUTH_PASSWORD_HASH illisible ({e}) : faites-le avec `caddy-sites-ui hash-password`"))?;
                Ok(Stored::Hash(h.to_string()))
            }
            (None, Some(p)) => {
                eprintln!("auth: AUTH_PASSWORD is the password in clear; AUTH_PASSWORD_HASH is better (caddy-sites-ui hash-password)");
                Ok(Stored::Plain(p.to_string()))
            }
            (None, None) => anyhow::bail!("AUTH_USER sans AUTH_PASSWORD_HASH ni AUTH_PASSWORD"),
        }
    }

    /// Slow on purpose with a hash; constant time with a clear password
    pub fn verify(&self, given: &str) -> bool {
        match self {
            Stored::Hash(h) => PasswordHash::new(h).is_ok_and(|ph| Argon2::default().verify_password(given.as_bytes(), &ph).is_ok()),
            Stored::Plain(p) => Sha256::digest(p.as_bytes()).ct_eq(&Sha256::digest(given.as_bytes())).into(),
        }
    }
}

/// Argon2id hash of a password, as AUTH_PASSWORD_HASH takes it
pub fn hash(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::encode_b64(&super::session::random::<16>()).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(Argon2::default().hash_password(password.as_bytes(), &salt).map_err(|e| anyhow::anyhow!("{e}"))?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_clear() {
        let h = hash("correct horse").unwrap();
        let s = Stored::new(Some(&h), None).unwrap();
        assert!(s.verify("correct horse") && !s.verify("Correct horse") && !s.verify(""));
        let p = Stored::new(None, Some("pw")).unwrap();
        assert!(p.verify("pw") && !p.verify("pw ") && !p.verify(""));
        assert!(Stored::new(Some("not a hash"), None).is_err());
        assert!(Stored::new(None, None).is_err());
    }
}
