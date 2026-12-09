//! Signed cookies: the session of a user, and the state of an OIDC login
//! under way. Each is `payload.signature`, both base64url: the payload is
//! JSON, the signature its HMAC-SHA256 under the server's key, with the
//! kind of cookie signed too (one kind is never taken for the other).
//! A new key ends every session.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::Sha256;
use std::path::Path;

type HmacSha256 = Hmac<Sha256>;

/// Shortest SESSION_SECRET accepted
const MIN_SECRET: usize = 32;

/// Random bytes from the system
pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("system random source");
    b
}

/// Random token, base64url
pub fn token() -> String {
    B64.encode(random::<32>())
}

pub fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub fn unb64(s: &str) -> Option<Vec<u8>> {
    B64.decode(s.trim_end_matches('=')).ok()
}

pub struct Keys {
    key: Vec<u8>,
}

impl Keys {
    /// From SESSION_SECRET, or from a key kept in `dir` (made at the first
    /// start, readable by this user only); in memory if it cannot be kept
    pub fn load(secret: Option<&str>, dir: &Path) -> anyhow::Result<Keys> {
        if let Some(s) = secret {
            anyhow::ensure!(s.len() >= MIN_SECRET, "SESSION_SECRET : au moins {MIN_SECRET} caractères (par ex. openssl rand -base64 48)");
            return Ok(Keys { key: s.as_bytes().to_vec() });
        }
        let path = dir.join("session.key");
        if let Some(key) = std::fs::read_to_string(&path).ok().and_then(|t| unb64(t.trim())).filter(|k| k.len() >= 32) {
            return Ok(Keys { key });
        }
        let key = random::<32>().to_vec();
        // Said: without a volume for this folder, sessions and tokens go with each new container
        eprintln!("auth: new session key in {} (keep this folder in a volume: tokens and sessions live there)", dir.display());
        if let Err(e) = write_private(&path, &b64(&key)) {
            eprintln!("auth: session key not kept ({e}): sessions end when the server stops");
        }
        Ok(Keys { key })
    }

    fn mac(&self, kind: &str, payload: &str) -> HmacSha256 {
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("any key length");
        mac.update(kind.as_bytes());
        mac.update(b".");
        mac.update(payload.as_bytes());
        mac
    }

    /// Keyed digest of `data`, base64url (16 characters): says whether
    /// settings changed without giving anything to guess them from
    pub fn digest(&self, data: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("any key length");
        mac.update(b"fingerprint.");
        mac.update(data);
        b64(&mac.finalize().into_bytes())[..16].to_string()
    }

    /// `value` signed as a cookie of this kind
    pub fn seal<T: Serialize>(&self, kind: &str, value: &T) -> String {
        let payload = b64(serde_json::to_string(value).unwrap_or_default().as_bytes());
        let sig = b64(&self.mac(kind, &payload).finalize().into_bytes());
        format!("{payload}.{sig}")
    }

    /// The value, when the signature is right for this kind (compared in constant time)
    pub fn open<T: DeserializeOwned>(&self, kind: &str, sealed: &str) -> Option<T> {
        let (payload, sig) = sealed.split_once('.')?;
        self.mac(kind, payload).verify_slice(&unb64(sig)?).ok()?;
        serde_json::from_slice(&unb64(payload)?).ok()
    }
}

/// Written once, readable by this user only
pub fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", b64(&random::<6>())));
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Value of a cookie in the request headers
pub fn cookie<'a>(headers: &'a axum::http::HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open() {
        let k = Keys { key: b"0123456789abcdef0123456789abcdef".to_vec() };
        let s = k.seal("session", &("me", 42));
        assert_eq!(k.open::<(String, u64)>("session", &s), Some(("me".into(), 42)));
        // Another kind of cookie, changed payload, other key, garbage: refused
        assert_eq!(k.open::<(String, u64)>("login", &s), None);
        let (p, sig) = s.split_once('.').unwrap();
        let other = b64(serde_json::to_string(&("admin", 42)).unwrap().as_bytes());
        assert_eq!(k.open::<(String, u64)>("session", &format!("{other}.{sig}")), None);
        assert_eq!(Keys { key: b"another key, long enough for a test".to_vec() }.open::<(String, u64)>("session", &s), None);
        assert_eq!(k.open::<(String, u64)>("session", p), None);
        assert_eq!(k.open::<(String, u64)>("session", "x.y"), None);
        let mut h = axum::http::HeaderMap::new();
        h.insert(axum::http::header::COOKIE, "a=1; csu=abc.def; b=2".parse().unwrap());
        assert_eq!(cookie(&h, "csu"), Some("abc.def"));
        assert_eq!(cookie(&h, "cs"), None);
        assert!(Keys::load(Some("short"), Path::new("/nonexistent")).is_err());
    }
}
