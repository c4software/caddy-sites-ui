//! OpenID Connect, authorization code flow with PKCE, for a confidential
//! client. The ID token comes straight from the provider's token endpoint
//! over TLS: as OpenID Connect Core 3.1.3.7 allows, TLS stands for its
//! signature; its issuer, audience, expiry and nonce are checked.

use super::session::{b64, token, unb64, Keys};
use crate::config::OidcConfig;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

/// Kind of the signed cookie of a login under way
const PENDING_KIND: &str = "oidc-login";
/// How long a login may take at the provider
pub const PENDING_SECS: u64 = 600;
/// Provider settings are read again after this
const META_TTL: Duration = Duration::from_secs(3600);
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Deserialize)]
struct Meta {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Vec<String>,
}

/// A login under way, kept in a signed cookie until the provider sends the user back
#[derive(Serialize, Deserialize)]
pub struct Pending {
    state: String,
    nonce: String,
    verifier: String,
    pub next: String,
    exp: u64,
}

pub struct Oidc {
    cfg: OidcConfig,
    redirect_uri: String,
    /// Never follows a redirection: the token and userinfo answers come from the endpoints named, over TLS
    agent: ureq::Agent,
    meta: tokio::sync::Mutex<Option<(Instant, Meta)>>,
}

/// Why a login failed: a code the login page shows, the details for the server's log
pub struct Fail {
    pub code: &'static str,
    pub detail: String,
}

fn fail(code: &'static str, detail: impl Into<String>) -> Fail {
    Fail { code, detail: detail.into() }
}

impl Oidc {
    pub fn new(cfg: OidcConfig, public_url: Option<&str>) -> anyhow::Result<Oidc> {
        anyhow::ensure!(!cfg.client_id.is_empty() && !cfg.client_secret.is_empty(), "OIDC_ISSUER demande OIDC_CLIENT_ID et OIDC_CLIENT_SECRET");
        let public = public_url.ok_or_else(|| anyhow::anyhow!("OIDC_ISSUER demande PUBLIC_URL (adresse de cette interface, https://…)"))?;
        anyhow::ensure!(cfg.issuer.starts_with("https://") || cfg.allow_http, "OIDC_ISSUER doit être en https (OIDC_ALLOW_HTTP=on pour un essai)");
        anyhow::ensure!(public.starts_with("https://") || public.starts_with("http://"), "PUBLIC_URL doit commencer par https://");
        if cfg.users.is_empty() && cfg.groups.is_empty() {
            eprintln!("auth: every user of the OIDC provider is let in (OIDC_ALLOWED_USERS and OIDC_ALLOWED_GROUPS empty)");
        }
        let agent = ureq::AgentBuilder::new().redirects(0).timeout(HTTP_TIMEOUT).build();
        Ok(Oidc { redirect_uri: format!("{public}/auth/callback"), cfg, agent, meta: tokio::sync::Mutex::new(None) })
    }

    /// An endpoint of the provider: https, unless OIDC_ALLOW_HTTP
    fn secure(&self, url: &str) -> bool {
        url.starts_with("https://") || (self.cfg.allow_http && url.starts_with("http://"))
    }

    async fn get_json(&self, url: String, bearer: Option<String>) -> Result<Value, String> {
        let agent = self.agent.clone();
        blocking(move || {
            let mut req = agent.get(&url);
            if let Some(b) = bearer {
                req = req.set("Authorization", &format!("Bearer {b}"));
            }
            json_of(req.call())
        })
        .await
    }

    /// The provider's settings, from its discovery document (kept an hour)
    async fn meta(&self) -> Result<Meta, Fail> {
        let mut cached = self.meta.lock().await;
        if let Some((_, m)) = cached.as_ref().filter(|(at, _)| at.elapsed() < META_TTL) {
            return Ok(m.clone());
        }
        let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer);
        let v = self.get_json(url, None).await.map_err(|e| fail("provider", e))?;
        let m: Meta = serde_json::from_value(v).map_err(|e| fail("provider", format!("discovery: {e}")))?;
        if m.issuer.trim_end_matches('/') != self.cfg.issuer {
            return Err(fail("provider", format!("issuer {} instead of {}", m.issuer, self.cfg.issuer)));
        }
        let endpoints = [Some(&m.authorization_endpoint), Some(&m.token_endpoint), m.userinfo_endpoint.as_ref()];
        if let Some(bad) = endpoints.into_iter().flatten().find(|u| !self.secure(u)) {
            return Err(fail("provider", format!("endpoint not in https: {bad}")));
        }
        *cached = Some((Instant::now(), m.clone()));
        Ok(m)
    }

    /// Where to send the browser, and the login under way to keep in a cookie
    pub async fn start(&self, keys: &Keys, next: String) -> Result<(String, String), Fail> {
        let m = self.meta().await?;
        let p = Pending { state: token(), nonce: token(), verifier: token(), next, exp: now() + PENDING_SECS };
        let challenge = b64(&Sha256::digest(p.verifier.as_bytes()));
        let query = [
            ("response_type", "code"),
            ("client_id", &self.cfg.client_id),
            ("redirect_uri", &self.redirect_uri),
            ("scope", &self.cfg.scopes),
            ("state", &p.state),
            ("nonce", &p.nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ];
        let mut url = url::Url::parse(&m.authorization_endpoint).map_err(|e| fail("provider", e.to_string()))?;
        url.query_pairs_mut().extend_pairs(query);
        Ok((url.to_string(), keys.seal(PENDING_KIND, &p)))
    }

    /// The provider sent the user back: the name of the user let in, and where to go
    pub async fn finish(&self, keys: &Keys, pending: Option<&str>, code: &str, state: &str) -> Result<(String, String), Fail> {
        let p: Pending = pending.and_then(|c| keys.open(PENDING_KIND, c)).ok_or_else(|| fail("expired", "no login under way in this browser"))?;
        if p.exp < now() {
            return Err(fail("expired", "login took too long"));
        }
        if !bool::from(subtle::ConstantTimeEq::ct_eq(p.state.as_bytes(), state.as_bytes())) {
            return Err(fail("expired", "state differs"));
        }
        let m = self.meta().await?;
        // client_secret_basic unless the provider takes only client_secret_post
        let basic = m.token_endpoint_auth_methods_supported.is_empty() || m.token_endpoint_auth_methods_supported.iter().any(|a| a == "client_secret_basic");
        let mut form = vec![("grant_type", "authorization_code".to_string()), ("code", code.to_string()), ("redirect_uri", self.redirect_uri.clone()), ("code_verifier", p.verifier.clone())];
        let mut req = self.agent.post(&m.token_endpoint);
        if basic {
            let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
            let pair = format!("{}:{}", enc(&self.cfg.client_id), enc(&self.cfg.client_secret));
            req = req.set("Authorization", &format!("Basic {}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, pair)));
        } else {
            form.push(("client_id", self.cfg.client_id.clone()));
            form.push(("client_secret", self.cfg.client_secret.clone()));
        }
        let tokens = blocking(move || {
            let pairs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
            json_of(req.send_form(&pairs))
        })
        .await
        .map_err(|e| fail("provider", format!("token: {e}")))?;
        let id = tokens["id_token"].as_str().ok_or_else(|| fail("provider", "no id_token"))?;
        let mut claims = self.check_id_token(id, &m.issuer, &p.nonce).map_err(|e| fail("token", e))?;
        // What the ID token lacks (groups, name, e-mail): from the userinfo endpoint, for the same subject
        let lacks_groups = !self.cfg.groups.is_empty() && claims.get(&self.cfg.groups_claim).is_none();
        // The e-mail too when users are let in by it
        let lacks_name = (claims.get("preferred_username").is_none() || !self.cfg.users.is_empty()) && claims.get("email").is_none();
        if let (true, Some(url), Some(access)) = (lacks_groups || lacks_name, m.userinfo_endpoint.clone(), tokens["access_token"].as_str()) {
            match self.get_json(url, Some(access.to_string())).await {
                Ok(info) if info["sub"].as_str().is_some_and(|s| Some(s) == claims["sub"].as_str()) => {
                    for k in ["preferred_username", "email", "email_verified", self.cfg.groups_claim.as_str()] {
                        if claims.get(k).is_none() && info.get(k).is_some() {
                            claims[k] = info[k].clone();
                        }
                    }
                }
                Ok(_) => eprintln!("auth: OIDC userinfo for another subject, ignored"),
                Err(e) => eprintln!("auth: OIDC userinfo: {e}"),
            }
        }
        let groups = strings(&claims[&self.cfg.groups_claim]);
        let name = ["preferred_username", "email", "sub"].iter().find_map(|k| claims[*k].as_str().filter(|s| !s.is_empty())).unwrap_or_default().to_string();
        // An e-mail the provider says it has not verified names nobody
        let verified = claims["email_verified"] != Value::Bool(false);
        let ids: Vec<&str> = ["sub", "preferred_username"].iter().chain(verified.then_some(&"email")).filter_map(|k| claims[*k].as_str()).collect();
        if !self.allowed(&ids, &groups) {
            return Err(fail("denied", format!("{name} not allowed")));
        }
        Ok((name, p.next))
    }

    fn check_id_token(&self, jwt: &str, issuer: &str, nonce: &str) -> Result<Value, String> {
        let parts: Vec<&str> = jwt.split('.').collect();
        if parts.len() != 3 {
            return Err("id_token is not a JWT".into());
        }
        let c: Value = unb64(parts[1]).and_then(|p| serde_json::from_slice(&p).ok()).ok_or("id_token unreadable")?;
        if c["iss"].as_str() != Some(issuer) {
            return Err("id_token of another issuer".into());
        }
        let aud = strings(&c["aud"]);
        let azp = c.get("azp").map(|a| a.as_str() == Some(self.cfg.client_id.as_str()));
        if !aud.contains(&self.cfg.client_id) || azp == Some(false) || (aud.len() > 1 && azp.is_none()) {
            return Err("id_token for another client".into());
        }
        if c["exp"].as_u64().is_none_or(|e| e.saturating_add(60) < now()) {
            return Err("id_token expired".into());
        }
        if c["nonce"].as_str() != Some(nonce) {
            return Err("id_token of another login".into());
        }
        if c["sub"].as_str().is_none_or(str::is_empty) {
            return Err("id_token without subject".into());
        }
        Ok(c)
    }

    fn allowed(&self, ids: &[&str], groups: &[String]) -> bool {
        (self.cfg.users.is_empty() && self.cfg.groups.is_empty())
            || self.cfg.users.iter().any(|u| ids.iter().any(|i| i.eq_ignore_ascii_case(u)))
            || self.cfg.groups.iter().any(|g| groups.iter().any(|x| x == g))
    }
}

/// JSON of an answer; an error status or a redirection is an error
fn json_of(r: Result<ureq::Response, ureq::Error>) -> Result<Value, String> {
    let r = r.map_err(http_err)?;
    if r.status() >= 300 {
        return Err(format!("{} {} (redirections not followed)", r.status(), r.status_text()));
    }
    r.into_string().map_err(|e| e.to_string()).and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
}

/// A claim that is a string or a list of strings
fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
        _ => Vec::new(),
    }
}

fn http_err(e: ureq::Error) -> String {
    match e {
        ureq::Error::Status(code, r) => {
            let body: String = r.into_string().unwrap_or_default().chars().take(300).collect();
            format!("provider answered {code} {body}")
        }
        e => format!("provider unreachable: {e}"),
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tokio::task::spawn_blocking(f).await.map_err(|e| e.to_string())?
}

fn now() -> u64 {
    crate::app::now() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oidc(users: &[&str], groups: &[&str]) -> Oidc {
        let cfg = OidcConfig {
            issuer: "https://id.example.com".into(),
            client_id: "csu".into(),
            client_secret: "s".into(),
            users: users.iter().map(|s| s.to_string()).collect(),
            groups: groups.iter().map(|s| s.to_string()).collect(),
            groups_claim: "groups".into(),
            ..Default::default()
        };
        Oidc::new(cfg, Some("https://ui.example.com")).unwrap()
    }

    fn jwt(claims: Value) -> String {
        format!("e30.{}.sig", b64(claims.to_string().as_bytes()))
    }

    #[test]
    fn id_token_checks() {
        let o = oidc(&[], &[]);
        let good = serde_json::json!({"iss": "https://id.example.com", "aud": "csu", "exp": now() + 300, "nonce": "n", "sub": "1"});
        assert!(o.check_id_token(&jwt(good.clone()), "https://id.example.com", "n").is_ok());
        for (k, v) in [("iss", serde_json::json!("https://evil")), ("aud", serde_json::json!("other")), ("exp", serde_json::json!(now() - 3600)), ("nonce", serde_json::json!("x"))] {
            let mut c = good.clone();
            c[k] = v;
            assert!(o.check_id_token(&jwt(c), "https://id.example.com", "n").is_err(), "{k}");
        }
        // Several audiences: this one must be the authorized party
        let mut c = good.clone();
        c["aud"] = serde_json::json!(["csu", "other"]);
        assert!(o.check_id_token(&jwt(c.clone()), "https://id.example.com", "n").is_err());
        c["azp"] = serde_json::json!("csu");
        assert!(o.check_id_token(&jwt(c), "https://id.example.com", "n").is_ok());
        assert!(o.check_id_token("garbage", "https://id.example.com", "n").is_err());
    }

    #[test]
    fn who_is_let_in() {
        assert!(oidc(&[], &[]).allowed(&["1"], &[]));
        let o = oidc(&["Me@Example.com"], &["admins"]);
        assert!(o.allowed(&["1", "me", "me@example.com"], &[]));
        assert!(o.allowed(&["2"], &["admins".into()]));
        assert!(!o.allowed(&["2", "you"], &["users".into()]));
        // Group names are compared exactly
        assert!(!o.allowed(&["2"], &["Admins".into()]));
        let mut cfg = OidcConfig { issuer: "http://id".into(), client_id: "c".into(), client_secret: "s".into(), ..Default::default() };
        assert!(Oidc::new(cfg.clone(), Some("https://ui")).is_err());
        cfg.allow_http = true;
        assert!(Oidc::new(cfg.clone(), Some("https://ui")).is_ok());
        assert!(Oidc::new(cfg, None).is_err());
    }
}
