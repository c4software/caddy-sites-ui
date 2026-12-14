//! `OpenID` Connect, authorization code flow with PKCE, for a confidential
//! client. The ID token comes straight from the provider's token endpoint
//! over TLS: as `OpenID` Connect Core 3.1.3.7 allows, TLS stands for its
//! signature; its issuer, audience, expiry and nonce are checked.

use super::session::Keys;
use crate::util::crypto::{b64, digest, token, unb64};
use crate::util::time::now_secs as now;
use crate::config::OidcConfig;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{Duration, Instant};

/// Kind of the signed cookie of a login under way
const PENDING_KIND: &str = "oidc-login";
/// How long a login may take at the provider
pub const PENDING_SECS: i64 = 600;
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
    exp: i64,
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
            anyhow::ensure!(cfg.allow_any, "OIDC_ALLOWED_USERS ou OIDC_ALLOWED_GROUPS attendu (OIDC_ALLOW_ANY=on pour laisser entrer tout compte du fournisseur)");
            eprintln!("auth: every user of the OIDC provider is let in (OIDC_ALLOW_ANY=on)");
        }
        for u in &cfg.users {
            anyhow::ensure!(Allowed::parse(u).is_some(), "OIDC_ALLOWED_USERS : {u:?} n'est ni sub:…, ni email:…, ni domain:…, ni username:…, ni une adresse e-mail");
        }
        let agent = ureq::AgentBuilder::new().redirects(0).timeout(HTTP_TIMEOUT).build();
        Ok(Oidc { redirect_uri: format!("{public}/auth/callback"), cfg, agent, meta: tokio::sync::Mutex::new(None) })
    }

    /// An endpoint on the issuer's host and port, or on one of `OIDC_ENDPOINT_HOSTS`
    /// (`host` for its default port, or `host:port`), without credentials in it
    fn endpoint_host_ok(&self, endpoint: &str) -> bool {
        let place = |u: &url::Url| Some((u.host_str()?.to_ascii_lowercase(), u.port_or_known_default()?));
        let issuer = url::Url::parse(&self.cfg.issuer).ok().as_ref().and_then(place);
        let Ok(u) = url::Url::parse(endpoint) else { return false };
        let Some((host, port)) = place(&u).filter(|_| u.username().is_empty() && u.password().is_none()) else { return false };
        let listed = self.cfg.endpoint_hosts.iter().any(|e| *e == format!("{host}:{port}") || (*e == host && u.port().is_none()));
        issuer.as_ref() == Some(&(host, port)) || listed
    }

    /// An endpoint of the provider: https, unless `OIDC_ALLOW_HTTP`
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
        // The secret and the tokens go to the issuer's host only (or hosts
        // named in OIDC_ENDPOINT_HOSTS): a changed discovery document cannot
        // send them elsewhere, to a service of the local network say
        if let Some(bad) = [Some(&m.token_endpoint), m.userinfo_endpoint.as_ref()].into_iter().flatten().find(|u| !self.endpoint_host_ok(u)) {
            return Err(fail("provider", format!("endpoint on another host: {bad} (OIDC_ENDPOINT_HOSTS)")));
        }
        *cached = Some((Instant::now(), m.clone()));
        Ok(m)
    }

    /// Where to send the browser, and the login under way to keep in a cookie
    pub async fn start(&self, keys: &Keys, next: String) -> Result<(String, String), Fail> {
        let m = self.meta().await?;
        let p = Pending { state: token(), nonce: token(), verifier: token(), next, exp: now() + PENDING_SECS };
        let challenge = b64(&digest(&p.verifier));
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

    /// The provider sent the user back: the user let in, and where to go
    pub async fn finish(&self, keys: &Keys, pending: Option<&str>, code: &str, state: &str) -> Result<(super::Login, String), Fail> {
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
            let enc = crate::util::text::url_encode;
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
        // What the ID token lacks (groups, name, a verified e-mail): from the
        // userinfo endpoint, for the same subject
        let missing = |c: &Value, k: &str| c.get(k).is_none_or(Value::is_null);
        let lacks_groups = !self.cfg.groups.is_empty() && missing(&claims, &self.cfg.groups_claim);
        // (also the author of the changes backed up)
        let lacks_email = missing(&claims, "email") || missing(&claims, "email_verified");
        let by_username = self.cfg.users.iter().any(|u| matches!(Allowed::parse(u), Some(Allowed::Username(_))));
        let lacks_name = missing(&claims, "preferred_username") && (by_username || missing(&claims, "email"));
        // The full name: the author of the changes backed up
        let lacks_full = missing(&claims, "name") && (missing(&claims, "given_name") || missing(&claims, "family_name"));
        if let (true, Some(url), Some(access)) = (lacks_groups || lacks_email || lacks_name || lacks_full, m.userinfo_endpoint.clone(), tokens["access_token"].as_str()) {
            match self.get_json(url, Some(access.to_string())).await {
                Ok(info) if info["sub"].as_str().is_some_and(|s| Some(s) == claims["sub"].as_str()) => {
                    for k in ["preferred_username", "name", "given_name", "family_name", self.cfg.groups_claim.as_str()] {
                        if missing(&claims, k) && !missing(&info, k) {
                            claims[k] = info[k].clone();
                        }
                    }
                    // The e-mail and whether it is verified go together: both
                    // from the ID token, or both from userinfo (for the same address)
                    let same = missing(&claims, "email") || claims["email"] == info["email"];
                    if same && !missing(&info, "email") && (missing(&claims, "email") || missing(&claims, "email_verified")) {
                        claims["email"] = info["email"].clone();
                        claims["email_verified"] = info["email_verified"].clone();
                    }
                }
                Ok(_) => eprintln!("auth: OIDC userinfo for another subject, ignored"),
                Err(e) => eprintln!("auth: OIDC userinfo: {}", crate::util::text::loggable(&e)),
            }
        }
        let groups = strings(&claims[&self.cfg.groups_claim]);
        let name = ["preferred_username", "email", "sub"].iter().find_map(|k| claims[*k].as_str().filter(|s| !s.is_empty())).unwrap_or_default().to_string();
        // An e-mail counts only when the provider says it verified it
        let verified = claims["email_verified"] == Value::Bool(true);
        let who = Who {
            sub: claims["sub"].as_str().unwrap_or_default(),
            email: claims["email"].as_str().filter(|_| verified),
            username: claims["preferred_username"].as_str(),
            hd: claims["hd"].as_str(),
        };
        if !self.allowed(&who, &groups) {
            return Err(fail("denied", format!("{name} not allowed")));
        }
        Ok((super::Login { name, full: full_name(&claims), email: who.email.filter(|e| plain_email(e)).map_or_default(str::to_string) }, p.next))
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
        if c["exp"].as_i64().is_none_or(|e| e.saturating_add(60) < now()) {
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

    fn allowed(&self, who: &Who, groups: &[String]) -> bool {
        // Google: anyone may open a personal account with an address of the
        // domain; only the accounts the domain manages have its `hd` claim
        let google = self.cfg.issuer.trim_end_matches('/') == GOOGLE;
        (self.cfg.users.is_empty() && self.cfg.groups.is_empty() && self.cfg.allow_any)
            || self.cfg.users.iter().filter_map(|u| Allowed::parse(u)).any(|a| a.matches(who, google))
            || self.cfg.groups.iter().any(|g| groups.iter().any(|x| x == g))
    }
}

const GOOGLE: &str = "https://accounts.google.com";

/// An e-mail kept in the session: bounded, nothing a git author refuses
fn plain_email(e: &str) -> bool {
    e.len() <= 200 && e.contains('@') && !e.chars().any(|c| matches!(c, '<' | '>') || c.is_control() || c.is_whitespace())
}

/// The full name the provider gives: `name`, else given and family names
fn full_name(claims: &Value) -> String {
    let get = |k: &str| claims[k].as_str().map_or_default(str::trim).to_string();
    let name = get("name");
    let full = if name.is_empty() { format!("{} {}", get("given_name"), get("family_name")).trim().to_string() } else { name };
    full.chars().filter(|c| !c.is_control()).take(100).collect()
}

/// The user as the provider names it; `email` only when verified
struct Who<'a> {
    sub: &'a str,
    email: Option<&'a str>,
    username: Option<&'a str>,
    /// Google: domain of the Workspace account
    hd: Option<&'a str>,
}

/// An entry of `OIDC_ALLOWED_USERS`: `sub:…` (exact), `email:…` or a bare
/// address with @ (verified e-mail, any case), `domain:…` (a verified e-mail
/// of that domain exactly, not of its subdomains), `username:…` (only safe
/// when users cannot change their name at the provider)
enum Allowed<'a> {
    Sub(&'a str),
    Email(&'a str),
    Domain(&'a str),
    Username(&'a str),
}

impl<'a> Allowed<'a> {
    fn parse(entry: &'a str) -> Option<Allowed<'a>> {
        let e = entry.trim();
        let typed = |p: &str| e.strip_prefix(p).map(str::trim).filter(|v| !v.is_empty());
        if let Some(v) = typed("sub:") {
            Some(Allowed::Sub(v))
        } else if let Some(v) = typed("email:") {
            Some(Allowed::Email(v))
        } else if let Some(v) = typed("domain:") {
            let label = |l: &str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
            let ok = v.contains('.') && v.split('.').all(label);
            ok.then_some(Allowed::Domain(v))
        } else if let Some(v) = typed("username:") {
            Some(Allowed::Username(v))
        } else {
            e.contains('@').then_some(Allowed::Email(e))
        }
    }

    /// `google`: a domain also needs the account to be one of the domain (`hd`)
    fn matches(&self, who: &Who, google: bool) -> bool {
        match self {
            Allowed::Sub(s) => who.sub == *s,
            Allowed::Email(m) => who.email.is_some_and(|e| e.eq_ignore_ascii_case(m)),
            Allowed::Domain(d) => {
                let mail = who.email.and_then(|e| e.split_once('@')).is_some_and(|(local, domain)| {
                    !local.is_empty() && !local.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '<' | '>')) && domain.eq_ignore_ascii_case(d)
                });
                mail && (!google || who.hd.is_some_and(|h| h.eq_ignore_ascii_case(d)))
            }
            Allowed::Username(u) => who.username == Some(*u),
        }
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
        e @ ureq::Error::Transport(_) => format!("provider unreachable: {e}"),
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tokio::task::spawn_blocking(f).await.map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_names() {
        assert_eq!(full_name(&serde_json::json!({ "name": " Élise Martin " })), "Élise Martin");
        assert_eq!(full_name(&serde_json::json!({ "given_name": "Élise", "family_name": "Martin" })), "Élise Martin");
        assert_eq!(full_name(&serde_json::json!({ "family_name": "Martin" })), "Martin");
        assert_eq!(full_name(&serde_json::json!({ "preferred_username": "elise" })), "");
    }

    fn oidc(users: &[&str], groups: &[&str]) -> Oidc {
        let cfg = OidcConfig {
            issuer: "https://id.example.com".into(),
            client_id: "csu".into(),
            client_secret: "s".into(),
            users: users.iter().map(ToString::to_string).collect(),
            groups: groups.iter().map(ToString::to_string).collect(),
            groups_claim: "groups".into(),
            allow_any: users.is_empty() && groups.is_empty(),
            ..Default::default()
        };
        Oidc::new(cfg, Some("https://ui.example.com")).unwrap()
    }

    fn jwt(claims: &Value) -> String {
        format!("e30.{}.sig", b64(claims.to_string().as_bytes()))
    }

    #[test]
    fn id_token_checks() {
        let o = oidc(&[], &[]);
        let good = serde_json::json!({"iss": "https://id.example.com", "aud": "csu", "exp": now() + 300, "nonce": "n", "sub": "1"});
        assert!(o.check_id_token(&jwt(&good), "https://id.example.com", "n").is_ok());
        for (k, v) in [("iss", serde_json::json!("https://evil")), ("aud", serde_json::json!("other")), ("exp", serde_json::json!(now() - 3600)), ("nonce", serde_json::json!("x"))] {
            let mut c = good.clone();
            c[k] = v;
            assert!(o.check_id_token(&jwt(&c), "https://id.example.com", "n").is_err(), "{k}");
        }
        // Several audiences: this one must be the authorized party
        let mut c = good;
        c["aud"] = serde_json::json!(["csu", "other"]);
        assert!(o.check_id_token(&jwt(&c), "https://id.example.com", "n").is_err());
        c["azp"] = serde_json::json!("csu");
        assert!(o.check_id_token(&jwt(&c), "https://id.example.com", "n").is_ok());
        assert!(o.check_id_token("garbage", "https://id.example.com", "n").is_err());
    }

    #[test]
    fn who_is_let_in() {
        let mut cfg = OidcConfig { issuer: "https://id".into(), client_id: "c".into(), client_secret: "s".into(), ..Default::default() };
        // No list: refused unless asked for
        assert!(Oidc::new(cfg.clone(), Some("https://ui")).is_err());
        cfg.allow_any = true;
        assert!(Oidc::new(cfg.clone(), Some("https://ui")).unwrap().allowed(&Who { sub: "1", email: None, username: None, hd: None }, &[]));
        let o = oidc(&["Me@Example.com", "sub:42", "username:carol"], &["admins"]);
        let who = |sub, email, username| Who { sub, email, username, hd: None };
        assert!(o.allowed(&who("1", Some("me@example.com"), None), &[]));
        assert!(o.allowed(&who("42", None, None), &[]));
        assert!(o.allowed(&who("7", None, Some("carol")), &[]));
        assert!(o.allowed(&who("2", None, None), &["admins".into()]));
        // An unverified e-mail is passed as none; names do not stand for e-mails or subjects
        assert!(!o.allowed(&who("2", None, Some("me@example.com")), &[]));
        assert!(!o.allowed(&who("2", None, Some("42")), &[]));
        assert!(!o.allowed(&who("2", None, Some("Carol")), &["Admins".into()]));
        // A domain: verified e-mails of that domain exactly
        let d = oidc(&["domain:Example.com"], &[]);
        assert!(d.allowed(&who("3", Some("alice@example.COM"), None), &[]));
        assert!(!d.allowed(&who("3", Some("alice@mail.example.com"), None), &[]));
        assert!(!d.allowed(&who("3", Some("alice@example.com.evil.test"), None), &[]));
        assert!(!d.allowed(&who("3", Some("@example.com"), None), &[]));
        assert!(!d.allowed(&who("3", None, Some("alice@example.com")), &[]));
        assert!(!d.allowed(&who("3", Some("evil@test@example.com"), None), &[]));
        assert!(!d.allowed(&who("3", Some("\"a\"@example.com"), None), &[]));
        // Google: only an account of the domain (hd), not a personal one with its address
        let mut g = oidc(&["domain:example.com"], &[]);
        g.cfg.issuer = GOOGLE.into();
        let ws = Who { sub: "4", email: Some("alice@example.com"), username: None, hd: Some("example.com") };
        assert!(g.allowed(&ws, &[]));
        assert!(!g.allowed(&Who { hd: None, ..ws }, &[]));
        assert!(!g.allowed(&Who { hd: Some("other.test"), sub: "4", email: Some("alice@example.com"), username: None }, &[]));
        for bad in ["domain:", "domain:example", "domain:@example.com", "domain:.example.com", "domain:exa mple.com", "domain:example..com", "domain:-example.com", "domain:example-.com"] {
            assert!(Allowed::parse(bad).is_none(), "{bad}");
        }
        cfg.users = vec!["bob".into()];
        cfg.allow_any = false;
        assert!(Oidc::new(cfg.clone(), Some("https://ui")).is_err());
        cfg.users = vec![];
        cfg.issuer = "http://id".into();
        cfg.allow_any = true;
        assert!(Oidc::new(cfg.clone(), Some("https://ui")).is_err());
        cfg.allow_http = true;
        assert!(Oidc::new(cfg.clone(), Some("https://ui")).is_ok());
        assert!(Oidc::new(cfg, None).is_err());
    }
}
