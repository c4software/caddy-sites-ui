//! Certificates obtained by Caddy, read from its data directory
//! (`caddy/certificates/<issuer>/<name>/<name>.crt`, mounted read-only).
//! Only the certificates are read, never the private keys next to them.

use serde::Serialize;
use std::path::Path;

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Cert {
    /// Names covered (subject alternative names)
    pub names: Vec<String>,
    /// Organisation or common name of the issuer
    pub issuer: String,
    /// Caddy's directory for the issuer (acme-v02.api.letsencrypt.org-directory, local…)
    pub source: String,
    pub not_before: i64,
    pub not_after: i64,
}

/// Where a certificate is in its life. Caddy renews when a third of the
/// validity is left: below that, the renewal is late (`renew`); `expiring`
/// below a tenth of it or 7 days, whichever is shorter.
pub fn state(c: &Cert, now: i64) -> &'static str {
    let life = (c.not_after - c.not_before).max(1);
    let left = c.not_after - now;
    if left <= 0 {
        "expired"
    } else if left < (life / 10).min(7 * 86400) {
        "expiring"
    } else if left < life / 3 {
        "renew"
    } else {
        "ok"
    }
}

/// Reads one certificate (PEM, first block)
pub fn parse(pem: &[u8], source: &str) -> Option<Cert> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem).ok()?;
    let cert = pem.parse_x509().ok()?;
    let mut names: Vec<String> = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            match n {
                x509_parser::extensions::GeneralName::DNSName(d) => names.push(d.to_ascii_lowercase()),
                x509_parser::extensions::GeneralName::IPAddress(b) => {
                    if let Ok(a) = <[u8; 4]>::try_from(*b) {
                        names.push(std::net::IpAddr::from(a).to_string());
                    } else if let Ok(a) = <[u8; 16]>::try_from(*b) {
                        names.push(std::net::IpAddr::from(a).to_string());
                    }
                }
                _ => {}
            }
        }
    }
    if names.is_empty() {
        if let Some(cn) = cert.subject().iter_common_name().next().and_then(|c| c.as_str().ok()) {
            names.push(cn.to_ascii_lowercase());
        }
    }
    let issuer = cert.issuer();
    let issuer = issuer
        .iter_organization()
        .next()
        .or_else(|| issuer.iter_common_name().next())
        .and_then(|a| a.as_str().ok())
        .unwrap_or("?")
        .to_string();
    let v = cert.validity();
    Some(Cert { names, issuer, source: source.to_string(), not_before: v.not_before.timestamp(), not_after: v.not_after.timestamp() })
}

/// Certificates found under Caddy's data directory; none when it is not mounted
pub fn scan(data_dir: &Path) -> Option<Vec<Cert>> {
    let root = data_dir.join("caddy/certificates");
    let issuers = std::fs::read_dir(&root).ok()?;
    let mut out = Vec::new();
    for issuer in issuers.flatten() {
        let source = issuer.file_name().to_string_lossy().to_string();
        for name in std::fs::read_dir(issuer.path()).into_iter().flatten().flatten() {
            for f in std::fs::read_dir(name.path()).into_iter().flatten().flatten() {
                let p = f.path();
                if p.extension().and_then(|e| e.to_str()) != Some("crt") {
                    continue;
                }
                if let Some(c) = std::fs::read(&p).ok().and_then(|b| parse(&b, &source)) {
                    out.push(c);
                }
            }
        }
    }
    out.sort_by(|a, b| a.names.cmp(&b.names).then(b.not_after.cmp(&a.not_after)));
    Some(out)
}

/// Whether a certificate name covers a host (`*.example.com` covers one label)
pub fn covers(name: &str, host: &str) -> bool {
    let (name, host) = (name.to_ascii_lowercase(), host.to_ascii_lowercase());
    if name == host {
        return true;
    }
    match name.strip_prefix("*.") {
        Some(base) => host.split_once('.').is_some_and(|(label, rest)| !label.is_empty() && label != "*" && rest == base),
        None => false,
    }
}

/// Index of the certificate Caddy serves for a host
pub fn for_host(certs: &[Cert], host: &str, now: i64) -> Option<usize> {
    // A valid certificate before an expired one left on disk; then, as Caddy,
    // one naming the host exactly before a wildcard one; then the one valid the longest
    let exact = |c: &&Cert| c.names.iter().any(|n| n.eq_ignore_ascii_case(host));
    certs
        .iter()
        .enumerate()
        .filter(|(_, c)| c.names.iter().any(|n| covers(n, host)))
        .max_by_key(|(_, c)| (c.not_after > now, exact(c), c.not_after))
        .map(|(i, _)| i)
}

/// A site address without its scheme (any case)
pub fn without_scheme(address: &str) -> &str {
    let a = address.trim();
    match a.find("://") {
        Some(i) if a[..i].eq_ignore_ascii_case("https") || a[..i].eq_ignore_ascii_case("http") => &a[i + 3..],
        _ => a,
    }
}

/// Host of a site address that gets a certificate: no scheme http://, no port 80
pub fn tls_host(address: &str) -> Option<String> {
    if address.trim().get(..7).is_some_and(|s| s.eq_ignore_ascii_case("http://")) {
        return None;
    }
    // A path matcher after the host (example.com/api) is not part of it
    let a = without_scheme(address).split('/').next().unwrap_or_default();
    let (host, port) = match a.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') || h.ends_with(']') => (h, Some(p)),
        _ => (a, None),
    };
    if port == Some("80") || host.is_empty() || host.starts_with(':') {
        return None;
    }
    Some(host.trim_matches(['[', ']']).to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        assert!(covers("app.example.com", "APP.example.com"));
        assert!(covers("*.example.com", "app.example.com"));
        assert!(!covers("*.example.com", "a.b.example.com"));
        assert!(!covers("*.example.com", "example.com"));
        assert!(covers("*.example.com", "*.example.com"));
        assert!(!covers("app.example.com", "other.example.com"));
    }

    #[test]
    fn site_hosts() {
        assert_eq!(tls_host("app.example.com").as_deref(), Some("app.example.com"));
        assert_eq!(tls_host("https://app.example.com:8443").as_deref(), Some("app.example.com"));
        assert_eq!(tls_host("http://app.example.com"), None);
        assert_eq!(tls_host("app.example.com:80"), None);
        assert_eq!(tls_host(":443"), None);
        assert_eq!(tls_host("HTTP://app.example.com"), None);
        assert_eq!(tls_host("app.example.com:80/api"), None);
        assert_eq!(tls_host("HTTPS://App.example.com/api").as_deref(), Some("app.example.com"));
    }

    #[test]
    fn exact_first_then_the_latest() {
        let c = |names: &[&str], until| Cert { names: names.iter().map(|s| s.to_string()).collect(), issuer: "x".into(), source: "s".into(), not_before: 0, not_after: until };
        let certs = vec![c(&["a.example.com"], 10), c(&["*.example.com"], 30), c(&["a.example.com"], 20)];
        // As Caddy: the certificate naming the host, even if a wildcard one lasts longer
        assert_eq!(certs[for_host(&certs, "a.example.com", 0).unwrap()].not_after, 20);
        assert_eq!(certs[for_host(&certs, "b.example.com", 0).unwrap()].not_after, 30);
        assert!(for_host(&certs, "example.com", 0).is_none());
        // The exact one expired, the wildcard one valid: the wildcard one serves
        assert_eq!(certs[for_host(&certs, "a.example.com", 25).unwrap()].not_after, 30);
    }

    #[test]
    fn states() {
        let day = 86400;
        // 90 days, like Let's Encrypt
        let le = Cert { names: vec![], issuer: String::new(), source: String::new(), not_before: 0, not_after: 90 * day };
        assert_eq!(state(&le, 10 * day), "ok");
        assert_eq!(state(&le, 61 * day), "renew");
        assert_eq!(state(&le, 84 * day), "expiring");
        assert_eq!(state(&le, 91 * day), "expired");
        // 12 hours, like Caddy's internal CA: a few hours left is normal
        let local = Cert { not_after: 12 * 3600, ..le };
        assert_eq!(state(&local, 6 * 3600), "ok");
        assert_eq!(state(&local, 10 * 3600), "renew");
        assert_eq!(state(&local, 11 * 3600), "expiring");
    }

    #[test]
    fn reads_a_certificate() {
        // Self-signed, CN=test.example.com, SAN test.example.com + 10.0.0.1, O=Test CA issuer
        let pem = include_bytes!("../tests/data/test-cert.pem");
        let c = parse(pem, "local").expect("parsed");
        assert_eq!(c.names, vec!["test.example.com", "10.0.0.1"]);
        assert_eq!(c.issuer, "Test CA");
        assert!(c.not_after > c.not_before);
    }
}
