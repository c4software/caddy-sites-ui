//! Addresses, hosts and site addresses

use crate::util::text::cut;
use std::net::IpAddr;

/// An IPv4 address written as IPv6 (`::ffff:a.b.c.d`) as the IPv4 one
pub fn unmapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Host header without port, IPv6 literals kept whole
pub fn host_name(h: &str) -> String {
    let h = h.trim();
    let name = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        h.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map_or(h, |(n, _)| n)
    };
    cut(name.to_lowercase(), 253)
}

/// A site address without its scheme (any case)
pub fn without_scheme(address: &str) -> &str {
    let a = address.trim();
    match a.find("://") {
        Some(i) if a[..i].eq_ignore_ascii_case("https") || a[..i].eq_ignore_ascii_case("http") => &a[i + 3..],
        _ => a,
    }
}

/// A site address without scheme nor path (example.com/api: example.com), port kept
pub fn authority(address: &str) -> &str {
    without_scheme(address).split('/').next().unwrap_or_default()
}

/// Key of a host in the statistics: its name, with its port when it is not
/// 80 nor 443 (a site on gitlab.example.com:5050 is not gitlab.example.com)
pub fn host_key(h: &str) -> String {
    let h = h.trim();
    let port = if let Some(rest) = h.strip_prefix('[') {
        rest.split_once(']').and_then(|(_, p)| p.strip_prefix(':'))
    } else {
        h.rsplit_once(':').map(|(_, p)| p)
    };
    let name = host_name(h);
    match port.filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) && *p != "80" && *p != "443") {
        Some(p) => format!("{name}:{p}"),
        None => name,
    }
}

/// Host of a site address, as requests name it (`host_key`): no scheme nor path
pub fn address_host(address: &str) -> String {
    host_key(authority(address))
}

/// Whether a name covers a host, case ignored: itself, or for
/// `*.example.com` any host one label below
pub fn covers(name: &str, host: &str) -> bool {
    if name.eq_ignore_ascii_case(host) {
        return true;
    }
    match name.strip_prefix("*.") {
        Some(base) => host.split_once('.').is_some_and(|(label, rest)| !label.is_empty() && rest.eq_ignore_ascii_case(base)),
        None => false,
    }
}

/// An address range `ip/bits` (an address alone: all its bits)
#[derive(Clone, Copy, Debug)]
pub struct Range(IpAddr, u8);

impl Range {
    pub fn parse(s: &str) -> Option<Range> {
        let (ip, bits) = s.trim().split_once('/').map_or((s.trim(), None), |(i, b)| (i, Some(b)));
        let ip: IpAddr = ip.parse().ok()?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            // Digits only (no sign), as Caddy reads them
            Some(b) if (1..=3).contains(&b.len()) && b.bytes().all(|c| c.is_ascii_digit()) => b.parse().ok().filter(|b| *b <= max)?,
            Some(_) => return None,
            None => max,
        };
        Some(Range(ip, bits))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let wide = |ip: IpAddr| match ip {
            IpAddr::V4(v) => (u128::from(u32::from(v)), 32),
            IpAddr::V6(v) => (u128::from(v), 128),
        };
        let ((a, la), (b, lb)) = (wide(self.0), wide(ip));
        if la != lb {
            return false;
        }
        let shift = la - u32::from(self.1);
        self.1 == 0 || a >> shift == b >> shift
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(host_name("Example.COM:443"), "example.com");
        assert_eq!(host_name("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(host_name("a.example.com"), "a.example.com");
        assert_eq!(address_host("HTTPS://App.example.com:8443/api"), "app.example.com:8443");
        assert_eq!(address_host("https://app.example.com:443/"), "app.example.com");
        assert_eq!(address_host("http://app.example.com:80"), "app.example.com");
        assert_eq!(host_key("Forge.example.com:5050"), "forge.example.com:5050");
        assert_eq!(host_key("forge.example.com"), "forge.example.com");
        assert_eq!(host_key("[2001:db8::1]:8443"), "2001:db8::1:8443");
        assert_eq!(host_key("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(authority("http://example.com:80/x"), "example.com:80");
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(unmapped(ip("::ffff:192.0.2.1")), ip("192.0.2.1"));
        assert!(Range::parse("::/0").unwrap().contains(ip("2001:db8::1")) && !Range::parse("10.0.0.0/8").unwrap().contains(ip("::1")));
        assert!(Range::parse("10.0.0.0/+8").is_none() && Range::parse("10.0.0.0/").is_none() && Range::parse("10.0.0.0/0008").is_none());
    }

    #[test]
    fn wildcards() {
        assert!(covers("app.example.com", "APP.example.com"));
        assert!(covers("*.example.com", "app.example.com"));
        assert!(covers("*.Example.com", "app.example.COM"));
        assert!(!covers("*.example.com", "a.b.example.com"));
        assert!(!covers("*.example.com", "example.com"));
        assert!(!covers("*.example.com", ".example.com"));
        assert!(covers("*.example.com", "*.example.com"));
        assert!(!covers("*.example.com", "*.b.example.com"));
        assert!(!covers("app.example.com", "other.example.com"));
    }
}
