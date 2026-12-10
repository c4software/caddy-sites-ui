//! Text from outside, made safe to keep or to send on

/// Text from outside (a request, a provider) as one line of the server's
/// log: control characters replaced, length bounded
pub fn loggable(s: &str) -> String {
    s.chars().take(200).map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// Cuts a string to `max` bytes on a character boundary
pub fn cut(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut n = max;
        while !s.is_char_boundary(n) {
            n -= 1;
        }
        s.truncate(n);
        s.push('…');
    }
    s
}

/// Percent-encoded, for a query string or a header
pub fn url_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// The text of `url_encode`
pub fn url_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("u={s}").as_bytes()).next().map_or_default(|(_, u)| u.into_owned())
}

/// Bytes in lower-case hexadecimal
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding() {
        for s in ["élise", "a b&c=d", "/site/a?x=1", ""] {
            assert_eq!(url_decode(&url_encode(s)), s);
        }
        assert_eq!(cut("é".repeat(10), 5), "éé…");
        assert_eq!(loggable("a\nb"), "a?b");
    }
}
