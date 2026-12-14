//! `caddy-sites-ui credential get`: git's credential helper for an HTTPS
//! forge. Git runs it through its shell (`!"$CSU_BIN" credential`), with
//! what it asks for on stdin; the token is read from its file and given
//! only for the forge set (protocol and host checked), never elsewhere a
//! redirection would lead.

use std::io::{BufRead, Write};

/// What the helper is given, from the variables git's environment holds
pub struct Helper {
    pub token_file: std::path::PathBuf,
    /// host[:port]
    pub host: String,
    pub user: String,
}

impl Helper {
    pub fn from_env() -> Option<Helper> {
        let var = |n| std::env::var(n).ok().filter(|v| !v.is_empty());
        Some(Helper { token_file: var("CSU_TOKEN_FILE")?.into(), host: var("CSU_GIT_HOST")?, user: var("CSU_GIT_USER").unwrap_or_else(|| "git".into()) })
    }

    /// Answers one request: `get` with the right protocol and host gets
    /// the user and the token, anything else nothing
    pub fn answer(&self, action: &str, input: impl BufRead, mut out: impl Write) -> std::io::Result<()> {
        if action != "get" {
            return Ok(());
        }
        let (mut protocol, mut host) = (None, None);
        for line in input.lines() {
            let line = line?;
            if line.is_empty() {
                break;
            }
            match line.split_once('=') {
                Some(("protocol", v)) => protocol = Some(v.to_string()),
                Some(("host", v)) => host = Some(v.to_ascii_lowercase()),
                _ => {}
            }
        }
        if protocol.as_deref() != Some("https") || host.as_deref() != Some(&self.host.to_ascii_lowercase()) {
            return Ok(());
        }
        let token = std::fs::read_to_string(&self.token_file)?;
        let token = token.trim_end_matches(['\r', '\n']);
        // Line protocol: a token or name with a line break would add a field
        if !line_safe(token) || !line_safe(&self.user) || token.is_empty() {
            return Ok(());
        }
        writeln!(out, "username={}\npassword={token}", self.user)
    }
}

/// A value that fits on one line of the credential protocol
pub fn line_safe(v: &str) -> bool {
    !v.contains(['\r', '\n', '\0'])
}

/// Entry point of the subcommand
pub fn run(action: &str) -> std::io::Result<()> {
    match Helper::from_env() {
        Some(h) => h.answer(action, std::io::stdin().lock(), std::io::stdout().lock()),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_only_its_forge() {
        let dir = std::env::temp_dir().join(format!("csu-cred-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("token");
        std::fs::write(&file, "s3cret\n").unwrap();
        let h = Helper { token_file: file.clone(), host: "Forge.example:8443".into(), user: "git".into() };
        let ask = |action: &str, input: &str| {
            let mut out = Vec::new();
            h.answer(action, input.as_bytes(), &mut out).unwrap();
            String::from_utf8(out).unwrap()
        };
        assert_eq!(ask("get", "protocol=https\nhost=forge.example:8443\npath=a.git\n\n"), "username=git\npassword=s3cret\n");
        assert_eq!(ask("get", "protocol=https\nhost=forge.example\n\n"), "");
        assert_eq!(ask("get", "protocol=http\nhost=forge.example:8443\n\n"), "");
        assert_eq!(ask("get", "protocol=https\nhost=evil.example\n\n"), "");
        assert_eq!(ask("store", "protocol=https\nhost=forge.example:8443\n\n"), "");
        std::fs::write(&file, "a\nb").unwrap();
        assert_eq!(ask("get", "protocol=https\nhost=forge.example:8443\n\n"), "");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
