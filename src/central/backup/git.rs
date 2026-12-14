//! Runs `git` (and `ssh-keygen`, `ssh-keyscan`) for the backups: an empty
//! environment but what is set here, no hook, no configuration of the
//! system or the user, never a prompt, and a time limit. Secrets never go
//! in the arguments: the SSH key and `known_hosts` are named by variables
//! read by the shell of `GIT_SSH_COMMAND`, the HTTPS token is given by this
//! program itself as git's credential helper.

use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

/// Fixed search path: the environment is cleared
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// SSH as git runs it: only the key and the hosts given, nothing from a
/// home folder, an agent or a configuration file; never asks
const SSH: &str = "ssh -F /dev/null -i \"$CSU_SSH_KEY\" -o UserKnownHostsFile=\"$CSU_SSH_KH\" -o IdentitiesOnly=yes -o IdentityAgent=none -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o BatchMode=yes -o ForwardAgent=no -o ClearAllForwardings=yes -o ConnectTimeout=10";

/// Longest a command may run
pub const LOCAL: Duration = Duration::from_secs(30);
pub const NETWORK: Duration = Duration::from_secs(60);

/// How the forge is reached
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Ssh,
    Https,
}

/// What `git` needs besides its arguments
#[derive(Clone)]
pub struct Env {
    /// Folder of the backups: HOME of git, key, hosts, token
    pub dir: PathBuf,
    pub mode: Mode,
    /// host[:port] of an HTTPS forge, the only one the token is given to
    pub host: String,
    pub https_user: String,
    /// CA of an HTTPS forge, when not one of the system's
    pub ca: Option<PathBuf>,
    /// File of the HTTPS token
    pub token: PathBuf,
}

impl Env {
    pub fn key(&self) -> PathBuf {
        self.dir.join("id_ed25519")
    }
    pub fn known_hosts(&self) -> PathBuf {
        self.dir.join("known_hosts")
    }
    pub fn token(&self) -> PathBuf {
        self.token.clone()
    }
}

/// A command's outcome: its output, or what went wrong (secrets taken out)
pub type Out = Result<String, String>;

/// `git -C <repo> args…`
pub async fn git(env: &Env, repo: &Path, args: &[&str], limit: Duration) -> Out {
    git_both(env, repo, args, limit).await.map_err(|(_, e)| e)
}

/// A program with the environment of the backups
fn base(program: &str, env: &Env) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", PATH)
        .env("HOME", &env.dir)
        .env("LANG", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        // Paths are names, never patterns (`*`, `?`, `:(…)`)
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_ALLOW_PROTOCOL", if cfg!(test) { "ssh:https:file" } else { "ssh:https" })
        .env("GIT_SSH_COMMAND", SSH)
        .env("CSU_SSH_KEY", env.key())
        .env("CSU_SSH_KH", env.known_hosts())
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    if env.mode == Mode::Https {
        if let Ok(bin) = std::env::current_exe() {
            cmd.env("CSU_BIN", bin);
        }
        cmd.env("CSU_TOKEN_FILE", env.token()).env("CSU_GIT_HOST", &env.host).env("CSU_GIT_USER", &env.https_user);
        if let Some(ca) = &env.ca {
            cmd.env("GIT_SSL_CAINFO", ca);
        }
    }
    cmd
}

fn git_cmd(env: &Env, repo: &Path, args: &[&str]) -> Command {
    let mut cmd = base("git", env);
    let safe = format!("safe.directory={}", repo.display());
    // No link ever checked out: a forge's commit could point one outside the repository
    cmd.args(["-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false", "-c", "core.quotePath=false", "-c", &safe, "-c", "credential.helper=", "-c", "http.followRedirects=false"]);
    if env.mode == Mode::Https {
        cmd.args(["-c", "credential.helper=!\"$CSU_BIN\" credential"]);
    }
    cmd.arg("-C").arg(repo).args(args);
    cmd
}

/// `git -C <repo> args…`, its standard output given with the error too
/// (`--porcelain` answers there)
pub async fn git_both(env: &Env, repo: &Path, args: &[&str], limit: Duration) -> Result<String, (String, String)> {
    run_both(git_cmd(env, repo, args), limit).await
}

/// `git -C <repo> args…` given `input`, its output as bytes (archives,
/// `cat-file --batch`)
pub async fn git_raw(env: &Env, repo: &Path, args: &[&str], input: Option<Vec<u8>>, limit: Duration) -> Result<Vec<u8>, String> {
    use tokio::io::AsyncWriteExt as _;
    let mut cmd = git_cmd(env, repo, args);
    cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    if input.is_some() {
        cmd.stdin(std::process::Stdio::piped());
    }
    let work = async move {
        let mut child = cmd.spawn().map_err(|e| format!("lancement impossible : {e}"))?;
        if let (Some(data), Some(mut stdin)) = (input, child.stdin.take()) {
            // Written while the output is read: a large answer would fill the pipe otherwise
            tokio::spawn(async move {
                let _ = stdin.write_all(&data).await;
            });
        }
        child.wait_with_output().await.map_err(|e| e.to_string())
    };
    let out = tokio::time::timeout(limit, work).await.map_err(|_| format!("délai dépassé ({} s)", limit.as_secs()))??;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(clean(&String::from_utf8_lossy(&out.stderr)))
    }
}

async fn run(cmd: Command, limit: Duration) -> Out {
    run_both(cmd, limit).await.map_err(|(_, e)| e)
}

async fn run_both(mut cmd: Command, limit: Duration) -> Result<String, (String, String)> {
    let out = tokio::time::timeout(limit, cmd.output())
        .await
        .map_err(|_| (String::new(), format!("délai dépassé ({} s)", limit.as_secs())))?
        .map_err(|e| (String::new(), format!("lancement impossible : {e}")))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() {
        Ok(stdout)
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        let err = if err.trim().is_empty() { clean(&stdout) } else { clean(&err) };
        Err((stdout, err))
    }
}

/// An error to show: last lines, any credentials in an address taken out
pub fn clean(text: &str) -> String {
    let lines: Vec<String> = text.lines().filter(|l| !l.trim().is_empty()).map(hide_credentials).collect();
    lines[lines.len().saturating_sub(6)..].join("\n")
}

/// `scheme://user:secret@host` → `scheme://***@host`
fn hide_credentials(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(i) = rest.find("://") {
        let (head, tail) = rest.split_at(i + 3);
        out.push_str(head);
        let end = tail.find(|c: char| c.is_whitespace() || c == '/' || c == '\'' || c == '"').unwrap_or(tail.len());
        match tail[..end].rfind('@') {
            Some(at) => {
                out.push_str("***");
                out.push_str(&tail[at..end]);
            }
            None => out.push_str(&tail[..end]),
        }
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// Whether `git` can be run here
pub async fn available() -> bool {
    let mut cmd = Command::new("git");
    cmd.env_clear().env("PATH", PATH).arg("--version").kill_on_drop(true);
    run(cmd, LOCAL).await.is_ok()
}

/// A new SSH key (the old one replaced); its public half
pub async fn new_key(env: &Env) -> Out {
    let key = env.key();
    let _ = std::fs::remove_file(&key);
    let _ = std::fs::remove_file(key.with_extension("pub"));
    let mut cmd = base("ssh-keygen", env);
    cmd.args(["-q", "-t", "ed25519", "-N", "", "-C", "caddy-sites-ui", "-f"]).arg(&key);
    run(cmd, LOCAL).await?;
    public_key(env)
}

pub fn public_key(env: &Env) -> Out {
    std::fs::read_to_string(env.key().with_extension("pub")).map(|k| k.trim().to_string()).map_err(|_| "aucune clé".into())
}

/// The host keys an SSH server presents, as `known_hosts` lines
pub async fn scan(env: &Env, host: &str, port: Option<u16>) -> Out {
    let mut cmd = base("ssh-keyscan", env);
    cmd.args(["-T", "10"]);
    if let Some(p) = port {
        cmd.arg("-p").arg(p.to_string());
    }
    cmd.arg("--").arg(host);
    let out = run(cmd, NETWORK).await?;
    let lines: Vec<&str> = out.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return Err(format!("aucune clé d'hôte reçue de {host}"));
    }
    Ok(lines.join("\n") + "\n")
}

/// SHA256 fingerprints of `known_hosts` lines, as `ssh-keygen -l` shows them
pub fn fingerprints(lines: &str) -> Vec<String> {
    use base64::Engine as _;
    use sha2::Digest as _;
    lines
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (_, kind, key) = (f.next()?, f.next()?, f.next()?);
            let raw = base64::engine::general_purpose::STANDARD.decode(key).ok()?;
            let sum = base64::engine::general_purpose::STANDARD_NO_PAD.encode(sha2::Sha256::digest(&raw));
            Some(format!("{kind} SHA256:{sum}"))
        })
        .collect()
}

/// Where a forge's address leads: (scheme, host[:port], host, port)
#[derive(Debug, PartialEq, Eq)]
pub struct Remote {
    pub mode: Mode,
    /// host[:port], as git names it to a credential helper
    pub authority: String,
    pub host: String,
    pub port: Option<u16>,
}

/// A forge's address, when it is one git may use: `ssh://…`, `user@host:path`
/// or `https://…`; never another transport, an option, nor credentials
pub fn remote(url: &str) -> Result<Remote, String> {
    let bad = |why: &str| Err(format!("adresse du dépôt refusée : {why}"));
    // « transport::address » runs a helper; an IPv6 address has « :: » only after a scheme
    let schemed = url.starts_with("https://") || url.starts_with("ssh://");
    if url.starts_with('-') || url.chars().any(|c| c.is_control() || c.is_whitespace()) || (!schemed && url.contains("::")) {
        return bad("caractère ou forme interdits");
    }
    let host_ok = |h: &str| !h.is_empty() && !h.starts_with('-') && h.chars().all(|c| c.is_ascii_alphanumeric() || ".-".contains(c));
    let (mode, rest) = if let Some(r) = url.strip_prefix("https://") {
        (Mode::Https, r)
    } else if let Some(r) = url.strip_prefix("ssh://") {
        (Mode::Ssh, r)
    } else if cfg!(test) && url.starts_with("file://") {
        return Ok(Remote { mode: Mode::Ssh, authority: String::new(), host: String::new(), port: None });
    } else if url.contains("://") {
        return bad("seuls ssh://, https:// et utilisateur@hôte:chemin sont acceptés");
    } else {
        // scp form: user@host:path
        let (user_host, path) = url.split_once(':').ok_or_else(|| "adresse du dépôt refusée : forme utilisateur@hôte:chemin attendue".to_string())?;
        let (user, host) = match user_host.split_once('@') {
            Some((u, h)) if !u.is_empty() => (u, h),
            Some(_) => return bad("utilisateur invalide"),
            None => ("", user_host),
        };
        if user.starts_with('-') || user.contains('/') || !host_ok(host) || path.is_empty() || path.starts_with('-') {
            return bad("utilisateur, hôte ou chemin invalide");
        }
        return Ok(Remote { mode: Mode::Ssh, authority: host.to_ascii_lowercase(), host: host.to_ascii_lowercase(), port: None });
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if rest.len() <= authority.len() + 1 {
        return bad("chemin du dépôt manquant");
    }
    let (user, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    if mode == Mode::Https && user.is_some() {
        return bad("pas d'identifiant dans l'adresse : le jeton se règle à part");
    }
    if user.is_some_and(|u| u.is_empty() || u.starts_with('-') || u.contains(':')) {
        return bad("utilisateur invalide");
    }
    // [v6]:port, or name:port
    // (the host as ssh-keyscan takes it: an IPv6 address without its brackets)
    let (host, port) = if let Some(end) = hostport.strip_prefix('[').and_then(|r| r.find(']')) {
        let (h, after) = hostport.split_at(end + 2);
        let inner = &h[1..h.len() - 1];
        if inner.parse::<std::net::Ipv6Addr>().is_err() || !(after.is_empty() || after.starts_with(':')) {
            return bad("hôte invalide");
        }
        (inner, after.strip_prefix(':'))
    } else {
        let (h, p) = match hostport.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        };
        if !host_ok(h) {
            return bad("hôte invalide");
        }
        (h, p)
    };
    let port = match port {
        Some(p) => Some(p.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(|| "adresse du dépôt refusée : port invalide".to_string())?),
        None => None,
    };
    Ok(Remote { mode, authority: hostport.to_ascii_lowercase(), host: host.to_ascii_lowercase(), port })
}

/// A branch name git takes without reading it as an option or a range
pub fn branch_ok(b: &str) -> bool {
    !b.is_empty()
        && b.len() <= 100
        && !b.starts_with(['-', '.', '/'])
        && !b.ends_with(['/', '.'])
        && !b.ends_with(".lock")
        && !b.contains("..")
        && !b.contains("//")
        && !b.contains("@{")
        && b.chars().all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c))
}

/// A full commit id
pub fn sha_ok(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remotes() {
        let r = remote("git@forge.example:team/conf.git").unwrap();
        assert_eq!((r.mode, r.authority.as_str()), (Mode::Ssh, "forge.example"));
        let r = remote("ssh://git@Forge.example:2222/team/conf.git").unwrap();
        assert_eq!((r.mode, r.authority.as_str(), r.port), (Mode::Ssh, "forge.example:2222", Some(2222)));
        let r = remote("https://forge.example:8443/team/conf.git").unwrap();
        assert_eq!((r.mode, r.authority.as_str(), r.host.as_str(), r.port), (Mode::Https, "forge.example:8443", "forge.example", Some(8443)));
        let r = remote("ssh://git@[2001:db8::1]:2222/a.git").unwrap();
        assert_eq!((r.authority.as_str(), r.host.as_str(), r.port), ("[2001:db8::1]:2222", "2001:db8::1", Some(2222)));
        // (file:// is refused too, but allowed in tests for a local forge)
        for no in [
            "",
            "-uhack",
            "ext::sh -c touch% /tmp/x",
            "http://forge.example/a.git",
            "https://user:pw@forge.example/a.git",
            "https://forge.example",
            "https://forge.example/",
            "git@-oProxyCommand=x:a.git",
            "https://[::1]junk/a.git",
            "https://[]/a.git",
            "ssh://git@[forge]/a.git",
            "ssh://[-::1]/a.git",
            "https://[foo/a.git",
            "https://foo]/a.git",
            "git@a[b]:x.git",
            "-oProxyCommand=x@host:a",
            "git@forge.example:",
            "git@forge.example:-a",
            "@forge.example:a.git",
            "a/b@forge.example:a.git",
            "ssh://-oProxy/a.git",
            "https://forge.example/a b.git",
            "https://forge.example:x/a.git",
        ] {
            assert!(remote(no).is_err(), "{no}");
        }
    }

    #[test]
    fn names() {
        for ok in ["main", "backup/caddy", "v1.2"] {
            assert!(branch_ok(ok), "{ok}");
        }
        for no in ["", "-f", ".x", "a..b", "a/", "a.lock", "a@{1}", "a b", "a~1", "a^", "a:b"] {
            assert!(!branch_ok(no), "{no}");
        }
        assert!(sha_ok("0123456789abcdef0123456789abcdef01234567"));
        assert!(!sha_ok("0123456789ABCDEF0123456789abcdef01234567") && !sha_ok("--all") && !sha_ok("HEAD"));
    }

    #[test]
    fn errors_without_credentials() {
        assert_eq!(clean("fatal: unable to access 'https://u:secret@forge.example/a.git/': 403\n"), "fatal: unable to access 'https://***@forge.example/a.git/': 403");
        assert_eq!(hide_credentials("see https://forge.example/x"), "see https://forge.example/x");
    }

    #[test]
    fn host_fingerprints() {
        // ssh-keygen -lf of this line gives SHA256:0/cdbPZ5zQsbnpR0aB9iKCFJTRVflQGNlEpsOeYl0fI
        let line = "forge.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICl7K4/aw6fzfMzGLZc8aMppMvtK2A2qaiQKexYLZW6Q";
        assert_eq!(fingerprints(line), vec!["ssh-ed25519 SHA256:0/cdbPZ5zQsbnpR0aB9iKCFJTRVflQGNlEpsOeYl0fI".to_string()]);
    }
}
