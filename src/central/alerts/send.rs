//! Sending, by the `apprise` command: one address, about any service (Telegram,
//! Slack, mail, ntfy, a webhook…). The address is a secret: given in the
//! command's environment, never in its arguments, and nothing Apprise prints is
//! repeated, it may hold it.

use crate::config::Secret;
use std::process::{Output, Stdio};
use std::time::Duration;
use tokio::io::AsyncWriteExt as _;
use tokio::process::Command;

const TIMEOUT: Duration = Duration::from_secs(30);
/// Fixed search path: the environment is cleared
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const UNKNOWN: &str = "adresse non reconnue par Apprise";

/// What a message is: some services give it a colour or an icon
#[derive(Clone, Copy)]
pub enum Kind {
    Trouble,
    Over,
    Test,
}

/// Sent, or why not
pub async fn send(bin: &str, url: &Secret, message: &str, kind: Kind) -> Result<(), String> {
    let kind = match kind {
        Kind::Trouble => "--notification-type=warning",
        Kind::Over => "--notification-type=success",
        Kind::Test => "--notification-type=info",
    };
    // Its first line is the title, for the services that have one
    let (title, body) = message.split_once('\n').unwrap_or(("", message));
    let out = run(bin, url, &["-v", kind, &format!("--title={title}")], body).await?;
    if out.status.success() {
        return Ok(());
    }
    Err(reason(&(String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr))))
}

/// Whether Apprise reads this address, as one service: nothing is sent
pub async fn known(bin: &str, url: &Secret) -> Result<(), String> {
    let out = run(bin, url, &["--dry-run"], "-").await?;
    // « 1. tgram://1...A/… », one line each
    let listed = |l: &&str| l.trim().split_once(". ").is_some_and(|(n, u)| n.parse::<u32>().is_ok() && u.contains("://"));
    // Several, one of them unknown: the others are listed all the same
    let unread = [&out.stdout, &out.stderr].iter().any(|t| String::from_utf8_lossy(t).contains("Unparseable"));
    match String::from_utf8_lossy(&out.stdout).lines().filter(listed).count() {
        1 if !unread && out.status.success() => Ok(()),
        0 | 1 => Err(UNKNOWN.into()),
        _ => Err("une seule adresse Apprise à la fois".into()),
    }
}

async fn run(bin: &str, url: &Secret, args: &[&str], body: &str) -> Result<Output, String> {
    let mut cmd = Command::new(bin);
    // Nothing of this program's environment; no settings nor cache of its own on the disk
    cmd.env_clear().env("PATH", PATH).env("HOME", "/nonexistent").env("LANG", "C.UTF-8").env("PYTHONDONTWRITEBYTECODE", "1").env("APPRISE_URLS", &url.0);
    cmd.arg("--storage-mode=memory").args(args).current_dir("/");
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let work = async {
        let mut child = cmd.spawn().map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => "commande apprise introuvable (l'image publiée l'a)".to_string(),
            k => format!("apprise n'a pas pu être lancé ({k})"),
        })?;
        if let Some(mut stdin) = child.stdin.take() {
            // Short: held by the pipe. Closed early: its status says why
            let _ = stdin.write_all(body.as_bytes()).await;
        }
        child.wait_with_output().await.map_err(|e| format!("apprise interrompu ({})", e.kind()))
    };
    tokio::time::timeout(TIMEOUT, work).await.unwrap_or_else(|_| Err(format!("pas de réponse en {} s", TIMEOUT.as_secs())))
}

/// The cause, from what Apprise says: a code or a kind of failure only
fn reason(said: &str) -> String {
    let code: String = said.rsplit_once("error=").map_or("", |x| x.1).chars().take_while(char::is_ascii_digit).take(3).collect();
    if !code.is_empty() {
        return format!("refusé par le service (réponse {code})");
    }
    if said.contains("Unparseable") || said.contains("at least one server URL") {
        return UNKNOWN.into();
    }
    if said.contains("onnection error") {
        return "service injoignable".into();
    }
    // Known only when sending: Slack's channels, without accent, for one
    if said.contains("is invalid") {
        return "destinataire non reconnu par Apprise (salon, chat, numéro…)".into();
    }
    "échec de l'envoi".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn causes_without_the_address() {
        for (said, why) in [
            ("x - WARNING - Failed to send Telegram notification to s3cret: Unauthorized, error=401.", "refusé par le service (réponse 401)"),
            ("x - WARNING - A Connection error occurred sending JSON notification to s3cret.", "service injoignable"),
            ("x - ERROR - Unparseable URL s3cret://x", UNKNOWN),
            ("x - WARNING - The specified Slack target #s3crét is invalid;skipping.", "destinataire non reconnu par Apprise (salon, chat, numéro…)"),
            ("s3cret", "échec de l'envoi"),
            ("error=s3cret", "échec de l'envoi"),
        ] {
            assert_eq!(reason(said), why);
        }
    }
}
