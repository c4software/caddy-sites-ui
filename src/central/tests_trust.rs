//! A forge's host trusted by saving it, and the backups as monitoring reads them

use super::tests::central_state;
use crate::central::backup::forge::{admit, Restore};
use crate::central::backup::hostcheck::{HostKeys, Scan};
use crate::util::sync::ReadWrite;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt;

const KEY1: &str = "forge.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICl7K4/aw6fzfMzGLZc8aMppMvtK2A2qaiQKexYLZW6Q\n";
const KEY2: &str = "forge.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOVibM57zP69RJenZ/YUwXQ2zwS/KjuWHcTLk1n2L+XT\n";

fn scan(lines: &str) -> Scan {
    Scan { token: "forge.example".into(), lines: lines.into(), state: HostKeys::New, known: Vec::new() }
}

#[tokio::test]
async fn host_never_seen_trusted_by_saving() {
    let (dir, _r, c, stop) = central_state("admit").await;
    let path = c.backup.dir.join("known_hosts");
    std::fs::create_dir_all(&c.backup.dir).unwrap();
    std::fs::write(&path, "other.example ssh-ed25519 AAAA").unwrap();
    // Never seen: added, what was there kept for putting back
    assert_eq!(admit(&c, &scan(KEY1)).ok().flatten().as_deref(), Some("other.example ssh-ed25519 AAAA"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("other.example ssh-ed25519 AAAA\n{KEY1}"));
    // The same keys trusted meanwhile: nothing to add, nothing to put back
    assert_eq!(admit(&c, &scan(KEY1)).ok(), Some(None));
    // Other keys trusted meanwhile: a key changed, shown as such, nothing written
    let e = admit(&c, &scan(KEY2)).err().unwrap();
    assert_eq!((e.status, e.code), (StatusCode::CONFLICT, Some("untrusted")));
    let data = e.data.unwrap();
    assert_eq!(data["trust"], json!("changed"));
    assert_eq!(data["known"], json!(["ssh-ed25519 SHA256:0/cdbPZ5zQsbnpR0aB9iKCFJTRVflQGNlEpsOeYl0fI"]));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("other.example ssh-ed25519 AAAA\n{KEY1}"));

    // Not saved: put back as it was when dropped (a request given up included)
    drop(Restore { path: path.clone(), before: Some("before\n".into()) });
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "before\n");
    drop(Restore { path: path.clone(), before: None });
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "before\n");
    let _ = stop.send(());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn backups_in_status() {
    let (dir, r, c, stop) = central_state("bkstatus").await;
    c.backup.start();
    for _ in 0..100 {
        if c.backup.git_ok.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let status = || async {
        let res = r.clone().oneshot(Request::builder().uri("/api/status").body(Body::empty()).unwrap()).await.unwrap();
        serde_json::from_slice::<Value>(&axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap()).unwrap()
    };
    let v = status().await;
    assert_eq!((&v["backup"]["ok"], &v["backup"]["forge"], &v["backup"]["error"]), (&json!(true), &json!(false), &json!("")), "{v}");
    // A push refused: said for a person, the whole status not ok
    c.backup.state.writing().push_error = "git@forge.example: Permission denied (publickey).\nfatal: Could not read from remote repository.".into();
    let v = status().await;
    assert_eq!((&v["ok"], &v["backup"]["ok"]), (&json!(false), &json!(false)), "{v}");
    assert!(v["backup"]["error"].as_str().unwrap().contains("refuse la clé du central"), "{v}");
    let _ = stop.send(());
    let _ = std::fs::remove_dir_all(dir);
}
