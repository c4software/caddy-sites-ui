//! The repository with a real git and a forge in a local folder (`file://`,
//! allowed in tests only)

use super::*;

fn snap(files: &[(&str, &str)]) -> Snapshot {
    Snapshot { files: files.iter().map(|(p, t)| ((*p).to_string(), (*t).to_string())).collect() }
}

struct Case {
    dir: PathBuf,
    b: Arc<Backup>,
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Backups of servers « a » and « b », their commit task running; a forge
/// (a bare repository) when asked
async fn case(tag: &str, forge: bool) -> Case {
    let dir = std::env::temp_dir().join(format!("csu-bk-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let b = Arc::new(Backup::new(&dir.join("state"), &["a".into(), "b".into()]));
    if forge {
        let bare = dir.join("forge.git");
        let out = std::process::Command::new("git").args(["init", "-q", "--bare", "-b", "main"]).arg(&bare).output().unwrap();
        assert!(out.status.success());
        b.settings.writing().url = format!("file://{}", bare.display());
    }
    {
        let repo = b.repo();
        let url = b.settings.reading().url.clone();
        repo.ready().await.unwrap();
        repo.set_remote(&url).await.unwrap();
    }
    b.git_ok.store(true, Ordering::Relaxed);
    let rx = b.rx.locked().take().unwrap();
    tokio::spawn(b.clone().commit_loop(rx));
    Case { dir, b }
}

impl Case {
    fn send(&self, server: &str, before: Option<Snapshot>, after: Option<Snapshot>, author: &str, message: &str) {
        let counter = self.b.counter(server);
        self.b.tx.send(Event { server: server.into(), before, after, author: super::repo::Author::named(author), message: message.into(), counter, restore: false, done: None }).unwrap();
    }

    async fn sync(&self) {
        self.b.sync().await;
    }

    /// `author: message` of the commits, newest first
    async fn log(&self) -> Vec<String> {
        let repo = self.b.repo();
        let out = git::git(&repo.env, &repo.path, &["log", "--format=%an: %s"], git::LOCAL).await.unwrap_or_default();
        out.lines().map(str::to_string).collect()
    }
}

#[tokio::test]
async fn changes_and_changes_by_hand() {
    let c = case("log", false).await;
    let s1 = snap(&[("Caddyfile", "1"), ("sites/x.caddy", "x")]);
    let s2 = snap(&[("Caddyfile", "1"), ("sites/x.caddy", "x2")]);
    let s3 = snap(&[("Caddyfile", "1"), ("sites/x.caddy", "x2"), ("sites/y.caddy", "y")]);
    let s4 = snap(&[("Caddyfile", "2"), ("sites/x.caddy", "x2"), ("sites/y.caddy", "y")]);
    let s5 = snap(&[("Caddyfile", "2"), ("sites/y.caddy", "y")]);
    // First change: the state before it is the initial one
    c.send("a", Some(s1.clone()), Some(s2.clone()), "élise", "PUT sites/x");
    // Right after: read before = read after the previous one, nothing by hand
    c.send("a", Some(s2.clone()), Some(s3.clone()), "mcp:claude", "POST sites");
    // Changed by hand in between
    c.send("a", Some(s4.clone()), Some(s5.clone()), "élise", "DELETE sites/x");
    // A look with nothing new: no commit
    c.send("a", Some(s5.clone()), None, "", "");
    c.sync().await;
    assert_eq!(c.log().await, ["élise: DELETE sites/x", "caddy-sites-ui: Modification hors de la page", "mcp:claude: POST sites", "élise: PUT sites/x", "caddy-sites-ui: État initial"]);
    assert_eq!(Snapshot::read(&c.b.repo().path.join("a")), s5);
    assert!(c.b.state.reading().servers["a"].last > 0);
}

#[tokio::test]
async fn blocks_that_expired() {
    let c = case("expired", false).await;
    let state = |ips: &[&str]| {
        let list: Vec<String> = ips.iter().map(ToString::to_string).collect();
        let blocks: Vec<serde_json::Value> = ips.iter().map(|ip| serde_json::json!({ "ip": ip, "added": 1, "until": 2 })).collect();
        snap(&[("caddy-sites-ui.json", &serde_json::json!({ "blocks": blocks }).to_string()), ("snippets.caddy", &crate::domain::blocks::render("blocage", &list))])
    };
    for ips in [&["192.0.2.1", "192.0.2.2", "192.0.2.3"][..], &["192.0.2.3"], &[]] {
        c.send("a", Some(state(ips)), None, "", "");
    }
    c.sync().await;
    assert_eq!(c.log().await, ["caddy-sites-ui: Blocage expiré : 192.0.2.3", "caddy-sites-ui: 2 blocages expirés", "caddy-sites-ui: État initial"]);
}

#[tokio::test]
async fn restore_in_between_drops_older_reads() {
    let c = case("restore", false).await;
    c.send("a", None, Some(snap(&[("Caddyfile", "1")])), "élise", "first");
    c.sync().await;
    // Read before a restore ended: dropped (the restore's commit holds the state)
    let stale = c.b.counter("a");
    c.b.restoring["a"].fetch_add(2, Ordering::SeqCst);
    c.b.tx.send(Event { server: "a".into(), before: None, after: Some(snap(&[("Caddyfile", "old")])), author: super::repo::Author::named("x"), message: "stale".into(), counter: stale, restore: false, done: None }).unwrap();
    c.sync().await;
    assert_eq!(c.log().await, ["élise: État initial"]);
}

#[tokio::test]
async fn pushed_diverged_caught_up_adopted() {
    let c = case("push", true).await;
    c.send("a", None, Some(snap(&[("Caddyfile", "1")])), "élise", "one");
    c.send("b", None, Some(snap(&[("Caddyfile", "b")])), "élise", "two");
    c.sync().await;
    assert_eq!(c.b.repo().unpushed().await, 2);
    c.b.push_now().await;
    let st = c.b.state.reading().clone();
    assert!(st.pushed > 0 && st.push_error.is_empty(), "{st:?}");
    assert_eq!(c.b.repo().unpushed().await, 0);

    // Another clone pushes: ours is refused, pushes stop until caught up
    let url = c.b.settings.reading().url.clone();
    let other = c.dir.join("other");
    let g = |args: &[&str]| {
        let out = std::process::Command::new("git").args(["-c", "protocol.file.allow=always", "-c", "user.name=t", "-c", "user.email=t@t"]).args(args).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    };
    g(&["clone", "-q", &url, other.to_str().unwrap()]);
    std::fs::write(other.join("README"), "hi").unwrap();
    g(&["-C", other.to_str().unwrap(), "add", "README"]);
    g(&["-C", other.to_str().unwrap(), "commit", "-q", "-m", "elsewhere"]);
    g(&["-C", other.to_str().unwrap(), "push", "-q", "origin", "HEAD:main"]);
    c.send("a", None, Some(snap(&[("Caddyfile", "2")])), "élise", "three");
    c.sync().await;
    c.b.push_now().await;
    assert!(c.b.state.reading().diverged, "{:?}", c.b.state.reading().push_error);
    {
        let _g = c.b.lock.lock().await;
        c.b.repo().catch_up().await.unwrap();
    }
    c.b.state.writing().diverged = false;
    c.b.push_now().await;
    assert!(!c.b.state.reading().diverged && c.b.state.reading().push_error.is_empty());
    assert_eq!(c.log().await.len(), 4);

    // A central rebuilt: its repository becomes the forge's
    let fresh = Case { dir: c.dir.join("fresh"), b: Arc::new(Backup::new(&c.dir.join("fresh/state"), &["a".into()])) };
    fresh.b.settings.writing().url = url.clone();
    let repo = fresh.b.repo();
    repo.ready().await.unwrap();
    repo.set_remote(&url).await.unwrap();
    assert!(repo.remote_has_branch(&url).await.unwrap());
    repo.adopt(&url).await.unwrap();
    assert_eq!(fresh.log().await.len(), 4);
    assert!(!fresh.dir.join("state/backup/repo.tmp").exists() && !fresh.dir.join("state/backup/repo.old").exists());
}

/// The same file changed here and on the forge: no catching up, all left as it was
#[tokio::test]
async fn conflict_leaves_all() {
    let c = case("conflict", true).await;
    c.send("a", None, Some(snap(&[("Caddyfile", "1")])), "élise", "one");
    c.sync().await;
    c.b.push_now().await;
    let url = c.b.settings.reading().url.clone();
    let other = c.dir.join("other");
    let g = |args: &[&str]| {
        let out = std::process::Command::new("git").args(["-c", "protocol.file.allow=always", "-c", "user.name=t", "-c", "user.email=t@t"]).args(args).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    };
    g(&["clone", "-q", &url, other.to_str().unwrap()]);
    std::fs::write(other.join("a/Caddyfile"), "theirs").unwrap();
    g(&["-C", other.to_str().unwrap(), "commit", "-q", "-am", "theirs"]);
    g(&["-C", other.to_str().unwrap(), "push", "-q", "origin", "HEAD:main"]);
    c.send("a", None, Some(snap(&[("Caddyfile", "ours")])), "élise", "ours");
    c.sync().await;
    let before = c.log().await;
    let repo = c.b.repo();
    let held = c.b.lock.lock().await;
    assert!(repo.catch_up().await.unwrap_err().contains("conflit"));
    drop(held);
    assert_eq!(c.log().await, before);
    assert!(!repo.path.join(".git/rebase-merge").exists() && !repo.path.join(".git/rebase-apply").exists());
    assert_eq!(std::fs::read_to_string(repo.path.join("a/Caddyfile")).unwrap(), "ours");
}

/// A forge that cannot be reached is an error, not a divergence
#[tokio::test]
async fn push_error_is_not_divergence() {
    let c = case("unreachable", true).await;
    c.b.settings.writing().url = format!("file://{}", c.dir.join("nowhere.git").display());
    let url = c.b.settings.reading().url.clone();
    c.b.repo().set_remote(&url).await.unwrap();
    c.send("a", None, Some(snap(&[("Caddyfile", "1")])), "élise", "one");
    c.sync().await;
    c.b.push_now().await;
    let st = c.b.state.reading().clone();
    assert!(!st.diverged && !st.push_error.is_empty(), "{st:?}");
}

/// What a stop at a bad time leaves is cleared at start
#[tokio::test]
async fn ready_after_a_stop() {
    use std::os::unix::fs::PermissionsExt;
    let c = case("ready", false).await;
    c.send("a", None, Some(snap(&[("Caddyfile", "1")])), "élise", "one");
    c.sync().await;
    let repo = c.b.repo();
    let _held = c.b.lock.lock().await;
    // Cut while swapping a clone in: only repo.old is left
    let old = repo.path.with_file_name("repo.old");
    std::fs::rename(&repo.path, &old).unwrap();
    std::fs::create_dir_all(repo.path.with_file_name("repo.tmp")).unwrap();
    repo.ready().await.unwrap();
    assert!(!old.exists() && !repo.path.with_file_name("repo.tmp").exists());
    // Cut between writing and committing, with git's lock left
    std::fs::write(repo.path.join("a/Caddyfile"), "half").unwrap();
    std::fs::write(repo.path.join("a/stray.caddy"), "x").unwrap();
    std::fs::write(repo.path.join(".git/index.lock"), "").unwrap();
    repo.ready().await.unwrap();
    assert_eq!(std::fs::read_to_string(repo.path.join("a/Caddyfile")).unwrap(), "1");
    assert!(!repo.path.join("a/stray.caddy").exists() && !repo.path.join(".git/index.lock").exists());
    assert_eq!(std::fs::metadata(&c.b.dir).unwrap().permissions().mode() & 0o777, 0o700);
}

/// Links in a server's folder (a forge's commit) are never written through
#[tokio::test]
async fn never_through_links() {
    let c = case("links", false).await;
    let elsewhere = c.dir.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let a = c.b.repo().path.join("a");
    std::fs::create_dir_all(&a).unwrap();
    std::os::unix::fs::symlink(&elsewhere, a.join("sites")).unwrap();
    std::os::unix::fs::symlink(elsewhere.join("f"), a.join("Caddyfile")).unwrap();
    snap(&[("Caddyfile", "1"), ("sites/x.caddy", "x")]).write(&a).unwrap();
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    assert!(a.join("sites").is_dir() && !std::fs::symlink_metadata(a.join("sites")).unwrap().file_type().is_symlink());
    // A file where a folder was, and the other way round
    snap(&[("Caddyfile", "1"), ("sites", "now a file")]).write(&a).unwrap();
    assert!(a.join("sites").is_file());
}

/// Names with spaces, empty files, patterns taken as names
#[tokio::test]
async fn versions_read_back() {
    let c = case("names", false).await;
    let s = snap(&[("my file.caddy", "x y"), ("empty.caddy", ""), ("sites/a b.caddy", "ab"), ("sites/c.caddy", "c")]);
    c.send("a", None, Some(s.clone()), "élise", "one");
    c.sync().await;
    let repo = c.b.repo();
    let head = repo.head().await.unwrap();
    assert_eq!(repo.snapshot_at("a", &head).await.unwrap(), s);
    assert_eq!(repo.file_at("a", &head, "sites/a b.caddy").await.unwrap().unwrap().1, "ab");
    assert!(repo.log("a", Some("*")).await.unwrap().is_empty());
    assert_eq!(repo.log("a", Some("sites/c.caddy")).await.unwrap().len(), 1);
    assert!(repo.diff_commit("a", &head, Some("sites/*.caddy")).await.unwrap().is_empty());
    assert!(repo.snapshot_at("b", &head).await.unwrap().files.is_empty());
    assert!(repo.snapshot_at("a", &"0".repeat(40)).await.is_err());
}

/// One restore of a server at a time, its count even again once done
#[tokio::test]
async fn one_restore_at_a_time() {
    let c = case("restoring", false).await;
    let held = c.b.restoring("a").unwrap();
    assert!(c.b.restoring("a").is_none() && c.b.restoring("b").is_some() && c.b.restoring("zz").is_none());
    assert_eq!(c.b.counter("a") % 2, 1);
    drop(held);
    assert_eq!(c.b.counter("a"), 2);
    assert!(c.b.restoring("a").is_some());
}

#[tokio::test]
async fn authors_named_by_their_login() {
    let c = case("author", false).await;
    let u = crate::http::protocol::User { full: "Élise Martin".into(), email: "elise@example.com".into(), ..crate::http::protocol::User::named("elise") };
    let s1 = snap(&[("Caddyfile", "1")]);
    let s2 = snap(&[("Caddyfile", "2")]);
    let s3 = snap(&[("Caddyfile", "3")]);
    let counter = c.b.counter("a");
    c.b.tx.send(Event { server: "a".into(), before: Some(s1), after: Some(s2.clone()), author: super::repo::Author::of(&u), message: "m".into(), counter, restore: false, done: None }).unwrap();
    // Without a full name nor a verified e-mail: the login, the address of the settings
    let bare = crate::http::protocol::User::named("bob");
    c.b.tx.send(Event { server: "a".into(), before: Some(s2), after: Some(s3), author: super::repo::Author::of(&bare), message: "n".into(), counter, restore: false, done: None }).unwrap();
    c.sync().await;
    let repo = c.b.repo();
    let out = git::git(&repo.env, &repo.path, &["log", "--format=%an <%ae>"], git::LOCAL).await.unwrap();
    assert_eq!(out.lines().take(2).collect::<Vec<_>>(), ["bob <caddy-sites-ui@localhost>", "Élise Martin <elise@example.com>"]);
    // Names git would refuse or that would cut the log apart
    assert_eq!(super::repo::author_name(",;\u{1f}<>"), "inconnu");
    assert_eq!(super::repo::author_name(" \"Élise\u{1f}\" "), "Élise");
    let odd = crate::http::protocol::User { full: "<>".into(), email: "a\u{7}@b".into(), ..crate::http::protocol::User::named("elise") };
    assert_eq!(super::repo::Author::of(&odd).name, "elise");
    assert!(!super::email_ok("a\u{7}@b") && !super::email_ok("ab") && super::email_ok("a@b"));
}

#[test]
fn staged_pinned_kept_only_with_the_setting() {
    let dir = std::env::temp_dir().join(format!("csu-bk-pin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pin = |text: &str| {
        std::fs::write(dir.join(staged::PINNED), text).unwrap();
        std::fs::write(dir.join(staged::PINNED_FOR), "b.example:443").unwrap();
    };
    std::fs::write(dir.join("ca.pem"), "in use").unwrap();
    pin("pinned");
    // A test of that forge: the pinned one is used, nothing moves
    {
        let t = staged::Staged::new(&dir, None, None, "test0", "b.example:443").unwrap();
        assert_eq!(t.ca.as_deref(), Some(dir.join(staged::PINNED).as_path()));
        // Of another forge: the authority in use
        let o = staged::Staged::new(&dir, None, None, "test1", "c.example:443").unwrap();
        assert_eq!(o.ca.as_deref(), Some(dir.join("ca.pem").as_path()));
    }
    assert_eq!(std::fs::read_to_string(dir.join("ca.pem")).unwrap(), "in use");
    // Another forge kept: the pin is dropped, the authority in use stays
    staged::Staged::new(&dir, None, None, "new", "a.example:443").unwrap().keep().unwrap();
    assert_eq!(std::fs::read_to_string(dir.join("ca.pem")).unwrap(), "in use");
    assert!(!dir.join(staged::PINNED).exists() && !dir.join(staged::PINNED_FOR).exists());
    // That forge kept: in place of the one in use
    pin("pinned");
    staged::Staged::new(&dir, None, None, "new", "b.example:443").unwrap().keep().unwrap();
    assert_eq!(std::fs::read_to_string(dir.join("ca.pem")).unwrap(), "pinned");
    assert!(!dir.join(staged::PINNED).exists() && !dir.join(staged::PINNED_FOR).exists());
    // An authority pasted wins over a certificate pinned
    pin("pinned2");
    staged::Staged::new(&dir, None, Some("pasted"), "new", "b.example:443").unwrap().keep().unwrap();
    assert_eq!(std::fs::read_to_string(dir.join("ca.pem")).unwrap(), "pasted");
    assert!(!dir.join(staged::PINNED).exists());
    let _ = std::fs::remove_dir_all(&dir);
}
