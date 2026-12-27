//! The loop's look, the routes and the sending, with an agent on a port of
//! its own and a stand-in for Apprise's command

use super::*;
use crate::central::ServerCfg;
use crate::config::Secret;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use std::sync::atomic::AtomicU16;
use tower::ServiceExt;

/// Keeps what it is given in `sent/`, one file each; fails with the text of
/// `status`; waits while `hold` is there
const APPRISE: &str = r#"#!/bin/sh
d=${0%/*}
for a; do
  case $a in
    --dry-run) case $APPRISE_URLS in bad*) echo "ERROR - Unparseable URL $APPRISE_URLS" >&2; exit 1;; esac
      echo "   1. ${APPRISE_URLS%%:*}://1...x/"; echo "       uid: 1"
      case $APPRISE_URLS in two*) echo "   2. json://1...y/";; half*) echo "ERROR - Unparseable URL x://" >&2;; esac; exit 0;;
    --title=*) t=${a#--title=};;
    --notification-type=*) k=${a#*=};;
  esac
done
b=$(cat)
n=$(ls "$d/sent" | wc -l)
printf '%s\n%s\n%s\n%s' "$k" "$APPRISE_URLS" "$t" "$b" > "$d/new" && mv "$d/new" "$d/sent/$n"
while [ -e "$d/hold" ]; do sleep 0.01; done
[ -s "$d/status" ] || exit 0
cat "$d/status" >&2
exit 1
"#;

/// What the agent answers, what it was asked, and where Apprise's stand-in is
#[derive(Default)]
struct World {
    measure: Mutex<Value>,
    /// Protocol told by the agent (0: this central's)
    api: AtomicU16,
    asked: Mutex<Vec<String>>,
    dir: std::path::PathBuf,
}

/// A message sent
struct Sent {
    kind: String,
    url: String,
    /// Its title, then the rest
    text: String,
}

impl World {
    fn sent(&self) -> Vec<Sent> {
        let n = std::fs::read_dir(self.dir.join("sent")).unwrap().count();
        let read = |i| std::fs::read_to_string(self.dir.join(format!("sent/{i}"))).unwrap();
        (0..n)
            .map(|i| {
                let text = read(i);
                let mut part = text.splitn(3, '\n').map(ToString::to_string);
                Sent { kind: part.next().unwrap(), url: part.next().unwrap(), text: part.next().unwrap() }
            })
            .collect()
    }
    fn clear(&self) {
        std::fs::remove_dir_all(self.dir.join("sent")).unwrap();
        std::fs::create_dir(self.dir.join("sent")).unwrap();
    }
    /// What Apprise says when it fails (empty: it does not)
    fn fails(&self, said: &str) {
        std::fs::write(self.dir.join("status"), said).unwrap();
    }
    fn hold(&self, on: bool) {
        let file = self.dir.join("hold");
        if on { std::fs::write(file, "").unwrap() } else { std::fs::remove_file(file).unwrap() }
    }
}

async fn serve(r: Router) -> std::net::SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
    a
}

/// The central and two servers (the second one too old: no `/api/attack`)
async fn world(tag: &str) -> (std::path::PathBuf, Arc<Central>, Router, Arc<World>) {
    // Written once for all tests, as the fake caddy; each finds its folder by its link
    static BIN: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let (dir, cfg) = crate::infra::caddy::tests::fake(tag);
    let world = Arc::new(World { dir: dir.join("apprise"), ..World::default() });
    std::fs::create_dir_all(world.dir.join("sent")).unwrap();
    let real = BIN.get_or_init(|| {
        let bin = std::env::temp_dir().join(format!("csu-fake-apprise-{}", std::process::id()));
        std::fs::write(&bin, APPRISE).unwrap();
        std::fs::set_permissions(&bin, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        bin
    });
    let bin = world.dir.join("apprise");
    std::os::unix::fs::symlink(real, &bin).unwrap();
    let (asked, pinged) = (world.clone(), world.clone());
    let attack = get(move |u: axum::http::Uri| async move {
        asked.asked.locked().push(u.to_string());
        Json(asked.measure.locked().clone())
    });
    let ping = || get(|| async { Json(json!({ "api": crate::http::protocol::API, "version": "1.0.0" })) });
    let own_ping = get(move || async move {
        let api = pinged.api.load(Ordering::Relaxed);
        Json(json!({ "api": if api == 0 { crate::http::protocol::API } else { api.into() }, "version": "1.0.0" }))
    });
    let agent = serve(Router::new().route("/api/attack", attack).route("/api/ping", own_ping)).await;
    let old = serve(Router::new().route("/api/ping", ping())).await;
    let mut cfg = (*cfg).clone();
    cfg.apprise_bin = bin.to_string_lossy().into_owned();
    let server = |name: &str, a: std::net::SocketAddr| ServerCfg { name: name.into(), url: format!("http://{a}"), token: Secret("t".repeat(40)) };
    cfg.servers = vec![server("maison", agent), server("ancien", old)];
    let central = Arc::new(Central::new(&cfg, crate::central::auth::Auth::new(&cfg).unwrap()));
    let router = crate::central::router::api_router(central.clone()).with_state(central.clone());
    (dir, central, router, world)
}

async fn call(r: &Router, method: &str, path: &str, body: &Value) -> (StatusCode, Value) {
    let req = Request::builder().method(method).uri(path).header("content-type", "application/json").header("x-requested-by", "caddy-sites-ui");
    let res = r.clone().oneshot(req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let st = res.status();
    let b = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (st, serde_json::from_slice(&b).unwrap_or_default())
}

const URL: &str = "tgram://s3cret/12";

fn form(url: Option<&str>) -> Value {
    let mut f = json!({ "enabled": true, "minutes": 5, "repeat": 60, "thresholds": { "refused": 100, "address": 50, "bans": 0, "traffic": 1000 }, "certs": true });
    if let Some(u) = url {
        f["url"] = json!(u);
    }
    f
}

#[tokio::test]
async fn told_once_then_each_new_rule() {
    let (dir, central, router, world) = world("alerts-loop").await;
    *world.measure.locked() = json!({ "ready": true, "total": 400, "refused": 120, "refused_sites": ["cloud"], "address": { "ip": "192.0.2.7", "country": "BR", "count": 60 }, "bans": null });
    // Off: no agent read
    central.look_for_attacks().await;
    assert!(world.asked.locked().is_empty());
    assert_eq!(call(&router, "PUT", "/api/alerts", &form(Some(URL))).await.0, StatusCode::OK);
    central.used.last.store(0, Ordering::Relaxed);

    // The sending fails: said, tried again at the next look
    world.fails("WARNING - Failed to send Telegram notification to s3cret: x, error=500.");
    central.look_for_attacks().await;
    let (_, v) = call(&router, "GET", "/api/alerts", &json!(null)).await;
    assert_eq!((&v["servers"][0]["error"], &v["servers"][0]["sent"]), (&json!("refusé par le service (réponse 500)"), &json!(0)));
    assert!(v["servers"][1]["unread"].as_str().unwrap().contains("trop ancien"), "{v}");
    central.used.last.store(0, Ordering::Relaxed);
    world.fails("");
    central.look_for_attacks().await;
    central.look_for_attacks().await;
    assert!(!central.in_use(), "reading the agents is not a use of the central");
    // Two rules, one message; then silence
    let got = world.sent();
    assert_eq!((got.len(), got[1].kind.as_str(), got[1].url.as_str()), (2, "warning", URL));
    assert_eq!(got[1].text, "🛡️ Attaque probable sur maison\n• 120 requêtes refusées (seuil 100), surtout : cloud\n• 192.0.2.7 (BR) : 60 requêtes en échec (seuil 50)\n(5 dernières minutes)");
    assert_eq!(world.asked.locked()[0], "/api/attack?minutes=5&nolocal=false&down=false");
    // A flood on top: told, the others not again
    world.measure.locked()["total"] = json!(5000);
    central.look_for_attacks().await;
    assert!(world.sent().last().unwrap().text.ends_with("\n• 5000 requêtes en tout (seuil 1000)\n(5 dernières minutes)"));
    let (_, v) = call(&router, "GET", "/api/alerts", &json!(null)).await;
    assert!(v["servers"][0]["sent"].as_i64().unwrap() > 0 && v["servers"][0]["error"] == json!(""), "{v}");

    // Same destination saved again: still silent; off then on: told again
    let before = world.sent().len();
    call(&router, "PUT", "/api/alerts", &form(None)).await;
    central.look_for_attacks().await;
    assert_eq!(world.sent().len(), before);
    let mut off = form(None);
    off["enabled"] = json!(false);
    call(&router, "PUT", "/api/alerts", &off).await;
    call(&router, "PUT", "/api/alerts", &form(None)).await;
    central.look_for_attacks().await;
    assert_eq!(world.sent().len(), before + 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn certificates_in_a_message_of_their_own() {
    let (dir, central, router, world) = world("alerts-certs").await;
    let soon = crate::util::time::now_secs() + 3 * 86400 + 600;
    *world.measure.locked() = json!({ "ready": true, "refused": 120, "certs": [{ "name": "a.example", "not_after": soon }, { "name": "*.b.example", "why": "jeton\u{7} refusé" }] });
    let put = |f: Value| {
        let router = router.clone();
        async move { assert_eq!(call(&router, "PUT", "/api/alerts", &f).await.0, StatusCode::OK) }
    };
    let mut f = form(Some(URL));
    f["certs"] = json!(false);
    put(f).await;
    central.look_for_attacks().await;
    assert_eq!(world.sent().len(), 1, "certificates left out: the attack only");
    // Taken in: told at the next look, once, the attack not again
    put(form(None)).await;
    central.look_for_attacks().await;
    central.look_for_attacks().await;
    assert_eq!(world.sent()[1].text, "📜 Certificats à surveiller sur maison\n• a.example : expire dans 3 jours\n• *.b.example : Caddy ne l'obtient pas (jeton? refusé)");
    // One more, the sending failing: tried again. Told a day ago: told again
    world.measure.locked()["certs"].as_array_mut().unwrap().push(json!({ "name": "c.example", "not_after": 0 }));
    world.fails("error=500");
    central.look_for_attacks().await;
    world.fails("");
    for _ in 0..2 {
        central.look_for_attacks().await;
    }
    assert_eq!(world.sent().len(), 4);
    central.alerts.told.locked().of("maison").certs.values_mut().for_each(|at| *at -= 86400);
    central.look_for_attacks().await;
    assert_eq!(world.sent().len(), 5);
    let (_, v) = call(&router, "GET", "/api/alerts/measures", &json!(null)).await;
    assert_eq!(v["servers"][0]["measure"]["certs"].as_array().unwrap().len(), 3);
    // Not read for a while: nothing new. Put right, then in trouble again: told
    let certs = world.measure.locked()["certs"].take();
    central.look_for_attacks().await;
    world.measure.locked()["certs"] = certs.clone();
    central.look_for_attacks().await;
    assert_eq!(world.sent().len(), 5);
    world.measure.locked()["certs"] = json!([]);
    central.look_for_attacks().await;
    world.measure.locked()["certs"] = certs;
    central.look_for_attacks().await;
    assert_eq!(world.sent().len(), 6);
    // Saved by an older page: what it does not know is left as it is
    let mut old = form(None);
    old["certs"] = json!(false);
    old["nolocal"] = json!(true);
    put(old.clone()).await;
    old.as_object_mut().unwrap().retain(|k, _| !["certs", "nolocal"].contains(&k.as_str()));
    put(old).await;
    let s = central.alerts.settings.reading().clone();
    assert_eq!((s.certs, s.nolocal, s.url.0.as_str()), (false, true, URL));
    // Asked of the agents as saved
    central.look_for_attacks().await;
    assert_eq!(world.asked.locked().last().unwrap(), "/api/attack?minutes=5&nolocal=true&down=false");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// From a site's page: its alerts off, then on again
#[tokio::test]
async fn sites_without_alerts() {
    let (dir, central, router, world) = world("alerts-muted").await;
    let set = |server: &str, site: &str, on: bool| {
        let (router, f) = (router.clone(), json!({ "server": server, "site": site, "on": on }));
        async move { call(&router, "PUT", "/api/alerts/site", &f).await.0 }
    };
    for site in ["files", "cloud", "cloud"] {
        assert_eq!(set("maison", site, false).await, StatusCode::OK);
    }
    for (server, site) in [("maison", "a&down=true"), ("maison", "a,b"), ("inconnu", "files")] {
        assert_eq!(set(server, site, false).await, StatusCode::BAD_REQUEST);
    }
    // The settings page saved: kept
    call(&router, "PUT", "/api/alerts", &form(Some(URL))).await;
    assert_eq!(call(&router, "GET", "/api/alerts", &json!(null)).await.1["muted"], json!({ "maison": ["files", "cloud"] }));
    central.look_for_attacks().await;
    assert_eq!(world.asked.locked().last().unwrap(), "/api/attack?minutes=5&nolocal=false&down=false&muted=files,cloud");
    for site in ["files", "cloud"] {
        assert_eq!(set("maison", site, true).await, StatusCode::OK);
    }
    assert_eq!(central.alerts.settings.reading().muted.len(), 0);
    central.look_for_attacks().await;
    assert_eq!(world.asked.locked().last().unwrap(), "/api/attack?minutes=5&nolocal=false&down=false");
    // Unreadable settings are not replaced by a site's switch
    central.alerts.broken.store(true, Ordering::Relaxed);
    assert_eq!(set("maison", "files", false).await, StatusCode::BAD_REQUEST);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn outages_then_their_end() {
    let (dir, central, router, world) = world("alerts-down").await;
    let now = crate::util::time::now_secs();
    let down = |target: &str, since: i64| json!({ "target": target, "sites": ["nas"], "since": since, "error": "connexion refusée" });
    let look = |all: Value| {
        let (central, world) = (central.clone(), world.clone());
        async move {
            *world.measure.locked() = json!({ "ready": true, "down": all });
            central.look_for_attacks().await;
            world.sent().iter().map(|m| format!("{} {}", m.kind, m.text.trim_start().lines().next().unwrap())).collect::<Vec<_>>()
        }
    };
    // Not asked for: neither read nor told
    assert_eq!(call(&router, "PUT", "/api/alerts", &form(Some(URL))).await.0, StatusCode::OK);
    assert!(look(json!([down("nas:5001", now - 900)])).await.is_empty());
    let mut f = form(None);
    f["down"] = json!(true);
    assert_eq!(call(&router, "PUT", "/api/alerts", &f).await.0, StatusCode::OK);
    // A page of before the update leaves it on
    assert_eq!(call(&router, "PUT", "/api/alerts", &form(None)).await.0, StatusCode::OK);
    // Lately down: waited for. Then told once, not checked: nothing new
    assert!(look(json!([down("nas:5001", now - 60)])).await.is_empty());
    assert!(world.asked.locked().last().unwrap().ends_with("&down=true"));
    let both = json!([down("nas:5001", now - 900), down("app:80", now - 30)]);
    look(both.clone()).await;
    look(both).await;
    assert_eq!(look(json!(null)).await, ["warning 🔌 Panne sur maison"]);
    assert_eq!(world.sent()[0].text, "🔌 Panne sur maison\n• nas (nas:5001) : connexion refusée, depuis 15 min");
    // Its agent restarted, down since then: still the same outage. Over, the
    // sending failing: tried again
    look(json!([down("nas:5001", now)])).await;
    world.fails("error=500");
    look(json!([])).await;
    world.fails("");
    look(json!([])).await;
    assert_eq!(look(json!([])).await, ["warning 🔌 Panne sur maison", "success ✅ Fin de panne sur maison", "success ✅ Fin de panne sur maison"]);

    // Not read any more: told once it has lasted, then that it is back; the
    // second server answers, too old: never
    world.clear();
    let lost = |ago: i64| {
        let t = Told { lost: Some(Lost { since: now - ago, told: None }), ..Told::default() };
        central.alerts.told.locked().servers.insert("maison".into(), t);
    };
    lost(60);
    *world.measure.locked() = json!("unreadable");
    central.look_for_attacks().await;
    assert!(world.sent().is_empty());
    lost(400);
    for _ in 0..2 {
        central.look_for_attacks().await;
    }
    assert!(world.sent()[0].text.contains("\n• serveur injoignable : son agent ne répond plus depuis 6 min (réponse illisible), plus rien"));
    look(json!([])).await;
    assert_eq!(look(json!([])).await, ["warning 🔌 Panne sur maison", "success ✅ Fin de panne sur maison"]);
    assert_eq!(world.sent()[1].text, "✅ Fin de panne sur maison\n• le serveur répond de nouveau");
    // Off while one lasts: forgotten, not said over
    look(json!([down("nas:5001", now - 900)])).await;
    f["down"] = json!(false);
    assert_eq!(call(&router, "PUT", "/api/alerts", &f).await.0, StatusCode::OK);
    assert_eq!(look(json!([])).await.len(), 3);
    assert!(central.alerts.told.locked().of("maison").down.is_empty());
    // Left out while its message goes: nothing kept of it
    f["down"] = json!(true);
    call(&router, "PUT", "/api/alerts", &f).await;
    *world.measure.locked() = json!({ "ready": true, "down": [down("nas:5001", now - 900)] });
    world.hold(true);
    let sending = tokio::spawn({
        let central = central.clone();
        async move { central.look_for_attacks().await }
    });
    while world.sent().len() < 4 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    f["down"] = json!(false);
    call(&router, "PUT", "/api/alerts", &f).await;
    world.hold(false);
    sending.await.unwrap();
    assert!(central.alerts.told.locked().of("maison").down.is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The destination changed while a message goes to the old one: what comes
/// back of it neither silences the new one nor shows its error there
#[tokio::test]
async fn changed_while_sending() {
    let (dir, central, router, world) = world("alerts-turn").await;
    *world.measure.locked() = json!({ "ready": true, "refused": 120 });
    for (n, said) in ["", "error=500"].iter().enumerate() {
        world.clear();
        world.fails(said);
        world.hold(true);
        assert_eq!(call(&router, "PUT", "/api/alerts", &form(Some(URL))).await.0, StatusCode::OK);
        let sending = tokio::spawn({
            let central = central.clone();
            async move { central.look_for_attacks().await }
        });
        while world.sent().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(call(&router, "PUT", "/api/alerts", &form(Some(&format!("{URL}-new{n}")))).await.0, StatusCode::OK);
        world.hold(false);
        sending.await.unwrap();
        let (_, v) = call(&router, "GET", "/api/alerts", &json!(null)).await;
        assert_eq!((&v["servers"][0]["sent"], &v["servers"][0]["error"]), (&json!(0), &json!("")));
        world.fails("");
        central.look_for_attacks().await;
        assert_eq!(world.sent().len(), 2, "told at the new address");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A sending that keeps failing is tried less and less often: an address may
/// name several people, some of them reached each time
#[tokio::test]
async fn failing_again_and_again() {
    let (dir, central, router, world) = world("alerts-failing").await;
    *world.measure.locked() = json!({ "ready": true, "refused": 120 });
    call(&router, "PUT", "/api/alerts", &form(Some(URL))).await;
    world.fails("error=400");
    for (sent, wait) in [(1, 0), (2, 90), (3, 210), (4, 450), (5, 870), (6, 870)] {
        let now = crate::util::time::now_secs();
        central.look_for_attacks().await;
        let until = central.alerts.told.locked().of("maison").wait;
        let left = if until == 0 { 0 } else { until - now };
        assert_eq!((world.sent().len(), (wait..wait + 3).contains(&left)), (sent, true), "{left}");
        if wait > 0 {
            central.look_for_attacks().await;
            assert_eq!(world.sent().len(), sent, "waited for");
        }
        central.alerts.told.locked().of("maison").wait = 0;
    }
    // Over before it could be sent: the next one starts afresh
    let state = || {
        let mut told = central.alerts.told.locked();
        let t = told.of("maison");
        (t.failed, t.wait)
    };
    *world.measure.locked() = json!({ "ready": true });
    central.look_for_attacks().await;
    assert_eq!((state(), world.sent().len()), ((0, 0), 6));
    *world.measure.locked() = json!({ "ready": true, "refused": 120 });
    central.look_for_attacks().await;
    world.fails("");
    central.look_for_attacks().await;
    assert_eq!((state(), world.sent().len()), ((0, 0), 8));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn the_address_saved_and_read_back() {
    let (dir, central, router, world) = world("alerts-api").await;
    let post = |url: Option<&str>| {
        let (router, b) = (router.clone(), url.map_or_else(|| json!({}), |u| json!({ "url": u })));
        async move { call(&router, "POST", "/api/alerts/test", &b).await }
    };
    // Nothing saved, nothing given; on without an address
    assert_eq!(post(None).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&router, "PUT", "/api/alerts", &form(None)).await.0, StatusCode::BAD_REQUEST);
    // Tried without saving, then with the one saved
    assert_eq!(post(Some(URL)).await, (StatusCode::OK, json!({ "ok": true })));
    assert_eq!((world.sent()[0].kind.as_str(), world.sent()[0].text.starts_with("\n✅ Essai")), ("info", true), "no title");
    assert_eq!(call(&router, "GET", "/api/alerts", &json!(null)).await.1["url_set"], json!(false));
    assert_eq!(call(&router, "PUT", "/api/alerts", &form(Some(URL))).await.0, StatusCode::OK);
    assert_eq!(post(None).await.1, json!({ "ok": true }));
    // Not an address, one Apprise does not know, one that would read a file: nothing saved, nothing repeated
    for u in ["s3cret", "bad://s3cret", "two://s3cret", "half://s3cret", "json://a/s3cret?template=/state/session.key"] {
        for (st, v) in [post(Some(u)).await, call(&router, "PUT", "/api/alerts", &form(Some(u))).await] {
            assert!(st == StatusCode::BAD_REQUEST && !v.to_string().contains("s3cret"), "{v}");
        }
    }
    assert_eq!(central.alerts.settings.reading().url.0, URL);
    world.fails("ERROR - tgram://s3cret/12 is wrong");
    assert_eq!(post(None).await.1, json!({ "ok": false, "error": "échec de l'envoi" }));
    // Read back as it was given, in a file of the central's own
    let (_, v) = call(&router, "GET", "/api/alerts", &json!(null)).await;
    assert_eq!((&v["url"], &v["url_set"]), (&json!(URL), &json!(true)));
    let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&central.alerts.file).unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);
    let again = || Alerts::new(central.alerts.file.parent().unwrap(), "apprise");
    assert_eq!(again().settings.reading().url.0, URL);
    // One test at a time
    let one = central.alerts.testing.try_acquire().unwrap();
    assert_eq!(post(None).await.0, StatusCode::CONFLICT);
    drop(one);
    // Unreadable, or a webhook of before Apprise: off, said; saving puts it right
    for text in ["{ \"url\": \"s3cret", r#"{ "enabled": true, "format": "home_assistant", "url": "http://ha.lan:8123/api/webhook/x" }"#] {
        std::fs::write(&central.alerts.file, text).unwrap();
        assert!(again().broken.load(Ordering::Relaxed) && !again().settings.reading().enabled);
    }
    // Slack's, as given by Slack, still does
    std::fs::write(&central.alerts.file, r#"{ "enabled": true, "format": "slack", "url": "https://hooks.slack.com/services/T/B/C", "channel": "" }"#).unwrap();
    assert!(again().settings.reading().enabled);
    // Without the command: said
    let gone = send::known("/nonexistent/apprise", &Secret(URL.into())).await;
    assert!(gone.unwrap_err().contains("introuvable"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// One's own words, and whether the attack is over
#[tokio::test]
async fn texts_of_ones_own() {
    let (dir, central, router, world) = world("alerts-texts").await;
    *world.measure.locked() = json!({ "ready": true, "total": 90, "refused": 0, "address": { "ip": "192.0.2.7", "country": "BR", "count": 60, "refused": 40, "blocked": true, "banned": true } });
    let texts = |v: &Value| v["texts"].clone();
    let (_, v) = call(&router, "GET", "/api/alerts", &json!(null)).await;
    let usual = texts(&v);
    assert_eq!(usual["up"], json!("✅ Fin de panne sur {serveur}\n{details}"));
    let mut f = form(Some(URL));
    f["texts"] = json!({ "attack": "{serveur} : attaque {etat}\n{details}", "certs": usual["certs"], "down": "" });
    assert_eq!(call(&router, "PUT", "/api/alerts", &f).await.0, StatusCode::OK);
    central.look_for_attacks().await;
    assert_eq!(world.sent()[0].text, "maison : attaque bloquée\n• 192.0.2.7 (BR) : 60 requêtes en échec (seuil 50), bannie par CrowdSec");
    // Shown as saved, the others as usual; not given: kept; a wrong one: refused
    let (_, v) = call(&router, "GET", "/api/alerts", &json!(null)).await;
    assert_eq!((&texts(&v)["attack"], &texts(&v)["certs"], &texts(&v)["down"]), (&f["texts"]["attack"], &usual["certs"], &usual["down"]));
    assert!(central.alerts.settings.reading().texts.certs.is_empty());
    assert_eq!(call(&router, "PUT", "/api/alerts", &form(None)).await.0, StatusCode::OK);
    f["texts"] = json!({ "down": "{duree}" });
    let (st, v) = call(&router, "PUT", "/api/alerts", &f).await;
    assert!(st == StatusCode::BAD_REQUEST && v["error"].as_str().unwrap().contains("« Panne »"), "{v}");
    assert_eq!(central.alerts.settings.reading().texts.attack, "{serveur} : attaque {etat}\n{details}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn figures_with_the_alerts_off() {
    let (dir, _, router, world) = world("alerts-measures").await;
    *world.measure.locked() = json!({ "ready": true, "total": 7, "refused_sites": ["a\u{7}b"], "address": { "ip": "nope", "count": 3 } });
    let (st, v) = call(&router, "GET", "/api/alerts/measures?minutes=99&nolocal=true", &json!(null)).await;
    assert_eq!((st, &v["minutes"], &v["servers"][0]["measure"]["total"]), (StatusCode::OK, &json!(15), &json!(7)));
    assert_eq!(world.asked.locked()[0], "/api/attack?minutes=15&nolocal=true&down=false");
    assert_eq!((&v["servers"][0]["measure"]["address"], &v["servers"][0]["measure"]["refused_sites"]), (&json!(null), &json!(["a?b"])));
    assert_eq!((&v["servers"][1]["outdated"], &v["servers"][0]["error"]), (&json!(true), &json!(null)));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Nobody uses the central: the loop alone finds out which protocol an
/// agent speaks, at the start and once it is updated
#[tokio::test]
async fn another_protocol_is_not_read() {
    let (dir, central, _, world) = world("alerts-protocol").await;
    *world.measure.locked() = json!({ "ready": true, "total": 7 });
    world.api.store(99, Ordering::Relaxed);
    let read = central.measure(&central.servers[0], 5, false, false, None).await;
    assert!(read.is_err_and(|e| e.outdated && e.message.contains("protocole 99")));
    assert!(world.asked.locked().is_empty(), "its figures are not asked for");
    world.api.store(0, Ordering::Relaxed);
    let read = central.measure(&central.servers[0], 5, false, false, None).await;
    assert!(read.is_ok_and(|m| m.total == 7), "an agent back in line is read");
    std::fs::remove_dir_all(&dir).unwrap();
}
