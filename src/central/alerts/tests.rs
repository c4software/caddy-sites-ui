//! The loop's look, the routes and the webhook, with an agent and a
//! receiver on ports of their own

use super::*;
use crate::central::ServerCfg;
use crate::config::Secret;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::{any, get};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::sync::atomic::AtomicU16;
use tower::ServiceExt;

/// What the agent answers and what the webhook received
#[derive(Default)]
struct World {
    measure: Mutex<Value>,
    /// Protocol told by the agent (0: this central's)
    api: AtomicU16,
    asked: Mutex<Vec<String>>,
    received: Mutex<Vec<Value>>,
    /// Status of the webhook (0: 200)
    status: AtomicU16,
    /// The webhook waits for this before answering, when set
    hold: Mutex<Option<Arc<tokio::sync::Notify>>>,
}

async fn serve(r: Router) -> std::net::SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
    a
}

/// The central, two servers (the second one too old: no `/api/attack`), and
/// the address of the webhook
async fn world(tag: &str) -> (std::path::PathBuf, Arc<Central>, Router, Arc<World>, String) {
    let world = Arc::new(World::default());
    let (asked, pinged, hooked) = (world.clone(), world.clone(), world.clone());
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
    let hook = serve(Router::new().route("/api/webhook/{id}", any(move |Json(v): Json<Value>| async move {
        hooked.received.locked().push(v);
        let hold = hooked.hold.locked().clone();
        if let Some(h) = hold {
            h.notified().await;
        }
        let s = hooked.status.load(Ordering::Relaxed);
        (StatusCode::from_u16(if s == 0 { 200 } else { s }).unwrap(), [("location", "/api/webhook/elsewhere")])
    })))
    .await;
    let (dir, cfg) = crate::infra::caddy::tests::fake(tag);
    let mut cfg = (*cfg).clone();
    let server = |name: &str, a: std::net::SocketAddr| ServerCfg { name: name.into(), url: format!("http://{a}"), token: Secret("t".repeat(40)) };
    cfg.servers = vec![server("maison", agent), server("ancien", old)];
    let central = Arc::new(Central::new(&cfg, crate::central::auth::Auth::new(&cfg).unwrap()));
    let router = crate::central::router::api_router(central.clone()).with_state(central.clone());
    (dir, central, router, world, format!("http://{hook}/api/webhook/s3cret"))
}

async fn call(r: &Router, method: &str, path: &str, body: &Value) -> (StatusCode, Value) {
    let req = Request::builder().method(method).uri(path).header("content-type", "application/json").header("x-requested-by", "caddy-sites-ui");
    let res = r.clone().oneshot(req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let st = res.status();
    let b = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (st, serde_json::from_slice(&b).unwrap_or_default())
}

fn form(url: Option<&str>) -> Value {
    let mut f = json!({ "enabled": true, "format": "home_assistant", "minutes": 5, "repeat": 60, "thresholds": { "refused": 100, "address": 50, "bans": 0, "traffic": 1000 }, "certs": true });
    if let Some(u) = url {
        f["url"] = json!(u);
    }
    f
}

#[tokio::test]
async fn told_once_then_each_new_rule() {
    let (dir, central, router, world, url) = world("alerts-loop").await;
    *world.measure.locked() = json!({ "ready": true, "total": 400, "refused": 120, "refused_sites": ["cloud"], "address": { "ip": "192.0.2.7", "country": "BR", "count": 60 }, "bans": null });
    // Off: no agent read
    central.look_for_attacks().await;
    assert!(world.asked.locked().is_empty());
    assert_eq!(call(&router, "PUT", "/api/alerts", &form(Some(&url))).await.0, StatusCode::OK);
    central.used.last.store(0, Ordering::Relaxed);

    // The webhook fails: said, tried again at the next look
    world.status.store(500, Ordering::Relaxed);
    central.look_for_attacks().await;
    let (_, v) = call(&router, "GET", "/api/alerts", &json!(null)).await;
    assert_eq!((&v["servers"][0]["error"], &v["servers"][0]["sent"]), (&json!("réponse 500"), &json!(0)));
    assert!(v["servers"][1]["unread"].as_str().unwrap().contains("trop ancien"), "{v}");
    central.used.last.store(0, Ordering::Relaxed);
    world.status.store(0, Ordering::Relaxed);
    central.look_for_attacks().await;
    central.look_for_attacks().await;
    assert!(!central.in_use(), "reading the agents is not a use of the central");
    {
        // Two rules, one message; then silence
        let got = world.received.locked();
        assert_eq!(got.len(), 2);
        assert_eq!((&got[1]["server"], &got[1]["rules"], &got[1]["test"]), (&json!("maison"), &json!(["refused", "address"]), &json!(false)));
        assert!(got[1]["message"].as_str().unwrap().contains("192.0.2.7 (BR) : 60"), "{}", got[1]);
        assert_eq!(world.asked.locked()[0], "/api/attack?minutes=5&nolocal=false&down=false");
    }
    // A flood on top: told, the others not again
    world.measure.locked()["total"] = json!(5000);
    central.look_for_attacks().await;
    assert_eq!(world.received.locked().last().unwrap()["rules"], json!(["traffic"]));
    let (_, v) = call(&router, "GET", "/api/alerts", &json!(null)).await;
    assert!(v["servers"][0]["sent"].as_i64().unwrap() > 0 && v["servers"][0]["error"] == json!(""), "{v}");

    // Same destination saved again: still silent; off then on: told again
    let before = world.received.locked().len();
    call(&router, "PUT", "/api/alerts", &form(None)).await;
    central.look_for_attacks().await;
    assert_eq!(world.received.locked().len(), before);
    let mut off = form(None);
    off["enabled"] = json!(false);
    call(&router, "PUT", "/api/alerts", &off).await;
    call(&router, "PUT", "/api/alerts", &form(None)).await;
    central.look_for_attacks().await;
    assert_eq!(world.received.locked().len(), before + 1);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn certificates_in_a_message_of_their_own() {
    let (dir, central, router, world, url) = world("alerts-certs").await;
    let soon = crate::util::time::now_secs() + 3 * 86400 + 600;
    *world.measure.locked() = json!({ "ready": true, "refused": 120, "certs": [{ "name": "a.example", "not_after": soon }, { "name": "*.b.example", "why": "jeton\u{7} refusé" }] });
    let put = |f: Value| {
        let router = router.clone();
        async move { assert_eq!(call(&router, "PUT", "/api/alerts", &f).await.0, StatusCode::OK) }
    };
    let mut f = form(Some(&url));
    f["certs"] = json!(false);
    put(f).await;
    central.look_for_attacks().await;
    assert_eq!(world.received.locked().len(), 1, "certificates left out: the attack only");
    // Taken in: told at the next look, once, the attack not again
    put(form(None)).await;
    central.look_for_attacks().await;
    central.look_for_attacks().await;
    {
        let got = world.received.locked();
        assert_eq!((got.len(), &got[1]["rules"], &got[1]["server"]), (2, &json!(["certs"]), &json!("maison")));
        assert_eq!(got[1]["message"], json!("📜 Certificats à surveiller sur maison\n• a.example : expire dans 3 jours\n• *.b.example : Caddy ne l'obtient pas (jeton? refusé)"));
    }
    // One more, the webhook failing: tried again. Told a day ago: told again
    world.measure.locked()["certs"].as_array_mut().unwrap().push(json!({ "name": "c.example", "not_after": 0 }));
    world.status.store(500, Ordering::Relaxed);
    central.look_for_attacks().await;
    world.status.store(0, Ordering::Relaxed);
    for _ in 0..2 {
        central.look_for_attacks().await;
    }
    assert_eq!(world.received.locked().len(), 4);
    central.alerts.told.locked().of("maison").certs.values_mut().for_each(|at| *at -= 86400);
    central.look_for_attacks().await;
    assert_eq!(world.received.locked().len(), 5);
    let (_, v) = call(&router, "GET", "/api/alerts/measures", &json!(null)).await;
    assert_eq!(v["servers"][0]["measure"]["certs"].as_array().unwrap().len(), 3);
    // Not read for a while: nothing new. Put right, then in trouble again: told
    let certs = world.measure.locked()["certs"].take();
    central.look_for_attacks().await;
    world.measure.locked()["certs"] = certs.clone();
    central.look_for_attacks().await;
    assert_eq!(world.received.locked().len(), 5);
    world.measure.locked()["certs"] = json!([]);
    central.look_for_attacks().await;
    world.measure.locked()["certs"] = certs;
    central.look_for_attacks().await;
    assert_eq!(world.received.locked().len(), 6);
    // Saved by an older page: what it does not know is left as it is
    let mut old = form(None);
    old["certs"] = json!(false);
    old["channel"] = json!(" #alertes ");
    old["nolocal"] = json!(true);
    put(old.clone()).await;
    old.as_object_mut().unwrap().retain(|k, _| !["certs", "channel", "nolocal"].contains(&k.as_str()));
    put(old).await;
    let s = central.alerts.settings.reading().clone();
    assert_eq!((s.certs, s.nolocal, s.channel.as_str()), (false, true, "#alertes"));
    // Asked of the agents as saved
    central.look_for_attacks().await;
    assert_eq!(world.asked.locked().last().unwrap(), "/api/attack?minutes=5&nolocal=true&down=false");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn outages_then_their_end() {
    let (dir, central, router, world, url) = world("alerts-down").await;
    let now = crate::util::time::now_secs();
    let down = |target: &str, since: i64| json!({ "target": target, "sites": ["nas"], "since": since, "error": "connexion refusée" });
    let look = |all: Value| {
        let (central, world) = (central.clone(), world.clone());
        async move {
            *world.measure.locked() = json!({ "ready": true, "down": all });
            central.look_for_attacks().await;
            world.received.locked().iter().map(|v| format!("{} {}", v["rules"][0].as_str().unwrap(), v["title"].as_str().unwrap())).collect::<Vec<_>>()
        }
    };
    // Not asked for: neither read nor told
    assert_eq!(call(&router, "PUT", "/api/alerts", &form(Some(&url))).await.0, StatusCode::OK);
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
    assert_eq!(look(json!(null)).await, ["down Panne sur maison"]);
    assert_eq!(world.received.locked()[0]["message"], json!("🔌 Panne sur maison\n• nas (nas:5001) : connexion refusée, depuis 15 min"));
    // Its agent restarted, down since then: still the same outage. Over, the
    // sending failing: tried again
    look(json!([down("nas:5001", now)])).await;
    world.status.store(500, Ordering::Relaxed);
    look(json!([])).await;
    world.status.store(0, Ordering::Relaxed);
    look(json!([])).await;
    assert_eq!(look(json!([])).await, ["down Panne sur maison", "up Fin de panne sur maison", "up Fin de panne sur maison"]);

    // Not read any more: told once it has lasted, then that it is back; the
    // second server answers, too old: never
    world.received.locked().clear();
    let lost = |ago: i64| {
        let t = Told { lost: Some(Lost { since: now - ago, told: None }), ..Told::default() };
        central.alerts.told.locked().servers.insert("maison".into(), t);
    };
    lost(60);
    *world.measure.locked() = json!("unreadable");
    central.look_for_attacks().await;
    assert!(world.received.locked().is_empty());
    lost(400);
    for _ in 0..2 {
        central.look_for_attacks().await;
    }
    assert!(world.received.locked()[0]["message"].as_str().unwrap().contains("ne répond plus depuis 6 min (réponse illisible)"));
    look(json!([])).await;
    assert_eq!(look(json!([])).await, ["down maison injoignable", "up maison répond de nouveau"]);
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
    let hold = Arc::new(tokio::sync::Notify::new());
    *world.hold.locked() = Some(hold.clone());
    let sending = tokio::spawn({
        let central = central.clone();
        async move { central.look_for_attacks().await }
    });
    while world.received.locked().len() < 4 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    f["down"] = json!(false);
    call(&router, "PUT", "/api/alerts", &f).await;
    *world.hold.locked() = None;
    hold.notify_one();
    sending.await.unwrap();
    assert!(central.alerts.told.locked().of("maison").down.is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The destination changed while a message goes to the old one: what comes
/// back of it neither silences the new one nor shows its error there
#[tokio::test]
async fn changed_while_sending() {
    let (dir, central, router, world, url) = world("alerts-turn").await;
    *world.measure.locked() = json!({ "ready": true, "refused": 120 });
    for status in [0, 500] {
        world.received.locked().clear();
        world.status.store(status, Ordering::Relaxed);
        let hold = Arc::new(tokio::sync::Notify::new());
        *world.hold.locked() = Some(hold.clone());
        assert_eq!(call(&router, "PUT", "/api/alerts", &form(Some(&url))).await.0, StatusCode::OK);
        let sending = tokio::spawn({
            let central = central.clone();
            async move { central.look_for_attacks().await }
        });
        while world.received.locked().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(call(&router, "PUT", "/api/alerts", &form(Some(&format!("{url}-new{status}")))).await.0, StatusCode::OK);
        *world.hold.locked() = None;
        hold.notify_one();
        sending.await.unwrap();
        let (_, v) = call(&router, "GET", "/api/alerts", &json!(null)).await;
        assert_eq!((&v["servers"][0]["sent"], &v["servers"][0]["error"]), (&json!(0), &json!("")));
        world.status.store(0, Ordering::Relaxed);
        central.look_for_attacks().await;
        assert_eq!(world.received.locked().len(), 2, "told at the new address");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn the_address_stays_here() {
    let (dir, central, router, world, url) = world("alerts-api").await;
    let body = |format: &str, url: Option<&str>| url.map_or_else(|| json!({ "format": format }), |u| json!({ "format": format, "url": u }));
    let post = |b: Value| {
        let router = router.clone();
        async move { call(&router, "POST", "/api/alerts/test", &b).await }
    };
    // Nothing saved, nothing given; on without an address
    assert_eq!(post(body("home_assistant", None)).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&router, "PUT", "/api/alerts", &form(None)).await.0, StatusCode::BAD_REQUEST);
    // Tried without saving, then with the one saved
    assert_eq!(post(body("home_assistant", Some(&url))).await, (StatusCode::OK, json!({ "ok": true })));
    assert_eq!(world.received.locked()[0]["test"], json!(true));
    assert_eq!(call(&router, "GET", "/api/alerts", &json!(null)).await.1["url_set"], json!(false));
    assert_eq!(call(&router, "PUT", "/api/alerts", &form(Some(&url))).await.0, StatusCode::OK);
    assert_eq!(post(body("home_assistant", None)).await.1, json!({ "ok": true }));
    // The address saved is not one of the other format's
    assert_eq!(post(body("slack", None)).await.0, StatusCode::BAD_REQUEST);
    let mut slack = form(None);
    slack["format"] = json!("slack");
    assert_eq!(call(&router, "PUT", "/api/alerts", &slack).await.0, StatusCode::BAD_REQUEST);
    // A redirection is not followed, an error says nothing of the address
    let before = world.received.locked().len();
    for (status, said) in [(302, "redirection refusée (réponse 302)"), (404, "réponse 404 : webhook inconnu ou révoqué")] {
        world.status.store(status, Ordering::Relaxed);
        assert_eq!(post(body("home_assistant", None)).await.1, json!({ "ok": false, "error": said }));
    }
    assert_eq!(world.received.locked().len(), before + 2);
    let gone = post(body("home_assistant", Some("http://127.0.0.1:9/api/webhook/s3cret"))).await.1;
    assert_eq!(gone["error"], json!("connexion impossible"));
    // Read back: the host only, in a file of the central's own
    let (_, v) = call(&router, "GET", "/api/alerts", &json!(null)).await;
    assert!(v["url_set"] == json!(true) && !v.to_string().contains("s3cret"), "{v}");
    assert_eq!(v["url_host"], json!(url::Url::parse(&url).unwrap().authority()));
    let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&central.alerts.file).unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(Alerts::new(central.alerts.file.parent().unwrap()).settings.reading().url.0, url);
    // One test at a time
    let one = central.alerts.testing.try_acquire().unwrap();
    assert_eq!(post(body("home_assistant", None)).await.0, StatusCode::CONFLICT);
    drop(one);
    // Unreadable: off, said; saving puts it right
    std::fs::write(&central.alerts.file, "{ \"url\": \"s3cret").unwrap();
    let broken = Alerts::new(central.alerts.file.parent().unwrap());
    assert!(broken.broken.load(Ordering::Relaxed) && !broken.settings.reading().enabled);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn figures_with_the_alerts_off() {
    let (dir, _, router, world, _) = world("alerts-measures").await;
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
    let (dir, central, _, world, _) = world("alerts-protocol").await;
    *world.measure.locked() = json!({ "ready": true, "total": 7 });
    world.api.store(99, Ordering::Relaxed);
    let read = central.measure(&central.servers[0], 5, false, false).await;
    assert!(read.is_err_and(|e| e.outdated && e.message.contains("protocole 99")));
    assert!(world.asked.locked().is_empty(), "its figures are not asked for");
    world.api.store(0, Ordering::Relaxed);
    let read = central.measure(&central.servers[0], 5, false, false).await;
    assert!(read.is_ok_and(|m| m.total == 7), "an agent back in line is read");
    std::fs::remove_dir_all(&dir).unwrap();
}
