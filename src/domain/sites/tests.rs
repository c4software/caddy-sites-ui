use super::spec::{ok_host, ok_root, ok_size, ok_upstream};
use super::*;
use crate::domain::caddyfile::{parse, tokenize, Bodies};
use crate::config::AccessProfile;

fn bodies() -> Bodies {
    crate::domain::caddyfile::parse("(public) {\n\tcrowdsec\n\trate_limit {\n\t}\n}\n")
        .unwrap()
        .into_iter()
        .map(|n| ("public".to_string(), n.children.unwrap()))
        .collect()
}

fn sn() -> Snippets {
    Snippets {
        tls: "base_hsts".into(),
        tls_no_hsts: "base".into(),
        sso: "sso".into(),
        public: "public".into(),
        public_skip: "public_skip".into(),
        access: vec![
            AccessProfile { snippet: "lan".into(), label: "LAN".into() },
            AccessProfile { snippet: "office".into(), label: "Office".into() },
        ],
    }
}

const DASH: &str = "# Dashboard\ndash.example.com {\n\timport base_hsts\n\timport lan\n\timport sso\n\treverse_proxy dashboard:8080\n}\n";
const EXT: &str = "# Cloud: self-signed upstream\next.example.com {\n\timport base_hsts\n\timport lan\n\treverse_proxy https://nextcloud:443 {\n\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n\t}\n}\n";
const HASS: &str = "hass.example.com {\n\timport base_hsts\n\timport public hass 600\n\trequest_body {\n\t\tmax_size 10MB\n\t}\n\treverse_proxy 192.168.1.10:8123 {\n\t\tflush_interval -1\n\t}\n}\n";
const BOOKS: &str = "books.example.com {\n\timport base\n\timport lan\n\treverse_proxy books:8080\n}\n\nhttp://books.example.com {\n\timport http\n\timport lan\n\treverse_proxy books:8080\n}\n";
const API: &str = "api.example.com {\n\timport base_hsts\n\tcrowdsec\n\trate_limit {\n\t\tzone api {\n\t\t\tkey {remote_host}\n\t\t\tevents 1200\n\t\t\twindow 1m\n\t\t}\n\t}\n\thandle /api/* {\n\t\treverse_proxy api:80\n\t}\n\thandle {\n\t\tabort\n\t}\n}\n";

const LOC: &str = "app.example.com {\n\timport base_hsts\n\t@path1 path /api/admin /api/admin/* /api/admin;*\n\thandle @path1 {\n\t\timport office\n\t\treverse_proxy admin:9000 {\n\t\t\tflush_interval -1\n\t\t}\n\t}\n\t@path2 path /api /api/* /api;*\n\thandle @path2 {\n\t\timport lan\n\t\timport sso\n\t\treverse_proxy api:9000 {\n\t\t\tflush_interval -1\n\t\t}\n\t}\n\t@path3 path /mcp /mcp/* /mcp;*\n\thandle @path3 {\n\t\timport public app_mcp 120\n\t\treverse_proxy app:8080 {\n\t\t\tflush_interval -1\n\t\t}\n\t}\n\thandle {\n\t\timport lan\n\t\timport sso\n\t\treverse_proxy app:8080 {\n\t\t\tflush_interval -1\n\t\t}\n\t}\n}\n";

#[test]
fn locations() {
    let spec = SiteSpec::from_text(LOC, &sn()).expect("locations read");
    let mcp = PathAccess { access: String::new(), sso: false, protect: Some(Protect { zone: "app_mcp".into(), rate: 120, appsec_skip: vec![] }) };
    let office = PathAccess { access: "office".into(), sso: false, protect: None };
    assert_eq!(
        spec.locations,
        vec![
            Location { path: "/api/admin".into(), upstream: "admin:9000".into(), access: Some(office) },
            Location { path: "/api".into(), upstream: "api:9000".into(), access: None },
            Location { path: "/mcp".into(), upstream: String::new(), access: Some(mcp) },
        ]
    );
    assert!(spec.streaming && spec.sso && spec.access == "lan");
    assert_eq!(spec.render(&sn()), LOC);
    // Written longest first whatever the order given
    let mut shuffled = spec.clone();
    shuffled.locations.reverse();
    assert_eq!(shuffled.render(&sn()), LOC);
    // The list shows the site's own access, not a path's
    let info = describe("app", true, LOC.into(), &sn(), &bodies());
    assert!(info.features.access == "lan" && info.features.sso && !info.features.crowdsec);
    assert_eq!(info.features.upstreams.len(), 3);
    // Options differing between handles, a matcher other than this one, paths out of
    // order, no site handle, access outside the handles, anything else in a handle: text mode
    assert!(SiteSpec::from_text(&LOC.replacen("\t\t\tflush_interval -1\n", "", 1).replacen("reverse_proxy admin:9000 {\n\t\t}", "reverse_proxy admin:9000", 1), &sn()).is_none());
    assert!(SiteSpec::from_text(&LOC.replace("path /api /api/* /api;*", "path /api /api/*"), &sn()).is_none());
    assert!(SiteSpec::from_text(&LOC.replace("handle @path2", "handle @path1"), &sn()).is_none());
    assert!(SiteSpec::from_text(&LOC.replace("/api/admin", "/zz").replace("path /api /api/* /api;*", "path /apiv /apiv/* /apiv;*"), &sn()).is_none());
    assert!(SiteSpec::from_text(&LOC.replace("\thandle {\n\t\timport lan\n\t\timport sso\n\t\treverse_proxy app:8080 {\n\t\t\tflush_interval -1\n\t\t}\n\t}\n", ""), &sn()).is_none());
    assert!(SiteSpec::from_text(&LOC.replace("\timport base_hsts\n", "\timport base_hsts\n\timport office\n"), &sn()).is_none());
    assert!(SiteSpec::from_text(&LOC.replace("\t\timport public app_mcp 120\n", "\t\tabort\n"), &sn()).is_none());
    let mut bad = spec.clone();
    for p in ["/", "api", "/a b", "/a{x}", "/../x", "/a/./b", "/a*", "/api/", "/a//b"] {
        bad.locations[0].path = p.into();
        assert!(bad.check(&sn()).is_err(), "{p}");
    }
    bad.locations[0].path = "/MCP".into();
    assert!(bad.check(&sn()).unwrap_err().message.contains("double"));
    // A path like the site: target and access given again are the site's
    let mut same = spec.clone();
    same.locations[1].upstream = "app:8080".into();
    assert!(same.check(&sn()).is_err());
    same.locations[1].upstream = String::new();
    same.locations[1].access = Some(PathAccess { access: "lan".into(), sso: true, protect: None });
    assert!(same.check(&sn()).is_err());
    // One rate limit zone per path
    let mut zone = spec.clone();
    zone.protect = Some(Protect { zone: "app_mcp".into(), rate: 600, appsec_skip: vec![] });
    assert!(zone.check(&sn()).unwrap_err().message.contains("zone"));
    let mut redirect = spec;
    redirect.kind = Kind::Redirect;
    redirect.redirect_to = "https://x.example.com".into();
    (redirect.streaming, redirect.insecure_tls, redirect.keep_host) = (false, false, false);
    assert!(redirect.check(&sn()).is_err());
}

#[test]
fn simple_sites_round_trip() {
    for text in [DASH, EXT, HASS] {
        let spec = SiteSpec::from_text(text, &sn()).expect(text);
        assert_eq!(spec.render(&sn()), text);
    }
}

#[test]
fn appsec_skip_round_trip() {
    let text = "# Forge\nforge.example.com {\n\timport base_hsts\n\timport public_skip forge 1200 *.git/* /api/v4/jobs/*\n\treverse_proxy forge:80\n}\n";
    let s = SiteSpec::from_text(text, &sn()).expect("skip");
    let p = s.protect.clone().unwrap();
    assert_eq!((p.zone.as_str(), p.rate, p.appsec_skip.clone()), ("forge", 1200, vec!["*.git/*".to_string(), "/api/v4/jobs/*".to_string()]));
    assert_eq!(s.render(&sn()), text);
    // Without paths: the plain protection snippet
    let mut plain = s.clone();
    plain.protect = Some(Protect { appsec_skip: vec![], ..p.clone() });
    assert!(plain.render(&sn()).contains("\timport public forge 1200\n"));
    // The snippet with no path, or without the role: text mode
    assert!(SiteSpec::from_text(&text.replace(" *.git/* /api/v4/jobs/*", ""), &sn()).is_none());
    assert!(SiteSpec::from_text(text, &Snippets { public_skip: String::new(), ..sn() }).is_none());
    for bad in ["api", "/a b", "/{env.X}", "/a\"", "/#x"] {
        let mut b = s.clone();
        b.protect = Some(Protect { appsec_skip: vec![bad.into()], ..p.clone() });
        assert!(b.check(&sn()).is_err(), "{bad}");
    }
    // In a path's handle too
    let paths = "forge.example.com {\n\timport base_hsts\n\t@path1 path /admin /admin/* /admin;*\n\thandle @path1 {\n\t\timport lan\n\t\treverse_proxy admin:80\n\t}\n\thandle {\n\t\timport public_skip forge 600 /ts2021 /machine/*\n\t\treverse_proxy forge:80\n\t}\n}\n";
    let s = SiteSpec::from_text(paths, &sn()).expect("paths");
    assert_eq!(s.render(&sn()), paths);
}

#[test]
fn keep_host_round_trip() {
    let text = "# Apps\n*.apps.example.com {\n\timport base_hsts\n\timport lan\n\treverse_proxy https://192.0.2.10:443 {\n\t\theader_up Host {host}\n\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n\t}\n}\n";
    let s = SiteSpec::from_text(text, &sn()).expect("keep_host");
    assert!(s.keep_host && s.insecure_tls && !s.streaming);
    assert_eq!(s.render(&sn()), text);
    // Another Host value is not this option: text mode
    assert!(SiteSpec::from_text(&text.replace("{host}", "app.internal"), &sn()).is_none());
    assert!(SiteSpec { kind: Kind::Redirect, redirect_to: "https://b.example.com".into(), upstream: String::new(), insecure_tls: false, ..s }.check(&sn()).is_err());
}

#[test]
fn simple_fields() {
    let s = SiteSpec::from_text(HASS, &sn()).unwrap();
    assert_eq!(s.hosts, vec!["hass.example.com"]);
    assert_eq!(s.protect, Some(Protect { zone: "hass".into(), rate: 600, appsec_skip: vec![] }));
    assert!(s.streaming && !s.insecure_tls && s.hsts && s.access.is_empty());
    assert_eq!(s.max_body, "10MB");
    let d = SiteSpec::from_text(DASH, &sn()).unwrap();
    assert!(d.sso && d.access == "lan" && d.description == "Dashboard");
}

#[test]
fn advanced_sites() {
    assert!(SiteSpec::from_text(BOOKS, &sn()).is_none());
    assert!(SiteSpec::from_text(API, &sn()).is_none());
    let api = describe("api", true, API.into(), &sn(), &bodies());
    assert!(api.features.crowdsec && api.features.rate_limit && !api.features.appsec);
    assert_eq!(api.features.upstreams, vec!["api:80"]);
    let books = describe("books", true, BOOKS.into(), &sn(), &bodies());
    assert_eq!(books.hosts, vec!["books.example.com", "http://books.example.com"]);
    assert!(books.features.tls && !books.features.hsts && books.features.access == "lan");
}

#[test]
fn without_snippets() {
    let bare = Snippets { tls: String::new(), tls_no_hsts: String::new(), sso: String::new(), public: String::new(), public_skip: String::new(), access: vec![] };
    let spec = SiteSpec {
        hosts: vec!["app.example.com".into()],
        upstream: "app:8080".into(),
        hsts: true,
        ..Default::default()
    };
    let text = spec.render(&bare);
    assert!(text.contains("header Strict-Transport-Security") && !text.contains("import"));
    assert_eq!(SiteSpec::from_text(&text, &bare), Some(spec.clone()));
    let off = SiteSpec { hsts: false, ..spec.clone() };
    assert_eq!(off.render(&bare), "app.example.com {\n\treverse_proxy app:8080\n}\n");
    assert_eq!(SiteSpec::from_text(&off.render(&bare), &bare), Some(off));
    assert!(SiteSpec { sso: true, ..spec.clone() }.check(&bare).is_err());
    // A single base snippet: HSTS from the header line
    let base = Snippets { tls_no_hsts: "base".into(), ..bare };
    let text = spec.render(&base);
    assert!(text.contains("import base\n\theader Strict-Transport-Security"));
    assert_eq!(SiteSpec::from_text(&text, &base), Some(spec));
    // Snippets set but not imported: not a form site
    assert!(SiteSpec::from_text("a.example.com {\n\treverse_proxy a:1\n}\n", &base).is_none());
}

#[test]
fn hosts_targets_sizes() {
    for good in ["app.example.com", "*.example.com", "10.0.0.2", ":8080", "app.example.com:8443", "localhost"] {
        assert!(ok_host(good), "{good}");
    }
    for bad in ["a.example.com:+80", "...", ":", "***", "-a", "a:b:c", "a..b", "a-.example.com", "*", "a.*.com", ":0", ""] {
        assert!(!ok_host(bad), "{bad}");
    }
    assert!(ok_upstream("app:8080") && ok_upstream("https://nas:5001") && ok_upstream("[fd00::2]:80"));
    assert!(!ok_upstream("/api") && !ok_upstream("a b") && !ok_upstream(""));
    assert!(ok_upstream("unix-app:3000") && ok_upstream("unixbox.lan:80"));
    for bad in ["unix//config/admin.sock", "unix//var/run/docker.sock", "UNIX/x", "unix:x", "srv+http://x", "fastcgi://x:9000", "app:80/path"] {
        assert!(!ok_upstream(bad), "{bad}");
    }
    assert!(ok_root("/srv/www") && ok_root("/media/photos") && ok_root("/var/www/html"));
    assert!(check_raw("a.example.com {\n\timport tls\n\timport protect web 60\n}\n").is_ok());
    for bad in ["\"import\" /state/session.key\n", "`import` /proc/1/environ\n", "import \"\"/state/x\n", "import /state/x \"a\n", "x { import /a }\n", "import .caddy-sites-ui/session.key\n", "x {\n\timport /proc/1/environ\n}\n", "x {\n\timport sites/*\n}\n", "x {\n\trespond {file./etc/passwd}\n}\n", "x {\n\timport \"a b\"\n}\n"] {
        assert!(check_raw(bad).is_err(), "{bad}");
    }
    for bad in ["/", "/etc", "/etc/caddy", "/config", "/data/caddy", "/proc/self", "/root", "/.caddy-sites-ui", "//x", "/srv/../etc", "/var/lib", "/var/wwwx", "/state", "/logs"] {
        assert!(!ok_root(bad), "{bad}");
    }
    // Read as Caddy does, or refused: a closing quote ends nothing
    assert!(tokenize(r#"respond "x"{"#).is_none() && tokenize(r##"handle "/*"# {"##).is_none());
    assert_eq!(tokenize(r#"respond "x" 200"#).unwrap().len(), 3);
    for good in ["10MB", "10 MB", "2.5GiB", "100B", "1 B"] {
        assert!(ok_size(good), "{good}");
    }
    for bad in ["1 0 MB", ".5MB", "10.MB", "0MB", "1.2.3MB", "MB", "10TB", "500", "2.5"] {
        assert!(!ok_size(bad), "{bad}");
    }
}

#[test]
fn unreadable_file_is_listed() {
    let dir = std::env::temp_dir().join(format!("csu-list-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ok.caddy"), "ok.example.com {\n\trespond 200\n}\n").unwrap();
    std::fs::write(dir.join("bad.caddy"), [0xff, 0xfe, 0x00]).unwrap();
    let list = list(&dir, &sn(), &bodies()).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let bad = list.iter().find(|s| s.name == "bad").unwrap();
    assert!(bad.parse_error.as_deref().is_some_and(|e| e.starts_with("fichier illisible")));
    assert!(list.iter().any(|s| s.name == "ok" && s.parse_error.is_none()));
}

#[test]
fn inner_comments_keep_text_mode() {
    let text = "# Nextcloud\napp.example.com {\n\timport base\n\treverse_proxy app:80\n}\n";
    assert!(SiteSpec::from_text(text, &sn()).is_some());
    let inner = "# Nextcloud\napp.example.com {\n\timport base\n\t# ancienne cible : old:80\n\treverse_proxy app:80\n}\n";
    assert!(SiteSpec::from_text(inner, &sn()).is_none());
}

#[test]
fn redirect_and_static() {
    let r = SiteSpec {
        kind: Kind::Redirect,
        hosts: vec!["old.example.com".into()],
        redirect_to: "new.example.com/".into(),
        keep_path: true,
        hsts: true,
        ..Default::default()
    };
    r.check(&sn()).unwrap();
    let text = r.render(&sn());
    assert_eq!(text, "old.example.com {\n\timport base_hsts\n\tredir https://new.example.com{uri} permanent\n}\n");
    let back = SiteSpec::from_text(&text, &sn()).unwrap();
    assert_eq!((back.kind, back.keep_path, back.temporary), (Kind::Redirect, true, false));
    assert_eq!(back.render(&sn()), text);
    let tmp = SiteSpec { keep_path: false, temporary: true, redirect_to: "https://x.example.com/page".into(), ..r.clone() };
    assert!(tmp.render(&sn()).contains("redir https://x.example.com/page temporary"));
    for good in ["new.example.com", "HTTPS://new.example.com:8443/a", "http://10.0.0.1/x", "https://[2001:db8::1]:443/"] {
        assert!(SiteSpec { redirect_to: good.into(), ..r.clone() }.check(&sn()).is_ok(), "{good}");
    }
    // A query or a fragment: only without the path kept (it would come before it)
    let q = "HTTPS://new.example.com:8443/a?b=c#d";
    assert!(SiteSpec { redirect_to: q.into(), ..r.clone() }.check(&sn()).is_err());
    let frag = SiteSpec { redirect_to: q.into(), keep_path: false, ..r.clone() };
    assert!(frag.check(&sn()).is_ok());
    // Its `#` is not a comment: read back by the form
    assert!(SiteSpec::from_text(&frag.render(&sn()), &sn()).is_some());
    for bad in ["", "https://", "a b", "x{uri}", "\"q\"", "/local", "file:///etc/passwd", "ftp://host", "javascript://x.com/%0a",
        "https://#foo", "https://?x", "a://", "x.com/next=https://evil.test", "*.example.com", "x.com:99999", "x.com:"] {
        assert!(SiteSpec { redirect_to: bad.into(), ..r.clone() }.check(&sn()).is_err(), "{bad}");
    }

    let s = SiteSpec { kind: Kind::Static, hosts: vec!["files.example.com".into()], root: "/srv/files".into(), browse: true, hsts: true, access: "lan".into(), ..Default::default() };
    let text = s.render(&sn());
    assert_eq!(text, "files.example.com {\n\timport base_hsts\n\timport lan\n\troot * /srv/files\n\tfile_server browse\n}\n");
    assert_eq!(SiteSpec::from_text(&text, &sn()), Some(s.clone()));
    for bad in ["srv", "/srv/../etc", "/srv/a b", "/srv/{x}"] {
        assert!(SiteSpec { root: bad.into(), ..s.clone() }.check(&sn()).is_err(), "{bad}");
    }
    assert!(SiteSpec { streaming: true, ..s }.check(&sn()).is_err());
    // Two actions in one site, or root without file_server: text mode
    assert!(SiteSpec::from_text("a.example.com {\n\timport base_hsts\n\tredir https://b.example.com permanent\n\treverse_proxy a:1\n}\n", &sn()).is_none());
    assert!(SiteSpec::from_text("a.example.com {\n\timport base_hsts\n\troot * /srv\n}\n", &sn()).is_none());
}

#[test]
fn rejects() {
    assert!(parse("a {\n").is_err());
    assert!(parse("}\n").is_err());
    let mut s = SiteSpec::from_text(DASH, &sn()).unwrap();
    s.upstream = "dashboard:8080 {\nevil".into();
    assert!(s.check(&sn()).is_err());
    s.upstream = "dashboard:8080".into();
    s.access = "nope".into();
    assert!(s.check(&sn()).is_err());
    assert!(!ok_name("../x") && !ok_name("a.caddy") && ok_name("my-site"));
    assert!(ok_size("64KB") && ok_size("10 MB") && !ok_size("10 parsecs"));
}

#[test]
fn refusals_name_their_tab() {
    use crate::domain::invalid::Section;
    let s = SiteSpec::from_text(LOC, &sn()).unwrap();
    let sec = |x: SiteSpec| x.check(&sn()).unwrap_err().section.unwrap();
    assert_eq!(sec(SiteSpec { hosts: vec![], ..s.clone() }), Section::Site);
    assert_eq!(sec(SiteSpec { upstream: "a b".into(), ..s.clone() }), Section::Site);
    assert_eq!(sec(SiteSpec { access: "nope".into(), ..s.clone() }), Section::Access);
    assert_eq!(sec(SiteSpec { protect: Some(Protect { zone: "a b".into(), rate: 1, appsec_skip: vec![] }), ..s.clone() }), Section::Access);
    assert_eq!(sec(SiteSpec { max_body: "lots".into(), ..s.clone() }), Section::Options);
    // A bare number would be bytes for Caddy: refused, the unit asked for
    let bare = SiteSpec { max_body: "500".into(), ..s.clone() }.check(&sn()).unwrap_err();
    assert_eq!(bare.section, Some(Section::Options));
    assert!(bare.message.contains("500MB"), "{}", bare.message);
    let mut p = s.clone();
    p.locations[0].path = "api".into();
    assert_eq!(sec(p), Section::Paths);
    // A path's own access: about the path
    let mut p = s;
    p.locations[0].access = Some(PathAccess { access: "nope".into(), sso: false, protect: None });
    assert_eq!(sec(p), Section::Paths);
}
