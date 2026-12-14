//! A simple site as Caddyfile text, and back: `render` writes it, `from_text`
//! reads a file the form can edit again

use super::spec::{base_lines, split_scheme};
use super::{Protect, Snippets, SiteSpec, HSTS_VALUE, Kind, Location, PathAccess};
use crate::domain::caddyfile::{leading_comment, parse, split_hosts, Node};

/// Import lines of an access, a connection and a protection
fn access_lines(out: &mut String, indent: &str, access: &str, sso: bool, protect: Option<&Protect>, sn: &Snippets) {
    if !access.is_empty() {
        *out += &format!("{indent}import {access}\n");
    }
    if sso {
        *out += &format!("{indent}import {}\n", sn.sso);
    }
    if let Some(p) = protect {
        if p.appsec_skip.is_empty() {
            *out += &format!("{indent}import {} {} {}\n", sn.public, p.zone, p.rate);
        } else {
            *out += &format!("{indent}import {} {} {} {}\n", sn.public_skip, p.zone, p.rate, p.appsec_skip.join(" "));
        }
    }
}

impl SiteSpec {
    /// Caddyfile text for this site
    pub fn render(&self, sn: &Snippets) -> String {
        let mut out = String::new();
        for line in self.description.lines().map(str::trim).filter(|l| !l.is_empty()) {
            out += &format!("# {line}\n");
        }
        out += &format!("{} {{\n", self.hosts.join(", "));
        let (tls, plain, header) = base_lines(self.hsts, sn);
        if tls {
            out += &format!("\timport {}\n", sn.tls);
        }
        if plain {
            out += &format!("\timport {}\n", sn.tls_no_hsts);
        }
        if header {
            out += &format!("\theader Strict-Transport-Security {HSTS_VALUE}\n");
        }
        // With paths, the site's access goes in its handle, after theirs
        let paths = self.kind == Kind::Proxy && !self.locations.is_empty();
        if !paths {
            access_lines(&mut out, "\t", &self.access, self.sso, self.protect.as_ref(), sn);
        }
        if !self.max_body.is_empty() {
            out += &format!("\trequest_body {{\n\t\tmax_size {}\n\t}}\n", self.max_body.replace(' ', ""));
        }
        match self.kind {
            Kind::Redirect => {
                let code = if self.temporary { "temporary" } else { "permanent" };
                out += &format!("\tredir {}{} {code}\n", self.redirect_url(), if self.keep_path { "{uri}" } else { "" });
            }
            Kind::Static => {
                out += &format!("\troot * {}\n\tfile_server{}\n", self.root, if self.browse { " browse" } else { "" });
            }
            Kind::Proxy if paths => {
                // One handle runs per request, the first that matches: the longest
                // path first (Caddy keeps the order of handles with named matchers), the site last
                let mut locations: Vec<&Location> = self.locations.iter().collect();
                locations.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then(a.path.cmp(&b.path)));
                for (i, l) in locations.into_iter().enumerate() {
                    // `;`: a parameter some servers (Java) take off the path, /admin;x/y served as /admin/y
                    out += &format!("\t@path{} path {p} {p}/* {p};*\n\thandle @path{} {{\n", i + 1, i + 1, p = l.path);
                    match &l.access {
                        Some(a) => access_lines(&mut out, "\t\t", &a.access, a.sso, a.protect.as_ref(), sn),
                        None => access_lines(&mut out, "\t\t", &self.access, self.sso, self.protect.as_ref(), sn),
                    }
                    self.render_proxy(&mut out, "\t\t", if l.upstream.is_empty() { &self.upstream } else { &l.upstream });
                    out += "\t}\n";
                }
                out += "\thandle {\n";
                access_lines(&mut out, "\t\t", &self.access, self.sso, self.protect.as_ref(), sn);
                self.render_proxy(&mut out, "\t\t", &self.upstream);
                out += "\t}\n";
            }
            Kind::Proxy => self.render_proxy(&mut out, "\t", &self.upstream),
        }
        out += "}\n";
        out
    }

    /// Redirection address with its scheme, without the trailing / when the path is kept
    fn redirect_url(&self) -> String {
        let u = self.redirect_to.trim();
        let u = match split_scheme(u) {
            (Some(_), _) => u.to_string(),
            (None, _) => format!("https://{u}"),
        };
        if self.keep_path { u.trim_end_matches('/').to_string() } else { u }
    }

    fn render_proxy(&self, out: &mut String, i: &str, upstream: &str) {
        if self.streaming || self.insecure_tls || self.keep_host {
            *out += &format!("{i}reverse_proxy {upstream} {{\n");
            if self.keep_host {
                *out += &format!("{i}\theader_up Host {{host}}\n");
            }
            if self.streaming {
                *out += &format!("{i}\tflush_interval -1\n");
            }
            if self.insecure_tls {
                *out += &format!("{i}\ttransport http {{\n{i}\t\ttls_insecure_skip_verify\n{i}\t}}\n");
            }
            *out += &format!("{i}}}\n");
        } else {
            *out += &format!("{i}reverse_proxy {upstream}\n");
        }
    }

    /// Reads a file written by `render` (or by hand in the same shape)
    pub fn from_text(text: &str, sn: &Snippets) -> Option<SiteSpec> {
        // Comments other than the leading ones: the form would drop them, so
        // the site stays in text mode
        let leading = text.lines().take_while(|l| l.trim_start().starts_with('#') || l.trim().is_empty()).count();
        // A comment starts a token: `#` in a URL (…/a#b) is not one
        let comment = |l: &str| l.trim_start().starts_with('#') || l.contains(" #") || l.contains("\t#");
        if text.lines().skip(leading).any(comment) {
            return None;
        }
        let nodes = parse(text).ok()?;
        let [site] = nodes.as_slice() else { return None };
        let body = site.children.as_ref()?;
        if site.tokens.is_empty() || site.tokens[0].starts_with('(') || site.tokens[0].contains("://") {
            return None;
        }
        let mut spec = SiteSpec {
            hosts: split_hosts(&site.tokens),
            description: leading_comment(text),
            ..Default::default()
        };
        let (mut tls, mut plain, mut header, mut proxy) = (false, false, false, false);
        // Options of each reverse_proxy: the same on all
        let mut options: Vec<ProxyOptions> = Vec::new();
        // Paths: (prefix, or None for the site's own handle, last), access, target
        let mut handles: Vec<(Option<String>, PathAccess, String)> = Vec::new();
        let mut matcher: Option<(String, String)> = None;
        // What the site does: proxy, redirection, or root + file_server
        let (mut redirect, mut root, mut files) = (false, false, false);
        for n in body {
            let t: Vec<&str> = n.tokens.iter().map(String::as_str).collect();
            match (t.as_slice(), &n.children) {
                (["import", s], None) if !sn.tls.is_empty() && *s == sn.tls && !tls => tls = true,
                (["import", s], None) if !sn.tls_no_hsts.is_empty() && *s == sn.tls_no_hsts && !plain => plain = true,
                (["header", "Strict-Transport-Security", v], None) if *v == HSTS_VALUE && !header => header = true,
                (["import", s], None) if *s == sn.sso && !spec.sso => spec.sso = true,
                (["import", s], None)
                    if spec.access.is_empty() && sn.access.iter().any(|a| a.snippet == *s) =>
                {
                    spec.access = s.to_string();
                }
                (["import", s, zone, rate], None) if *s == sn.public && spec.protect.is_none() => {
                    spec.protect = Some(Protect { zone: zone.to_string(), rate: rate.parse().ok()?, appsec_skip: Vec::new() });
                }
                (["import", s, zone, rate, skip @ ..], None) if !sn.public_skip.is_empty() && *s == sn.public_skip && !skip.is_empty() && spec.protect.is_none() => {
                    spec.protect = Some(Protect { zone: zone.to_string(), rate: rate.parse().ok()?, appsec_skip: skip.iter().map(|x| (*x).to_string()).collect() });
                }
                (["request_body"], Some(c)) if spec.max_body.is_empty() => match c.as_slice() {
                    [m] if m.tokens.len() == 2 && m.tokens[0] == "max_size" && m.children.is_none() => {
                        spec.max_body.clone_from(&m.tokens[1]);
                    }
                    _ => return None,
                },
                (["redir", to, code], None) if !redirect && (*code == "permanent" || *code == "temporary") => {
                    redirect = true;
                    spec.kind = Kind::Redirect;
                    spec.temporary = *code == "temporary";
                    match to.strip_suffix("{uri}") {
                        Some(base) => (spec.redirect_to, spec.keep_path) = (base.to_string(), true),
                        None => spec.redirect_to = to.to_string(),
                    }
                }
                (["root", "*", dir], None) if !root => {
                    root = true;
                    spec.root = dir.to_string();
                }
                (["file_server", rest @ ..], None) if !files && (rest.is_empty() || rest == ["browse"]) => {
                    files = true;
                    spec.kind = Kind::Static;
                    spec.browse = !rest.is_empty();
                }
                (["reverse_proxy", up], c) if !proxy => {
                    proxy = true;
                    spec.upstream = up.to_string();
                    options.push(proxy_options(c.as_deref())?);
                }
                // A path's matcher, just before its handle: @pathN path /p /p/* /p;*
                ([m, "path", p, under, param], None) if m.starts_with("@path") && matcher.is_none() && *under == format!("{p}/*") && *param == format!("{p};*") => {
                    matcher = Some((m.to_string(), p.to_string()));
                }
                (["handle", rest @ ..], Some(c)) if rest.len() <= 1 => {
                    let path = match rest {
                        [m] => match matcher.take() {
                            Some((name, p)) if name == *m && *m == format!("@path{}", handles.len() + 1) => Some(p),
                            _ => return None,
                        },
                        _ if matcher.is_none() => None,
                        _ => return None,
                    };
                    let (a, up, o) = read_handle(c, sn)?;
                    options.push(o);
                    handles.push((path, a, up));
                }
                _ => return None,
            }
        }
        // Locations without the site's own target, or with other options: text mode
        if let Some(&o) = options.first() {
            if options.iter().any(|x| *x != o) {
                return None;
            }
            (spec.streaming, spec.insecure_tls, spec.keep_host) = (o.streaming, o.insecure, o.keep_host);
        }
        if matcher.is_some() {
            return None;
        }
        if !handles.is_empty() {
            // The site's access is in its own handle, the last one: none outside
            let (None, site, up) = handles.pop()? else { return None };
            if proxy || redirect || root || files || !spec.access.is_empty() || spec.sso || spec.protect.is_some() || handles.is_empty() {
                return None;
            }
            (proxy, spec.upstream, spec.access, spec.sso, spec.protect) = (true, up, site.access.clone(), site.sso, site.protect.clone());
            for (path, a, up) in handles {
                spec.locations.push(Location {
                    path: path?,
                    upstream: if up == spec.upstream { String::new() } else { up },
                    access: (a != site).then_some(a),
                });
            }
            // In the order render writes (Caddy follows the file's): else text mode
            if spec.locations.windows(2).any(|w| (w[1].path.len(), &w[0].path) > (w[0].path.len(), &w[1].path)) {
                return None;
            }
        }
        // The base lines must be exactly the ones `render` writes
        spec.hsts = tls || header;
        let ok_base = base_lines(spec.hsts, sn) == (tls, plain, header);
        // Exactly one action: a proxy, a redirection, or a folder served
        let one = match (proxy, redirect, root || files) {
            (true, false, false) | (false, true, false) => true,
            (false, false, true) => root && files,
            _ => false,
        };
        (ok_base && one && spec.check(sn).is_ok()).then_some(spec)
    }
}

/// Options of a `reverse_proxy` block the form knows
#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct ProxyOptions {
    streaming: bool,
    insecure: bool,
    keep_host: bool,
}

fn proxy_options(c: Option<&[Node]>) -> Option<ProxyOptions> {
    let (mut streaming, mut insecure, mut keep_host) = (false, false, false);
    for o in c.into_iter().flatten() {
        if o.is(&["flush_interval", "-1"]) && o.children.is_none() && !streaming {
            streaming = true;
        } else if o.is(&["header_up", "Host", "{host}"]) && o.children.is_none() && !keep_host {
            keep_host = true;
        } else if o.is(&["transport", "http"])
            && matches!(o.children.as_deref(), Some([t]) if t.is(&["tls_insecure_skip_verify"]) && t.children.is_none())
            && !insecure
        {
            insecure = true;
        } else {
            return None;
        }
    }
    Some(ProxyOptions { streaming, insecure, keep_host })
}

/// A handle written by `render`: access imports, then one `reverse_proxy`
fn read_handle(body: &[Node], sn: &Snippets) -> Option<(PathAccess, String, ProxyOptions)> {
    let mut a = PathAccess::default();
    let [imports @ .., proxy] = body else { return None };
    for n in imports {
        let t: Vec<&str> = n.tokens.iter().map(String::as_str).collect();
        match (t.as_slice(), &n.children) {
            (["import", s], None) if !sn.sso.is_empty() && *s == sn.sso && !a.sso => a.sso = true,
            (["import", s], None) if a.access.is_empty() && sn.access.iter().any(|x| x.snippet == *s) => a.access = s.to_string(),
            (["import", s, zone, rate], None) if *s == sn.public && a.protect.is_none() => a.protect = Some(Protect { zone: zone.to_string(), rate: rate.parse().ok()?, appsec_skip: Vec::new() }),
            (["import", s, zone, rate, skip @ ..], None) if !sn.public_skip.is_empty() && *s == sn.public_skip && !skip.is_empty() && a.protect.is_none() => {
                a.protect = Some(Protect { zone: zone.to_string(), rate: rate.parse().ok()?, appsec_skip: skip.iter().map(|x| (*x).to_string()).collect() });
            }
            _ => return None,
        }
    }
    let [kw, up] = proxy.tokens.as_slice() else { return None };
    if kw != "reverse_proxy" {
        return None;
    }
    Some((a, up.clone(), proxy_options(proxy.children.as_deref())?))
}
