//! The MCP tools on `CrowdSec`: its bans and allowlists, lifting a ban, the
//! requests `AppSec` refused or saw, an alert in detail, the rules it loads.
//! The agent's answers are the page's, already cleaned: never what matched
//! in a request (bodies, arguments, headers, query strings).

use super::tools::{arg_str, need, tool};
use super::{api, untrusted, Fail};
use crate::central::tokens::Grant;
use crate::central::Central as App;
use axum::http::Method;
use serde_json::{json, Value};
use std::sync::Arc;

/// Tools that only read
pub(super) const READS: [&str; 6] = ["list_crowdsec_bans", "list_crowdsec_allowlists", "list_appsec_blocks", "crowdsec_alert", "list_crowdsec_rules", "crowdsec_rule"];
/// Tools that change something
pub(super) const WRITES: [&str; 1] = ["lift_crowdsec_ban"];

/// Rules listed at most by `list_crowdsec_rules`
const MAX_RULES: u64 = 500;
/// Characters of a rule's file given at most
const MAX_TEXT: usize = 20_000;

pub(super) fn read_tools() -> Vec<Value> {
    vec![
        tool("list_crowdsec_bans", "CrowdSec bans", "Active bans decided by this server's CrowdSec (community lists left out), with scenario, time left and alert_id (crowdsec_alert says why); when the agent has CrowdSec credentials.", json!({}), &[], false),
        tool("list_crowdsec_allowlists", "CrowdSec allowlists", "Addresses this server's CrowdSec never bans nor inspects with AppSec (cscli allowlists); when the agent has CrowdSec credentials.", json!({}), &[], false),
        tool(
            "list_appsec_blocks",
            "Requests seen by AppSec",
            "Requests CrowdSec's AppSec firewall refused (inband: 403, the address not banned) or only saw (out of band), newest first, with the rules that matched and counts per rule. Method, host, path without query string and zone names only.",
            json!({
                "hours": { "type": "integer", "enum": [24, 168], "description": "24 (default) or 168 (a week, all CrowdSec keeps)" },
                "ip": { "type": "string", "description": "Only this address (not a range)" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000 },
            }),
            &[],
            false,
        ),
        tool(
            "crowdsec_alert",
            "A CrowdSec alert",
            "Why: one alert (a ban's alert_id, or the id of a request from list_appsec_blocks): its scenario or rule, the scenario's threshold, the AppSec rules behind it and up to 50 requests (method, host, path without query string, status).",
            json!({ "id": { "type": "integer", "minimum": 1 } }),
            &["id"],
            false,
        ),
        tool(
            "list_crowdsec_rules",
            "CrowdSec rules",
            "AppSec rules and scenarios installed, and how each runs: inband (refuses requests), outofband (only sees them), scenario (bans when it fires), unused (not loaded); with the AppSec configurations. Needs CrowdSec's files mounted in the agent.",
            json!({
                "q": { "type": "string", "description": "Words in the name, description, label or CVE" },
                "mode": { "type": "string", "enum": ["inband", "outofband", "scenario", "unused"] },
                "limit": { "type": "integer", "minimum": 1, "maximum": MAX_RULES },
            }),
            &[],
            false,
        ),
        tool(
            "crowdsec_rule",
            "A CrowdSec rule",
            "One AppSec rule or scenario: what it detects, CVE, ATT&CK techniques, threshold, how it runs, and its file as written.",
            json!({ "kind": { "type": "string", "enum": ["appsec", "scenario"] }, "name": { "type": "string", "description": "e.g. crowdsecurity/vpatch-env-access" } }),
            &["kind", "name"],
            false,
        ),
    ]
}

pub(super) fn write_tools() -> Vec<Value> {
    vec![tool("lift_crowdsec_ban", "Lift a CrowdSec ban", "Takes out every CrowdSec decision on an address (community lists included); Caddy drops it at its next pull.", json!({ "ip": { "type": "string" } }), &["ip"], true)]
}

/// One of these tools on a server
pub(super) async fn call(app: &Arc<App>, grant: &Grant, tool: &str, args: &Value, srv: &str) -> Result<Value, Fail> {
    let enc = crate::util::text::url_encode;
    match tool {
        "list_crowdsec_bans" => api(app, grant, srv, Method::GET, "/api/crowdsec/bans", None).await,
        "list_crowdsec_allowlists" => api(app, grant, srv, Method::GET, "/api/crowdsec/allowlists", None).await,
        "lift_crowdsec_ban" => api(app, grant, srv, Method::POST, "/api/crowdsec/unban", Some(json!({ "ip": need(args, "ip")? }))).await,
        "list_appsec_blocks" => {
            let hours = if args.get("hours").and_then(Value::as_u64).unwrap_or(24) > 24 { 168 } else { 24 };
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(200).clamp(1, 1000);
            let ip = arg_str(args, "ip").map_or_else(String::new, |i| format!("&ip={}", enc(i)));
            api(app, grant, srv, Method::GET, &format!("/api/crowdsec/waf?hours={hours}&limit={limit}{ip}"), None).await.map(untrusted)
        }
        "crowdsec_alert" => {
            let id = args.get("id").and_then(Value::as_i64).filter(|i| *i > 0).ok_or_else(|| Fail::Params("argument id attendu (entier)".into()))?;
            api(app, grant, srv, Method::GET, &format!("/api/crowdsec/alerts/{id}"), None).await.map(untrusted)
        }
        "list_crowdsec_rules" => {
            let v = api(app, grant, srv, Method::GET, "/api/crowdsec/rules", None).await?;
            Ok(rules_list(&v, arg_str(args, "q").unwrap_or(""), arg_str(args, "mode").unwrap_or(""), args.get("limit").and_then(Value::as_u64).unwrap_or(100).clamp(1, MAX_RULES)))
        }
        "crowdsec_rule" => {
            let kind = need(args, "kind")?;
            if !matches!(kind, "appsec" | "scenario") {
                return Err(Fail::Params("kind : appsec ou scenario".into()));
            }
            let mut v = api(app, grant, srv, Method::GET, &format!("/api/crowdsec/rule?kind={}&name={}", enc(kind), enc(need(args, "name")?)), None).await?;
            if let Some(Value::String(t)) = v.get_mut("content") {
                if t.chars().count() > MAX_TEXT {
                    *t = format!("{}\n… (cut)", t.chars().take(MAX_TEXT).collect::<String>());
                }
            }
            Ok(v)
        }
        _ => Err(Fail::Params(format!("outil inconnu : {tool}"))),
    }
}

/// The rules an agent lists, narrowed and shortened for a model
fn rules_list(v: &Value, q: &str, mode: &str, limit: u64) -> Value {
    if v["configured"] == false {
        return json!({ "configured": false, "note": "CrowdSec's files are not mounted in this agent (CROWDSEC_CONFIG_DIR): rules cannot be listed" });
    }
    if !v["code"].is_null() {
        return json!({ "configured": true, "code": v["code"] });
    }
    let words: Vec<String> = q.split_whitespace().map(str::to_lowercase).collect();
    let found: Vec<Value> = v["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| mode.is_empty() || r["mode"] == mode)
        .filter(|r| {
            let text = format!("{} {} {} {}", r["name"].as_str().unwrap_or(""), r["description"].as_str().unwrap_or(""), r["label"].as_str().unwrap_or(""), r["cves"]).to_lowercase();
            words.iter().all(|w| text.contains(w.as_str()))
        })
        .map(|r| json!({ "kind": r["kind"], "name": r["name"], "mode": r["mode"], "label": r["label"], "description": r["description"], "cves": r["cves"], "local": r["local"] }))
        .collect();
    let total = found.len();
    let rules: Vec<Value> = found.into_iter().take(usize::try_from(limit).unwrap_or(usize::MAX)).collect();
    json!({ "configured": true, "configs": v["configs"], "total": total, "rules": rules })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_narrowed() {
        let v = json!({ "configured": true, "configs": [{ "name": "crowdsecurity/appsec-default", "loaded": true }], "rules": [
            { "kind": "appsec", "name": "crowdsecurity/vpatch-env-access", "mode": "inband", "label": "Environment File - Exposure", "description": "Detect access to .env files", "cves": [] },
            { "kind": "appsec", "name": "crowdsecurity/vpatch-CVE-2025-55182", "mode": "inband", "label": "React - RCE", "description": "", "cves": ["CVE-2025-55182"] },
            { "kind": "scenario", "name": "crowdsecurity/http-probing", "mode": "scenario", "label": "HTTP Probing", "description": "", "cves": [] }
        ] });
        let r = rules_list(&v, "cve-2025", "", 100);
        assert_eq!((r["total"].as_u64(), r["rules"][0]["name"].as_str()), (Some(1), Some("crowdsecurity/vpatch-CVE-2025-55182")));
        assert_eq!(rules_list(&v, "", "scenario", 100)["total"], 1);
        assert_eq!(rules_list(&v, "", "", 2)["rules"].as_array().map(Vec::len), Some(2));
        assert_eq!(rules_list(&v, "", "", 2)["total"], 3);
        assert_eq!(rules_list(&json!({ "configured": false }), "", "", 2)["configured"], false);
        assert_eq!(rules_list(&json!({ "configured": true, "code": "unreadable" }), "", "", 2)["code"], "unreadable");
    }
}
