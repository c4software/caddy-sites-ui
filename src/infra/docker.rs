//! Running containers, to suggest a target when creating a site, and the
//! ports Caddy's container publishes (ports relayed). Read-only:
//! one GET /containers/json on the Docker API, through its socket
//! (<unix:///var/run/docker.sock>) or a socket proxy (<tcp://docker-proxy:2375>)
//! that only allows reading containers. Off when neither is reachable.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const TIMEOUT: Duration = Duration::from_secs(3);
/// Largest answer read (a few hundred containers)
const MAX_BODY: u64 = 8 << 20;

#[derive(Debug, Clone, PartialEq)]
pub enum Endpoint {
    Unix(String),
    Tcp(String),
}

/// `DOCKER_HOST` as Docker reads it; only unix:// and tcp:// (no TLS)
pub fn endpoint(host: &str) -> Option<Endpoint> {
    let h = host.trim();
    if let Some(p) = h.strip_prefix("unix://") {
        return (!p.is_empty()).then(|| Endpoint::Unix(p.to_string()));
    }
    if let Some(a) = h.strip_prefix("tcp://").or_else(|| h.strip_prefix("http://")) {
        let a = a.trim_end_matches('/');
        return (!a.is_empty() && !a.contains('/')).then(|| Endpoint::Tcp(a.to_string()));
    }
    None
}

#[derive(Deserialize)]
struct RawPort {
    #[serde(rename = "PrivatePort")]
    private: u16,
    #[serde(rename = "PublicPort", default)]
    public: Option<u16>,
    #[serde(rename = "Type", default)]
    kind: Option<String>,
}

// Docker writes null for an empty list or map: every one is optional

#[derive(Deserialize)]
struct RawNet {
    #[serde(rename = "Networks", default)]
    networks: Option<HashMap<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct Raw {
    #[serde(rename = "Names", default)]
    names: Option<Vec<String>>,
    #[serde(rename = "Image", default)]
    image: Option<String>,
    #[serde(rename = "State", default)]
    state: Option<String>,
    #[serde(rename = "Ports", default)]
    ports: Option<Vec<RawPort>>,
    #[serde(rename = "Labels", default)]
    labels: Option<HashMap<String, String>>,
    #[serde(rename = "NetworkSettings")]
    net: Option<RawNet>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Container {
    /// Container name: resolves on the networks it shares with Caddy
    pub name: String,
    /// Compose service and project, when started by Compose
    pub service: String,
    pub project: String,
    pub image: String,
    /// TCP ports it listens on (exposed or published), smallest first
    pub ports: Vec<u16>,
    /// Ports published on the host: (container port, udp)
    pub published: Vec<(u16, bool)>,
    pub networks: Vec<String>,
}

/// Containers from the answer of /containers/json, running ones, by name
pub fn parse(body: &[u8]) -> Result<Vec<Container>, String> {
    let raw: Vec<Raw> = serde_json::from_slice(body).map_err(|e| format!("réponse illisible : {e}"))?;
    let mut out: Vec<Container> = raw
        .into_iter()
        .filter(|r| r.state.as_deref().is_none_or(|s| s.is_empty() || s == "running"))
        .filter_map(|r| {
            let name = r.names.as_ref()?.first()?.trim_start_matches('/').to_string();
            let labels = r.labels.unwrap_or_default();
            let raw_ports = r.ports.unwrap_or_default();
            let mut published: Vec<(u16, bool)> = raw_ports.iter().filter(|p| p.public.is_some()).map(|p| (p.private, p.kind.as_deref() == Some("udp"))).collect();
            published.sort_unstable();
            published.dedup();
            let mut ports: Vec<u16> = raw_ports.iter().filter(|p| p.kind.as_deref().is_none_or(|k| k.is_empty() || k == "tcp")).map(|p| p.private).collect();
            ports.sort_unstable();
            ports.dedup();
            let mut networks: Vec<String> = r.net.and_then(|n| n.networks).map_or_default(|n| n.into_keys().collect());
            networks.sort();
            Some(Container {
                name,
                service: labels.get("com.docker.compose.service").cloned().unwrap_or_default(),
                project: labels.get("com.docker.compose.project").cloned().unwrap_or_default(),
                image: r.image.unwrap_or_default(),
                ports,
                published,
                networks,
            })
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Body of the answer, or the error. Asked in HTTP/1.0 with `Connection:
/// close`, but a proxy in front of Docker may still answer in chunks
fn body_of(answer: &[u8]) -> Result<Vec<u8>, String> {
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n").ok_or("réponse HTTP incomplète")?;
    let head = String::from_utf8_lossy(&answer[..end]).to_ascii_lowercase();
    let status = head.split_whitespace().nth(1).unwrap_or("");
    if status != "200" {
        return Err(format!("Docker a répondu {status}"));
    }
    let body = &answer[end + 4..];
    let chunked = head.lines().any(|l| l.split_once(':').is_some_and(|(k, v)| k.trim() == "transfer-encoding" && v.contains("chunked")));
    if !chunked {
        return Ok(body.to_vec());
    }
    let (mut out, mut rest) = (Vec::new(), body);
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n").ok_or("réponse HTTP par morceaux incomplète")?;
        let size_text = String::from_utf8_lossy(&rest[..line_end]);
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16).map_err(|_| "taille de morceau invalide")?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        let chunk = rest.get(..size).ok_or("réponse HTTP par morceaux incomplète")?;
        out.extend_from_slice(chunk);
        rest = rest.get(size + 2..).unwrap_or_default();
    }
}

async fn get<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, path: &str) -> Result<Vec<u8>, String> {
    let req = format!("GET {path} HTTP/1.0\r\nHost: docker\r\nUser-Agent: caddy-sites-ui\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    (&mut s).take(MAX_BODY).read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
    Ok(buf)
}

/// Running containers; an error says why they could not be listed
pub async fn containers(ep: &Endpoint) -> Result<Vec<Container>, String> {
    let path = "/containers/json";
    let answer = tokio::time::timeout(TIMEOUT, async {
        match ep {
            Endpoint::Unix(p) => get(tokio::net::UnixStream::connect(p).await.map_err(|e| format!("socket {p} : {e}"))?, path).await,
            Endpoint::Tcp(a) => get(tokio::net::TcpStream::connect(a).await.map_err(|e| format!("{a} : {e}"))?, path).await,
        }
    })
    .await
    .map_err(|_| "Docker ne répond pas".to_string())??;
    parse(&body_of(&answer)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints() {
        assert_eq!(endpoint("unix:///var/run/docker.sock"), Some(Endpoint::Unix("/var/run/docker.sock".into())));
        assert_eq!(endpoint("tcp://docker-proxy:2375"), Some(Endpoint::Tcp("docker-proxy:2375".into())));
        assert_eq!(endpoint("ssh://host"), None);
        assert_eq!(endpoint(""), None);
    }

    #[test]
    fn parses_containers() {
        let body = br#"[
          {"Names":["/wiki-app-1"],"Image":"wiki:2","State":"running","Ports":[{"PrivatePort":3000,"Type":"tcp"},{"PrivatePort":3000,"PublicPort":3000,"Type":"tcp"},{"PrivatePort":53,"Type":"udp"}],
           "Labels":{"com.docker.compose.service":"app","com.docker.compose.project":"wiki"},"NetworkSettings":{"Networks":{"web":{},"wiki_default":{}}}},
          {"Names":["/old"],"Image":"x","State":"exited","Ports":[]},
          {"Names":["/bare"],"Image":"y","State":"running","Ports":null,"Labels":null,"NetworkSettings":{"Networks":null}},
          {"Names":null,"Image":null,"State":"running"}
        ]"#;
        let c = parse(body).unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].name, "bare");
        assert_eq!(c[1].ports, vec![3000]);
        assert_eq!(c[1].published, vec![(3000, false)]);
        assert_eq!((c[1].service.as_str(), c[1].project.as_str()), ("app", "wiki"));
        assert_eq!(c[1].networks, vec!["web", "wiki_default"]);
    }

    #[test]
    fn answers() {
        assert_eq!(body_of(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n[]").unwrap(), b"[]".to_vec());
        assert!(body_of(b"HTTP/1.0 403 Forbidden\r\n\r\n").unwrap_err().contains("403"));
        assert!(body_of(b"garbage").is_err());
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n[{}\r\n2\r\n,{\r\n2\r\n}]\r\n0\r\n\r\n";
        assert_eq!(body_of(chunked).unwrap(), b"[{},{}]");
    }

    #[tokio::test]
    async fn over_tcp() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = s.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).starts_with("GET /containers/json HTTP/1.0"));
            s.write_all(b"HTTP/1.0 200 OK\r\n\r\n[{\"Names\":[\"/a\"],\"State\":\"running\"}]").await.unwrap();
        });
        let c = containers(&Endpoint::Tcp(addr)).await.unwrap();
        assert_eq!(c[0].name, "a");
    }
}
