//! Running containers, to suggest a target when creating a site, the
//! ports Caddy's container publishes (ports relayed) and Caddy's own log
//! (certificates it fails to obtain). Read-only: GET /containers/json and
//! /containers/<caddy>/logs on the Docker API, through its socket
//! (<unix:///var/run/docker.sock>) or a socket proxy (<tcp://docker-proxy:2375>)
//! that only allows reading containers. Off when neither is reachable.

use crate::config::Endpoint;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const TIMEOUT: Duration = Duration::from_secs(3);
/// Largest answer read (a few hundred containers)
const MAX_BODY: u64 = 8 << 20;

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
    body_cut(answer, false)
}

/// The same; `cut`: an answer stopped at the size read gives what came
fn body_cut(answer: &[u8], cut: bool) -> Result<Vec<u8>, String> {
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
        let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") else {
            return if cut { Ok(out) } else { Err("réponse HTTP par morceaux incomplète".into()) };
        };
        let size_text = String::from_utf8_lossy(&rest[..line_end]);
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16).map_err(|_| "taille de morceau invalide")?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        let Some(chunk) = rest.get(..size) else {
            if cut {
                out.extend_from_slice(rest);
                return Ok(out);
            }
            return Err("réponse HTTP par morceaux incomplète".into());
        };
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

/// Body of a GET on the Docker API
async fn request(ep: &Endpoint, path: &str) -> Result<Vec<u8>, String> {
    let answer = raw(ep, path).await?;
    body_of(&answer)
}

/// The whole answer of a GET, at most `MAX_BODY` bytes
async fn raw(ep: &Endpoint, path: &str) -> Result<Vec<u8>, String> {
    let answer = tokio::time::timeout(TIMEOUT, async {
        match ep {
            Endpoint::Unix(p) => get(tokio::net::UnixStream::connect(p).await.map_err(|e| format!("socket {p} : {e}"))?, path).await,
            Endpoint::Tcp(a) => get(tokio::net::TcpStream::connect(a).await.map_err(|e| format!("{a} : {e}"))?, path).await,
        }
    })
    .await
    .map_err(|_| "Docker ne répond pas".to_string())??;
    Ok(answer)
}

/// Running containers; an error says why they could not be listed
pub async fn containers(ep: &Endpoint) -> Result<Vec<Container>, String> {
    parse(&request(ep, "/containers/json").await?)
}

/// A container by its name, else by its Compose service
pub fn find<'a>(list: &'a [Container], want: &str) -> Option<&'a Container> {
    list.iter().find(|c| c.name == want).or_else(|| list.iter().find(|c| c.service == want))
}

/// Output of a container (both streams) since a time, its last `tail` lines
/// at most (all without); true when it was cut at the size read (the latest lines missing)
pub async fn logs(ep: &Endpoint, container: &str, since: i64, tail: Option<u32>) -> Result<(String, bool), String> {
    // As Docker names them: a letter or digit first
    if !container.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric) || !container.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)) {
        return Err(format!("nom de conteneur invalide : {container}"));
    }
    let tail = tail.map_or_else(|| "all".to_string(), |n| n.to_string());
    let answer = raw(ep, &format!("/containers/{container}/logs?stdout=1&stderr=1&since={since}&tail={tail}")).await?;
    let cut = answer.len() as u64 >= MAX_BODY;
    let body = body_cut(&answer, cut)?;
    Ok((String::from_utf8_lossy(&demux(&body)).into_owned(), cut))
}

/// Docker's log stream: without a terminal, each piece comes after 8 bytes
/// (stream, 0, 0, 0, length); with one, the text as is
fn demux(body: &[u8]) -> Vec<u8> {
    let framed = body.len() >= 8 && body[0] <= 2 && body[1..4] == [0, 0, 0];
    if !framed {
        return body.to_vec();
    }
    let (mut out, mut rest) = (Vec::with_capacity(body.len()), body);
    while rest.len() >= 8 {
        let len = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]) as usize;
        let end = 8usize.saturating_add(len).min(rest.len());
        out.extend_from_slice(&rest[8..end]);
        rest = &rest[end..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;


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
        // Cut at the size read: what came, when asked
        let cut = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n[{}\r\n9\r\n,{";
        assert!(body_of(cut).is_err());
        assert_eq!(body_cut(cut, true).unwrap(), b"[{},{");
    }

    #[test]
    fn log_streams() {
        let mut framed = vec![2, 0, 0, 0, 0, 0, 0, 4];
        framed.extend_from_slice(b"ab\nc");
        framed.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 2]);
        framed.extend_from_slice(b"d\n");
        assert_eq!(demux(&framed), b"ab\ncd\n");
        assert_eq!(demux(b"{\"a\":1}\n"), b"{\"a\":1}\n");
        // Cut by the size read: what came is kept
        assert_eq!(demux(&[1, 0, 0, 0, 0, 0, 0, 9, b'x']), b"x");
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
