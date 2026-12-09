//! /api/all/events: the live streams of every agent in one, for the page's
//! « all servers » view. Nothing is merged here: each agent's events are
//! sent on as they come, wrapped with the server's name, and the page keeps
//! one state per server. A request is `event: req`; the others keep their
//! name (hello, sites, stats, health…); `event: server` says when an agent's
//! stream opens or ends. Data: `{"server":"a","d":<the agent's data>}`.

use super::{Central, Server};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

/// A stream that says nothing for this long is opened again (keep-alive every 15 s)
const IDLE: Duration = Duration::from_secs(45);
/// Pause before opening again a stream that could not open or broke
const RETRY: Duration = Duration::from_secs(15);
/// Pause before opening again a stream the agent ended (it does on a lost event, or on restart):
/// its sites stay shown meanwhile, as with one server
const AGAIN: Duration = Duration::from_secs(2);
/// Largest event read from an agent (its `hello` holds the last requests and the sites)
const MAX_EVENT: usize = 16 << 20;
/// Largest of its other events (sites, statistics, a request)
const MAX_OTHER: usize = 2 << 20;
/// Bytes of events waiting for one page, all agents together: a slow page, or
/// an agent sending much, holds the agents back instead of the central's memory
const BUDGET: usize = 32 << 20;

/// An event, and the share of the budget it holds until the page takes it
type Item = (Event, Option<tokio::sync::OwnedSemaphorePermit>);

pub async fn events(State(c): State<Arc<Central>>, req: Request) -> Response {
    let user = req.extensions().get::<crate::http::protocol::User>().cloned();
    let who = user.as_ref().map(|u| crate::util::text::url_encode(&u.name));
    // Few events waiting for a slow page: an agent cannot fill the central's memory
    let (tx, rx) = mpsc::channel::<Item>(64);
    let budget = Arc::new(tokio::sync::Semaphore::new(BUDGET));
    for s in &c.servers {
        tokio::spawn(follow(c.clone(), s.clone(), who.clone(), tx.clone(), budget.clone()));
    }
    drop(tx);
    let open = super::Open::new(&c);
    let mut closing = c.closing.subscribe();
    let central = c.clone();
    let stop = async move {
        let session = async {
            match &user {
                Some(u) => central.auth.ended(u).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = closing.wait_for(|c| *c) => {}
            _ = session => {}
        }
    };
    let stream = futures_util::StreamExt::take_until(tokio_stream::wrappers::ReceiverStream::new(rx), Box::pin(stop));
    let stream = futures_util::StreamExt::map(stream, move |(e, _held)| {
        let _open = &open;
        Ok::<_, std::convert::Infallible>(e)
    });
    Sse::new(stream).keep_alive(KeepAlive::default()).into_response()
}

fn wrap(server: &str, name: &str, data: &str) -> Event {
    // The agent's data is JSON: put in as it is, not read again
    let server = serde_json::to_string(server).unwrap_or_default();
    Event::default().event(name).data(format!("{{\"server\":{server},\"d\":{data}}}"))
}

fn state(server: &str, online: bool, error: &str) -> Event {
    Event::default().event("server").data(json!({ "server": server, "d": { "online": online, "error": error } }).to_string())
}

/// One agent's stream, opened again when it ends, until the page goes away
async fn follow(c: Arc<Central>, s: Arc<Server>, who: Option<String>, tx: mpsc::Sender<Item>, budget: Arc<tokio::sync::Semaphore>) {
    let name = s.cfg.name.clone();
    loop {
        // Listened to before reading: a check that sees it back meanwhile is not missed
        let back = s.back.notified();
        tokio::pin!(back);
        back.as_mut().enable();
        let wait = match read(&c, &s, who.as_deref(), &tx, &budget).await {
            Ok(()) if tx.is_closed() => return,
            Ok(()) => AGAIN,
            Err(e) => {
                if tx.send((state(&name, false, &e), None)).await.is_err() {
                    return;
                }
                RETRY
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            // Seen back by its check: no need to wait for the pause
            _ = back => {}
            _ = tx.closed() => return,
        }
    }
}

/// Reads the agent's stream and sends its events on; Ok when it ended
async fn read(c: &Central, s: &Server, who: Option<&str>, tx: &mpsc::Sender<Item>, budget: &Arc<tokio::sync::Semaphore>) -> Result<(), String> {
    let name = &s.cfg.name;
    // Seen down at its last check: not waited for
    if let Some(why) = s.seen.read().ok().filter(|x| x.incompatible || (!x.online && !x.error.is_empty())).map(|x| x.error.clone()) {
        return Err(why);
    }
    let mut req = axum::http::Request::get(format!("{}/api/events", s.cfg.url)).header(header::AUTHORIZATION, format!("Bearer {}", s.cfg.token.0)).header(header::ACCEPT, "text/event-stream");
    if let Some(w) = who {
        req = req.header(crate::http::protocol::USER_HEADER, w);
    }
    let req = req.body(Body::empty()).map_err(|e| e.to_string())?;
    let res = match tokio::time::timeout(Duration::from_secs(30), c.client.request(req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => return Err("connexion impossible".into()),
        Err(_) => return Err("pas de réponse".into()),
    };
    if !res.status().is_success() {
        return Err(format!("réponse {}", res.status()));
    }
    if tx.send((state(name, true, ""), None)).await.is_err() {
        return Ok(());
    }
    let mut body = Body::new(res.into_body()).into_data_stream();
    let mut parser = Parser::default();
    let mut said_hello = false;
    loop {
        // The page gone: the agent's stream is closed at once, not at its next event
        let next = tokio::select! {
            n = tokio::time::timeout(IDLE, futures_util::StreamExt::next(&mut body)) => n,
            _ = tx.closed() => return Ok(()),
        };
        let chunk = match next {
            Ok(Some(Ok(b))) => b,
            Ok(Some(Err(_))) => return Err("flux interrompu".into()),
            Ok(None) => return Ok(()),
            Err(_) => return Err("agent muet".into()),
        };
        for (event, data) in parser.push(&chunk)? {
            let event = if event.is_empty() { "req".to_string() } else { event };
            // One hello per stream: the large one
            if !accepted(&event, &data) || (event == "hello" && std::mem::replace(&mut said_hello, true)) {
                eprintln!("central: event {} of {} dropped ({} bytes): not one the page takes", crate::util::text::loggable(&event), name, data.len());
                continue;
            }
            let held = tokio::select! {
                p = budget.clone().acquire_many_owned((event.len() + data.len()).clamp(1, BUDGET) as u32) => p.ok(),
                _ = tx.closed() => return Ok(()),
            };
            if tx.send((wrap(name, &event, &data), held)).await.is_err() {
                return Ok(());
            }
        }
    }
}

/// An agent's event passed on: one of the names an agent sends (never `server`,
/// the central's own), and one JSON value as data, so that an agent speaks for
/// itself only
fn accepted(event: &str, data: &str) -> bool {
    KNOWN.contains(&event) && (event == "hello" || data.len() <= MAX_OTHER) && serde_json::from_str::<serde::de::IgnoredAny>(data).is_ok()
}

/// The events an agent sends (`req`: a request, sent without a name)
const KNOWN: [&str; 6] = ["hello", "req", "sites", "stats", "health", "blocks"];

/// Server-Sent Events, read as they come in pieces
#[derive(Default)]
struct Parser {
    /// Bytes of a line not ended yet
    line: Vec<u8>,
    event: String,
    data: String,
    has_data: bool,
}

impl Parser {
    /// The events ended in this piece: (name, data)
    fn push(&mut self, chunk: &[u8]) -> Result<Vec<(String, String)>, String> {
        let mut out = Vec::new();
        for &b in chunk {
            if b != b'\n' {
                self.line.push(b);
                if self.line.len() + self.data.len() + self.event.len() > MAX_EVENT {
                    return Err("événement trop grand".into());
                }
                continue;
            }
            let line = String::from_utf8_lossy(&self.line).trim_end_matches('\r').to_string();
            self.line.clear();
            if line.is_empty() {
                if self.has_data {
                    out.push((std::mem::take(&mut self.event), std::mem::take(&mut self.data)));
                }
                self.event.clear();
                self.has_data = false;
                continue;
            }
            let (field, value) = line.split_once(':').map(|(f, v)| (f, v.strip_prefix(' ').unwrap_or(v))).unwrap_or((line.as_str(), ""));
            match field {
                "event" => self.event = value.to_string(),
                "data" => {
                    if self.has_data {
                        self.data.push('\n');
                    }
                    self.data.push_str(value);
                    self.has_data = true;
                }
                _ => {}
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::{accepted, Parser, MAX_OTHER};

    #[test]
    fn agent_speaks_for_itself() {
        assert!(accepted("sites", r#"{"sites":[]}"#) && accepted("req", "{}"));
        assert!(!accepted("server", r#"{"online":false}"#));
        assert!(!accepted("sites", r#"null,"server":"a","d":{"sites":[]}"#));
        assert!(!accepted("a\rb", "{}") && !accepted("sites", "") && !accepted(&"a".repeat(1000), "{}"));
        let big = format!("[{}0]", "0,".repeat(MAX_OTHER / 2));
        assert!(accepted("hello", &big) && !accepted("req", &big));
    }

    #[test]
    fn parse_in_pieces() {
        let mut p = Parser::default();
        assert!(p.push(b"event: hel").unwrap().is_empty());
        assert!(p.push(b"lo\ndata: {\"a\"").unwrap().is_empty());
        let out = p.push(b":1}\n\n: keep-alive\n\ndata: {\"ts\":2}\r\n\r\n").unwrap();
        assert_eq!(out, vec![("hello".to_string(), "{\"a\":1}".to_string()), (String::new(), "{\"ts\":2}".to_string())]);
        let out = p.push(b"data: [1,\ndata: 2]\n\n").unwrap();
        assert_eq!(out, vec![(String::new(), "[1,\n2]".to_string())]);
    }
}
