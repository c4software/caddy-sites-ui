//! Errors of the API, as JSON `{ error, detail }`, with `section` when the
//! refusal is about a part of a form

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use crate::domain::invalid::Section;
use serde_json::{json, Value};

/// Status, message for the page, technical detail, part of the form
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
    pub detail: String,
    pub section: Option<&'static str>,
    /// What the page acts on (`restoring`, `agent_outdated`…), with its data
    pub code: Option<&'static str>,
    pub data: Option<Value>,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>, detail: impl Into<String>) -> ApiError {
        ApiError { status, message: message.into(), detail: detail.into(), section: None, code: None, data: None }
    }

    /// The same, with a code the page acts on
    #[must_use]
    pub fn coded(mut self, code: &'static str, data: Option<Value>) -> ApiError {
        self.code = Some(code);
        self.data = data;
        self
    }
}

pub type ApiResult = Result<Json<Value>, ApiError>;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({ "error": self.message, "detail": self.detail });
        if let Some(s) = self.section {
            body["section"] = json!(s);
        }
        if let Some(c) = self.code {
            body["code"] = json!(c);
        }
        if let Some(d) = self.data {
            body["data"] = d;
        }
        (self.status, Json(body)).into_response()
    }
}

/// A form refused: 400, with the part of the form
impl From<crate::domain::invalid::Invalid> for ApiError {
    fn from(i: crate::domain::invalid::Invalid) -> ApiError {
        ApiError { section: i.section.map(Section::as_str), ..bad(i.message) }
    }
}

pub fn bad(msg: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, msg, String::new())
}

pub fn internal(msg: &str, e: impl std::fmt::Display) -> ApiError {
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, msg, e.to_string())
}

#[allow(clippy::unnecessary_wraps)] // the answer of a handler that succeeded, in the handlers' type
pub fn ok() -> ApiResult {
    Ok(Json(json!({ "ok": true })))
}

/// An error with no detail, as a response
pub fn refuse(status: StatusCode, msg: &str) -> Response {
    ApiError::new(status, msg, String::new()).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::invalid::Invalid;

    async fn body(e: ApiError) -> Value {
        let b = axum::body::to_bytes(e.into_response().into_body(), 1 << 16).await.unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    #[tokio::test]
    async fn section_only_when_known() {
        assert_eq!(body(bad("non")).await, json!({ "error": "non", "detail": "" }));
        assert_eq!(body(bad("non").coded("restoring", Some(json!({ "n": 1 })))).await, json!({ "error": "non", "detail": "", "code": "restoring", "data": { "n": 1 } }));
        assert_eq!(body(Invalid::access("accès inconnu : x").into()).await, json!({ "error": "accès inconnu : x", "detail": "", "section": "access" }));
    }
}
