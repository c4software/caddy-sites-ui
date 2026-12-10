//! Errors of the API, as JSON `{ error, detail }`

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

/// Status, message for the page, technical detail
pub struct ApiError(pub StatusCode, pub String, pub String);

pub type ApiResult = Result<Json<Value>, ApiError>;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1, "detail": self.2 }))).into_response()
    }
}

pub fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into(), String::new())
}

pub fn internal(msg: &str, e: impl std::fmt::Display) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, msg.into(), e.to_string())
}

#[allow(clippy::unnecessary_wraps)] // the answer of a handler that succeeded, in the handlers' type
pub fn ok() -> ApiResult {
    Ok(Json(json!({ "ok": true })))
}

/// An error with no detail, as a response
pub fn refuse(status: StatusCode, msg: &str) -> Response {
    ApiError(status, msg.into(), String::new()).into_response()
}
