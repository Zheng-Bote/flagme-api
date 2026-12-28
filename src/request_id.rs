//! `X-Request-ID`: gültige UUID übernehmen, sonst neu vergeben (AD-29).

use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use uuid::Uuid;

const HEADER: HeaderName = HeaderName::from_static("x-request-id");
/// Länge der Schreibweise mit Bindestrichen, der einzigen im Vertrag.
const UUID_LEN: usize = 36;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestId(pub Uuid);

fn from_client(headers: &HeaderMap) -> Option<Uuid> {
    let mut values = headers.get_all(HEADER).iter();
    let value = values.next()?;
    if values.next().is_some() || value.len() != UUID_LEN {
        return None;
    }
    Uuid::try_parse_ascii(value.as_bytes()).ok()
}

pub async fn assign(mut request: Request, next: Next) -> Response {
    let id = from_client(request.headers()).unwrap_or_else(Uuid::now_v7);
    request.extensions_mut().insert(RequestId(id));
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(&id.to_string()) {
        response.headers_mut().insert(HEADER, value);
    }
    response
}
