//! Schutz vor fremden Seiten (AD-47): Jede Anfrage außer GET und HEAD nennt ihr Token im
//! Cookie und noch einmal im Header.
//!
//! Eine fremde Seite kann das Token weder lesen (kein CORS, `HttpOnly`) noch das Cookie
//! setzen (`__Host-`). An die Session ist es nicht gebunden, damit der Schutz auch für die
//! Anmeldung gilt.

use std::hint::black_box;

use axum::Extension;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, Method, header};
use axum::middleware::Next;
use axum::response::Response;
use serde::Serialize;
use uuid::Uuid;

use crate::auth::{Failure, respond};
use crate::cookie;
use crate::request_id::RequestId;

const HEADER: HeaderName = HeaderName::from_static("x-csrf-token");
/// Zwei UUID der Version 4 in Hexziffern, zusammen 244 zufällige Bit.
const LENGTH: usize = 64;

#[derive(Serialize)]
struct Token<'a> {
    token: &'a str,
}

fn generate() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// Das Token aus dem Cookie, sofern es von hier stammen kann.
fn from_cookie(headers: &HeaderMap) -> Option<&str> {
    cookie::csrf_token(headers).filter(|token| {
        token.len() == LENGTH
            && token
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Die Dauer hängt nur von der Länge ab, und die ist kein Geheimnis.
fn same(a: &[u8], b: &[u8]) -> bool {
    let difference = a
        .iter()
        .zip(b)
        .fold(0, |all, (a, b)| black_box(all | (a ^ b)));
    a.len() == b.len() && difference == 0
}

/// Genau ein Header, gleich dem Cookie.
pub(crate) fn valid(headers: &HeaderMap) -> bool {
    let mut sent = headers.get_all(HEADER).iter();
    let (Some(sent), None, Some(expected)) = (sent.next(), sent.next(), from_cookie(headers))
    else {
        return false;
    };
    same(sent.as_bytes(), expected.as_bytes())
}

/// Diese Methoden ändern nichts und brauchen kein Token.
pub(crate) fn reads(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD)
}

/// Weist ab, bevor ein Handler läuft, also vor jedem Aufruf an iam.
pub async fn check(Extension(id): Extension<RequestId>, request: Request, next: Next) -> Response {
    if reads(request.method()) || valid(request.headers()) {
        next.run(request).await
    } else {
        Failure::CsrfTokenInvalid.respond(id)
    }
}

/// Ein gültiges Cookie bleibt, sonst entwerteten sich mehrere Tabs gegenseitig das Token.
pub async fn get_token(Extension(id): Extension<RequestId>, headers: HeaderMap) -> Response {
    let answer = |token: &str| {
        respond(
            id,
            "Token",
            "Jede ändernde Anfrage schickt dieses Token mit.",
            Ok(Token { token }),
        )
    };
    if let Some(token) = from_cookie(&headers) {
        return answer(token);
    }
    let token = generate();
    let Some(value) = cookie::set_csrf(&token) else {
        return Failure::Internal.respond(id);
    };
    let mut response = answer(&token);
    response.headers_mut().insert(header::SET_COOKIE, value);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_length_and_every_byte() {
        assert!(same(b"abc", b"abc"));
        for other in [&b"abd"[..], b"xbc", b"ab", b"abcd", b""] {
            assert!(!same(b"abc", other));
        }
    }

    #[test]
    fn tokens_are_well_formed_and_differ() {
        let (a, b) = (generate(), generate());
        assert_ne!(a, b);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("__Host-flagme_csrf={a}").parse().unwrap(),
        );
        assert_eq!(from_cookie(&headers), Some(a.as_str()));
    }
}
