//! Cookies für Session und CSRF-Token (AD-47). `__Host-` verlangt `Secure`, `Path=/` und
//! kein `Domain`.

use axum::http::{HeaderMap, HeaderValue, header};

const SESSION: &str = "__Host-flagme_session";
const CSRF: &str = "__Host-flagme_csrf";
/// 30 Tage; über das Ende entscheidet allein iam.
const MAX_AGE_SECONDS: u32 = 30 * 24 * 60 * 60;

/// Wert des Cookies; bei mehreren gleichnamigen gilt keines.
fn value<'a>(headers: &'a HeaderMap, wanted: &str) -> Option<&'a str> {
    let mut found = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(name, _)| *name == wanted)
        .map(|(_, token)| token);
    let token = found.next()?;
    found.next().is_none().then_some(token)
}

pub fn session_token(headers: &HeaderMap) -> Option<&str> {
    value(headers, SESSION)
}

pub fn csrf_token(headers: &HeaderMap) -> Option<&str> {
    value(headers, CSRF)
}

/// Einzige Stelle, die Cookies baut; so trägt jedes alle drei Merkmale.
fn build(name: &str, token: &str, max_age: Option<u32>) -> Option<HeaderValue> {
    let age = max_age.map_or_else(String::new, |seconds| format!(" Max-Age={seconds};"));
    let text = format!("{name}={token}; Path=/;{age} Secure; HttpOnly; SameSite=Strict");
    let mut value = HeaderValue::from_str(&text).ok()?;
    value.set_sensitive(true);
    Some(value)
}

pub fn set(token: &str) -> Option<HeaderValue> {
    build(SESSION, token, Some(MAX_AGE_SECONDS))
}

pub fn clear() -> Option<HeaderValue> {
    build(SESSION, "", Some(0))
}

/// Gilt, bis der Browser schließt; danach holt die Oberfläche ein neues.
pub fn set_csrf(token: &str) -> Option<HeaderValue> {
    build(CSRF, token, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(cookies: &[&'static str]) -> Option<String> {
        let mut headers = HeaderMap::new();
        for cookie in cookies {
            headers.append(header::COOKIE, HeaderValue::from_static(cookie));
        }
        session_token(&headers).map(str::to_owned)
    }

    #[test]
    fn finds_only_the_one_session_cookie() {
        assert_eq!(
            token(&["a=1; __Host-flagme_session=abc; b=2"]).as_deref(),
            Some("abc")
        );
        assert_eq!(token(&["flagme_session=abc", "x"]), None);
        assert_eq!(
            token(&["__Host-flagme_session=a", "__Host-flagme_session=b"]),
            None
        );
    }
}
