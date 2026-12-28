//! Session-Cookie (AD-47). `__Host-` verlangt `Secure`, `Path=/` und kein `Domain`.

use axum::http::{HeaderMap, HeaderValue, header};

const NAME: &str = "__Host-flagme_session";
/// 30 Tage; über das Ende entscheidet allein iam.
const MAX_AGE_SECONDS: u32 = 30 * 24 * 60 * 60;

/// Token aus dem Cookie; bei mehreren gleichnamigen gilt keines.
pub fn session_token(headers: &HeaderMap) -> Option<&str> {
    let mut found = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(name, _)| *name == NAME)
        .map(|(_, token)| token);
    let token = found.next()?;
    found.next().is_none().then_some(token)
}

fn build(token: &str, max_age: u32) -> Option<HeaderValue> {
    let text =
        format!("{NAME}={token}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Strict");
    let mut value = HeaderValue::from_str(&text).ok()?;
    value.set_sensitive(true);
    Some(value)
}

pub fn set(token: &str) -> Option<HeaderValue> {
    build(token, MAX_AGE_SECONDS)
}

pub fn clear() -> Option<HeaderValue> {
    build("", 0)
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
