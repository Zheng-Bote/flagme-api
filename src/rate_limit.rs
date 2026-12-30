//! Rate Limit je IP und je Session (AD-47), nur im Speicher dieses Prozesses.
//!
//! Je Art gibt es eine feste Tabelle. Ein Schlüssel landet zufällig gestreut auf einem
//! Platz; treffen sich zwei, teilen sie ein Kontingent. So wächst der Speicher nie, egal
//! wie viele Adressen anfragen. Ein Neustart setzt alle Zähler zurück.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hash};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use axum::Extension;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::middleware::Next;
use axum::response::Response;

use crate::auth::{Denied, Failure};
use crate::request_id::RequestId;
use crate::{cookie, csrf};

/// Plätze je Art; bei 8 Byte je Platz 512 KiB.
const SLOTS: usize = 1 << 16;
const NANOS_PER_SECOND: u64 = 1_000_000_000;
/// Eine Antwort `FORBIDDEN` zählt je Session zehnfach, denn jede hinterlässt einen Eintrag
/// im Audit-Log: einmal als Anfrage und so oft zusätzlich.
const DENIED_EXTRA: u64 = 9;

/// Kontingente einer Art. Je Platz steht dort, wann er wieder ganz frei ist, in
/// Nanosekunden der Uhr von [`Limits`].
struct Quota {
    /// So lange dauert es, bis eine verbrauchte Anfrage wieder frei ist.
    interval: u64,
    /// So viel Vorgriff ist erlaubt: Anfragen auf einmal mal `interval`.
    burst: u64,
    hasher: RandomState,
    slots: Box<[u64]>,
}

impl Quota {
    fn new(interval: Duration, at_once: u64) -> Self {
        let interval = u64::try_from(interval.as_nanos()).unwrap_or(u64::MAX);
        Self {
            interval,
            burst: interval.saturating_mul(at_once),
            hasher: RandomState::new(),
            slots: vec![0; SLOTS].into(),
        }
    }

    fn slot(&mut self, key: &impl Hash) -> Option<&mut u64> {
        let hash = self.hasher.hash_one(key);
        let index = hash % u64::try_from(self.slots.len()).ok()?;
        self.slots.get_mut(usize::try_from(index).ok()?)
    }

    /// Nanosekunden, bis eine Anfrage erlaubt ist; 0 heißt sofort. Zählt nichts.
    fn wait(&mut self, now: u64, key: &impl Hash) -> u64 {
        let (interval, limit) = (self.interval, now.saturating_add(self.burst));
        let free = self.slot(key).map_or(0, |free| *free);
        free.max(now).saturating_add(interval).saturating_sub(limit)
    }

    /// Zählt so viele Anfragen, auch über das Kontingent hinaus.
    fn charge(&mut self, now: u64, key: &impl Hash, count: u64) {
        let more = self.interval.saturating_mul(count);
        if let Some(free) = self.slot(key) {
            *free = (*free).max(now).saturating_add(more);
        }
    }

    /// Nimmt gezählte Anfragen zurück; mehr als ganz frei wird ein Platz nie.
    fn give_back(&mut self, key: &impl Hash, count: u64) {
        let less = self.interval.saturating_mul(count);
        if let Some(free) = self.slot(key) {
            *free = free.saturating_sub(less);
        }
    }
}

struct Quotas {
    ip: Quota,
    session: Quota,
    /// Anmelden und Einrichten, je IP und zusätzlich zu `ip`.
    login: Quota,
}

struct Inner {
    clock: Box<dyn Fn() -> Duration + Send + Sync>,
    /// Zusammen gesperrt, damit eine Anfrage überall zählt oder nirgends.
    quotas: Mutex<Quotas>,
}

/// Zähler aller Kontingente; Kopien teilen sie.
#[derive(Clone)]
pub struct Limits(Arc<Inner>);

impl Default for Limits {
    fn default() -> Self {
        let start = Instant::now();
        Self::with_clock(move || start.elapsed())
    }
}

/// Was an einer Anfrage zählt.
struct Counted {
    client: Option<IpAddr>,
    session: Option<String>,
    signs_in: bool,
    /// So viele Anfragen zählen je Session schon vor der Antwort.
    session_cost: u64,
}

impl Limits {
    /// Mit eigener Uhr, damit Tests nicht warten müssen. Sie darf nie rückwärts gehen.
    pub fn with_clock(clock: impl Fn() -> Duration + Send + Sync + 'static) -> Self {
        Self(Arc::new(Inner {
            clock: Box::new(clock),
            quotas: Mutex::new(Quotas {
                ip: Quota::new(Duration::from_millis(100), 200),
                session: Quota::new(Duration::from_millis(200), 100),
                login: Quota::new(Duration::from_secs(2), 30),
            }),
        }))
    }

    fn now(&self) -> u64 {
        u64::try_from((self.0.clock)().as_nanos()).unwrap_or(u64::MAX)
    }

    fn quotas(&self) -> MutexGuard<'_, Quotas> {
        self.0.quotas.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Zählt die Anfrage in allen Kontingenten, die für sie gelten, oder nennt die Sekunden,
    /// bis alle sie erlauben. Eine abgewiesene zählt nirgends. Die IP zählt immer mit:
    /// Erfundene Session-Cookies umgehen ihr Limit nicht.
    fn admit(&self, request: &Counted) -> Result<(), u64> {
        let mut quotas = self.quotas();
        let now = self.now();
        let Quotas { ip, session, login } = &mut *quotas;
        let mut wait = ip.wait(now, &request.client);
        if request.signs_in {
            wait = wait.max(login.wait(now, &request.client));
        }
        if let Some(token) = &request.session {
            wait = wait.max(session.wait(now, token));
        }
        if wait > 0 {
            return Err(wait.div_ceil(NANOS_PER_SECOND));
        }
        ip.charge(now, &request.client, 1);
        if request.signs_in {
            login.charge(now, &request.client, 1);
        }
        if let Some(token) = &request.session {
            // Dafür genügt ein freier Platz, sonst gingen keine 100 Anfragen auf einmal.
            session.charge(now, token, request.session_cost);
        }
        Ok(())
    }

    /// Gleicht nach der Antwort aus, was vorher zu viel oder zu wenig gezählt wurde.
    fn settle(&self, request: &Counted, denied: bool) {
        let Some(token) = &request.session else {
            return;
        };
        let reserved = request.session_cost > 1;
        let mut quotas = self.quotas();
        if denied && !reserved {
            let now = self.now();
            quotas.session.charge(now, token, DENIED_EXTRA);
        } else if !denied && reserved {
            quotas.session.give_back(token, DENIED_EXTRA);
        }
    }
}

/// Die Adresse, die H2O zuletzt angehängt hat; was davor steht, kann der Client erfinden,
/// auch unlesbare Bytes. Ohne lesbare letzte Adresse `None`, und alle solchen Anfragen
/// teilen ein Kontingent.
fn client(headers: &HeaderMap) -> Option<IpAddr> {
    let last = headers.get_all("x-forwarded-for").iter().next_back()?;
    let last = last.as_bytes().rsplit(|byte| *byte == b',').next()?;
    let address: IpAddr = std::str::from_utf8(last).ok()?.trim().parse().ok()?;
    Some(match address.to_canonical() {
        // Ein Anschluss hat meist ein ganzes /64 und könnte sonst beliebig wechseln.
        IpAddr::V6(v6) => {
            let [a, b, c, d, ..] = v6.segments();
            Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0).into()
        }
        v4 => v4,
    })
}

/// Nur was die CSRF-Prüfung besteht: Sonst verbrauchte eine fremde Seite mit Bildern oder
/// Formularen das Kontingent ihrer Besucher.
fn signs_in(request: &Request) -> bool {
    let path = request.uri().path();
    ["/api/v1/login/", "/api/v1/setup/"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
        && !csrf::reads(request.method())
        && csrf::valid(request.headers())
}

/// Hier kann iam wegen einer fehlenden Berechtigung ablehnen. Solche Anfragen zählen je
/// Session sofort zehnfach und bekommen den Rest erst mit einer anderen Antwort zurück. So
/// helfen weder gleichzeitige noch abgebrochene Anfragen, mehr Ablehnungen auszulösen.
fn may_be_denied(path: &str) -> bool {
    ["/api/v1/accounts", "/api/v1/groups"].iter().any(|route| {
        path.strip_prefix(route)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// Weist ab, bevor ein Handler läuft, also vor jedem Aufruf an iam.
pub async fn check(
    State(limits): State<Limits>,
    Extension(id): Extension<RequestId>,
    request: Request,
    next: Next,
) -> Response {
    let counted = Counted {
        client: client(request.headers()),
        session: cookie::session_token(request.headers()).map(str::to_owned),
        signs_in: signs_in(&request),
        session_cost: if may_be_denied(request.uri().path()) {
            1 + DENIED_EXTRA
        } else {
            1
        },
    };
    if let Err(seconds) = limits.admit(&counted) {
        let mut response = Failure::RateLimited.respond(id);
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        return response;
    }
    // Endet die Anfrage ohne Antwort, bleibt gezählt, was vorher gezählt wurde.
    let response = next.run(request).await;
    limits.settle(&counted, response.extensions().get::<Denied>().is_some());
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreadable_bytes_from_the_client_do_not_hide_the_address() {
        let mut headers = HeaderMap::new();
        let value = HeaderValue::from_bytes(b"\xe9, 192.0.2.1").unwrap();
        headers.insert("x-forwarded-for", value);
        assert_eq!(client(&headers), Some("192.0.2.1".parse().unwrap()));
    }

    fn address(values: &[&str]) -> Option<String> {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(
                "x-forwarded-for",
                HeaderValue::from_bytes(value.as_bytes()).unwrap(),
            );
        }
        client(&headers).map(|ip| ip.to_string())
    }

    #[test]
    fn only_the_last_address_counts() {
        for (values, expected) in [
            (&["192.0.2.1"][..], Some("192.0.2.1")),
            (&["198.51.100.7, 192.0.2.1"], Some("192.0.2.1")),
            (&["198.51.100.7", "192.0.2.1"], Some("192.0.2.1")),
            (&["::ffff:192.0.2.1"], Some("192.0.2.1")),
            (&["2001:db8:1:2:3:4:5:6"], Some("2001:db8:1:2::")),
            (&["192.0.2.1, unknown"], None),
            (&["192.0.2.1,"], None),
            (&["192.0.2.1", "\u{e9}"], None),
            (&[""], None),
            (&[], None),
        ] {
            assert_eq!(address(values).as_deref(), expected, "{values:?}");
        }
    }

    #[test]
    fn a_quota_refills_steadily_and_names_the_wait() {
        let mut quota = Quota::new(Duration::from_secs(2), 3);
        let second = |s: u64| s * NANOS_PER_SECOND;
        for now in [0, second(100)] {
            // Ganz erholt ist es nie mehr als `at_once`.
            for _ in 0..3 {
                assert_eq!(quota.wait(now, &"a"), 0);
                quota.charge(now, &"a", 1);
            }
            assert_eq!(quota.wait(now, &"a"), second(2));
            assert_eq!(quota.wait(now + second(1), &"a"), second(1));
            assert_eq!(quota.wait(now + second(2), &"a"), 0);
        }
        quota.charge(second(100), &"a", 2);
        assert_eq!(quota.wait(second(100), &"a"), second(6));
        quota.give_back(&"a", 3);
        assert_eq!(quota.wait(second(100), &"a"), 0);
    }

    #[test]
    fn only_routes_that_need_a_permission_reserve() {
        for path in [
            "/api/v1/accounts",
            "/api/v1/accounts/x/setup-link",
            "/api/v1/groups",
        ] {
            assert!(may_be_denied(path), "{path}");
        }
        for path in ["/api/v1/me", "/api/v1/accountsx", "/api/v1/csrf"] {
            assert!(!may_be_denied(path), "{path}");
        }
    }

    #[test]
    fn many_keys_need_no_more_memory() {
        let mut quota = Quota::new(Duration::from_secs(1), 1);
        for key in 0..200_000_u32 {
            quota.charge(0, &key, 1);
        }
        assert_eq!(quota.slots.len(), SLOTS);
    }
}
