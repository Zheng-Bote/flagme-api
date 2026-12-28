//! Endpunkte, Cookie und Fehlerabbildung gegen einen iam-Ersatz.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use flagme_api::AppState;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use service_core::contracts::common::v1::{
    AnonymousPrincipal, Principal, UserPrincipal, principal::Kind,
};
use service_core::contracts::health::{DB, OVERALL};
use service_core::contracts::iam::v1::auth_service_server::{AuthService, AuthServiceServer};
use service_core::contracts::iam::v1::{
    FinishLoginRequest, FinishLoginResponse, FinishSetupRequest, FinishSetupResponse,
    LogoutRequest, LogoutResponse, ResolveSessionRequest, ResolveSessionResponse,
    StartLoginRequest, StartLoginResponse, StartSetupRequest, StartSetupResponse,
};
use service_core::health::{Serving, health_reporter, uds_channel};
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Code, Response, Status};
use tower::ServiceExt as _;

const USER: &str = "0198c0de-0000-7000-8000-000000000001";
const CEREMONY: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
const SESSION: &str = "sitzung-1";
const ANONYMOUS: &str = "anonym";

/// Kennt genau eine Session. `fail` lässt jeden Aufruf mit diesem Code scheitern.
#[derive(Clone, Default)]
struct FakeIam {
    fail: Option<Code>,
    calls: Arc<Mutex<Vec<String>>>,
}

impl FakeIam {
    fn failing(code: Code) -> Self {
        Self {
            fail: Some(code),
            ..Self::default()
        }
    }

    fn called(&self, what: String) -> Result<(), Status> {
        self.calls.lock().unwrap().push(what);
        self.fail
            .map_or(Ok(()), |code| Err(Status::new(code, "geheimer Grund")))
    }
}

#[tonic::async_trait]
impl AuthService for FakeIam {
    async fn start_setup(
        &self,
        r: tonic::Request<StartSetupRequest>,
    ) -> Result<Response<StartSetupResponse>, Status> {
        self.called(format!("start_setup {}", r.into_inner().link_token))?;
        Ok(Response::new(StartSetupResponse {
            ceremony_id: CEREMONY.into(),
            options_json: r#"{"challenge":"c1"}"#.into(),
        }))
    }
    async fn finish_setup(
        &self,
        r: tonic::Request<FinishSetupRequest>,
    ) -> Result<Response<FinishSetupResponse>, Status> {
        let r = r.into_inner();
        self.called(format!(
            "finish_setup {} {}",
            r.ceremony_id, r.response_json
        ))?;
        Ok(Response::new(FinishSetupResponse {
            session_token: SESSION.into(),
            principal: Some(Principal { kind: Some(user()) }),
        }))
    }
    async fn start_login(
        &self,
        _: tonic::Request<StartLoginRequest>,
    ) -> Result<Response<StartLoginResponse>, Status> {
        self.called("start_login".into())?;
        Ok(Response::new(StartLoginResponse {
            ceremony_id: CEREMONY.into(),
            options_json: r#"{"challenge":"c2"}"#.into(),
        }))
    }
    async fn finish_login(
        &self,
        r: tonic::Request<FinishLoginRequest>,
    ) -> Result<Response<FinishLoginResponse>, Status> {
        let r = r.into_inner();
        self.called(format!(
            "finish_login {} {}",
            r.ceremony_id, r.response_json
        ))?;
        Ok(Response::new(FinishLoginResponse {
            session_token: SESSION.into(),
            principal: Some(Principal { kind: Some(user()) }),
        }))
    }
    async fn resolve_session(
        &self,
        r: tonic::Request<ResolveSessionRequest>,
    ) -> Result<Response<ResolveSessionResponse>, Status> {
        let token = r.into_inner().session_token;
        self.called(format!("resolve_session {token}"))?;
        let kind = match token.as_str() {
            SESSION => user(),
            ANONYMOUS => Kind::Anonymous(AnonymousPrincipal::default()),
            _ => return Err(Status::unauthenticated("geheimer Grund")),
        };
        Ok(Response::new(ResolveSessionResponse {
            principal: Some(Principal { kind: Some(kind) }),
        }))
    }
    async fn logout(
        &self,
        r: tonic::Request<LogoutRequest>,
    ) -> Result<Response<LogoutResponse>, Status> {
        self.called(format!("logout {}", r.into_inner().session_token))?;
        Ok(Response::new(LogoutResponse {}))
    }
}

fn user() -> Kind {
    Kind::User(UserPrincipal {
        user_id: USER.into(),
        ..Default::default()
    })
}

struct Api {
    state: AppState,
    iam: FakeIam,
    _dir: tempfile::TempDir,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Reply {
    fn failed(&self, status: StatusCode, code: &str) {
        assert_eq!((self.status, &self.body["code"]), (status, &json!(code)));
        assert!(self.body["data"].is_null());
        assert!(!self.headers.contains_key(header::SET_COOKIE));
        assert!(!self.body.to_string().contains("geheimer Grund"));
    }
}

async fn api(iam: FakeIam) -> Api {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("iam.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let (reporter, health) = health_reporter();
    for name in [OVERALL, DB] {
        reporter.set_service_status(name, Serving::Serving).await;
    }
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(health)
            .add_service(AuthServiceServer::new(iam.clone()))
            .serve_with_incoming(UnixListenerStream::new(listener)),
    );
    Api {
        state: AppState {
            iam: uds_channel(path),
            webauthn: uds_channel(dir.path().join("webauthn.sock")),
        },
        iam,
        _dir: dir,
    }
}

impl Api {
    async fn send(&self, request: Request<Body>) -> Reply {
        let response = flagme_api::router(self.state.clone())
            .oneshot(request)
            .await
            .unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], status.as_u16());
        Reply {
            status,
            headers,
            body,
        }
    }

    async fn post(&self, path: &str, body: &Value) -> Reply {
        let request = Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()));
        self.send(request.unwrap()).await
    }

    async fn with_cookie(&self, method: &str, path: &str, cookie: &str) -> Reply {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, cookie)
            .body(Body::empty());
        self.send(request.unwrap()).await
    }

    fn calls(&self) -> Vec<String> {
        self.iam.calls.lock().unwrap().clone()
    }
}

fn finish_body() -> Value {
    json!({"ceremonyId": CEREMONY, "credential": {"rawId": "AQ"}})
}

#[tokio::test]
async fn setup_and_login_set_the_session_cookie() {
    for kind in ["setup", "login"] {
        let api = api(FakeIam::default()).await;
        let start = api
            .post(&format!("/api/v1/{kind}/start"), &json!({"token": "link"}))
            .await;
        assert_eq!(start.status, StatusCode::OK);
        assert_eq!(start.body["data"]["ceremonyId"], CEREMONY);
        assert!(start.body["data"]["options"]["challenge"].is_string());
        assert!(!start.headers.contains_key(header::SET_COOKIE));

        let finish = api
            .post(&format!("/api/v1/{kind}/finish"), &finish_body())
            .await;
        assert_eq!(finish.status, StatusCode::OK);
        assert_eq!(finish.body["data"], json!({"userId": USER}));
        assert!(!finish.body.to_string().contains(SESSION));
        assert_eq!(
            finish.headers[header::SET_COOKIE],
            "__Host-flagme_session=sitzung-1; Path=/; Max-Age=2592000; Secure; HttpOnly; SameSite=Strict"
        );
        assert_eq!(
            api.calls()[1],
            format!(r#"finish_{kind} {CEREMONY} {{"rawId":"AQ"}}"#)
        );
        // Nach dem Abschluss kann nichts mehr scheitern: kein weiterer Aufruf.
        assert_eq!(api.calls().len(), 2);
    }
}

#[tokio::test]
async fn rejections_have_one_answer_per_step() {
    let gone = api(FakeIam::failing(Code::NotFound)).await;
    gone.post("/api/v1/setup/start", &json!({"token": "x"}))
        .await
        .failed(StatusCode::GONE, "SETUP_LINK_INVALID");
    let rejected = api(FakeIam::failing(Code::InvalidArgument)).await;
    rejected
        .post("/api/v1/setup/finish", &finish_body())
        .await
        .failed(StatusCode::BAD_REQUEST, "SETUP_FAILED");
    rejected
        .post("/api/v1/login/finish", &finish_body())
        .await
        .failed(StatusCode::UNAUTHORIZED, "LOGIN_FAILED");
}

#[tokio::test]
async fn outages_are_503_everywhere() {
    for code in [Code::Unavailable, Code::Cancelled, Code::Unknown] {
        let api = api(FakeIam::failing(code)).await;
        for (path, body) in [
            ("/api/v1/setup/start", json!({"token": "x"})),
            ("/api/v1/setup/finish", finish_body()),
            ("/api/v1/login/start", json!({})),
            ("/api/v1/login/finish", finish_body()),
        ] {
            api.post(path, &body)
                .await
                .failed(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE");
        }
        let cookie = "__Host-flagme_session=sitzung-1";
        for (method, path) in [("GET", "/api/v1/me"), ("POST", "/api/v1/logout")] {
            api.with_cookie(method, path, cookie)
                .await
                .failed(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE");
        }
    }
}

#[tokio::test]
async fn unreadable_requests_never_reach_iam() {
    let api = api(FakeIam::default()).await;
    let large = json!({"token": "x".repeat(70_000)});
    for (path, body) in [
        ("/api/v1/setup/start", json!({})),
        ("/api/v1/setup/start", json!({"token": "x", "mehr": 1})),
        ("/api/v1/setup/start", large),
        (
            "/api/v1/setup/finish",
            json!({"ceremonyId": "x", "credential": {}}),
        ),
        (
            "/api/v1/login/finish",
            json!({"ceremonyId": CEREMONY, "credential": "x"}),
        ),
    ] {
        api.post(path, &body)
            .await
            .failed(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    }
    // Ohne JSON-Typ, wie ihn ein fremdes Formular senden könnte.
    let form = Request::post("/api/v1/login/finish")
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from(finish_body().to_string()));
    api.send(form.unwrap())
        .await
        .failed(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    assert!(api.calls().is_empty());
}

#[tokio::test]
async fn me_asks_iam_on_every_request() {
    let api = api(FakeIam::default()).await;
    for _ in 0..2 {
        let me = api
            .with_cookie("GET", "/api/v1/me", "__Host-flagme_session=sitzung-1")
            .await;
        assert_eq!(me.status, StatusCode::OK);
        assert_eq!(me.body["data"], json!({"userId": USER}));
    }
    assert_eq!(api.calls().len(), 2);
    for cookie in [
        "a=1",
        "__Host-flagme_session=falsch",
        "__Host-flagme_session=anonym",
        "__Host-flagme_session=",
    ] {
        api.with_cookie("GET", "/api/v1/me", cookie)
            .await
            .failed(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED");
    }
}

#[tokio::test]
async fn logout_ends_the_session_and_removes_the_cookie() {
    let api = api(FakeIam::default()).await;
    for cookie in ["__Host-flagme_session=sitzung-1", "a=1"] {
        let reply = api.with_cookie("POST", "/api/v1/logout", cookie).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(
            reply.headers[header::SET_COOKIE],
            "__Host-flagme_session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"
        );
    }
    assert_eq!(api.calls(), ["logout sitzung-1"]);
}

#[tokio::test]
async fn health_shows_a_missing_webauthn() {
    let api = api(FakeIam::default()).await;
    let request = Request::get("/health").body(Body::empty()).unwrap();
    let reply = api.send(request).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        reply.body["data"],
        json!({"api": "healthy", "iam": "healthy", "db": "healthy", "webauthn": "unhealthy"})
    );
}

#[tokio::test]
async fn defects_are_500() {
    let api = api(FakeIam::failing(Code::Internal)).await;
    api.post("/api/v1/login/start", &json!({}))
        .await
        .failed(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR");
}
