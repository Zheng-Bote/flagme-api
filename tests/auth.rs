//! Endpunkte, Cookie und Fehlerabbildung gegen einen iam-Ersatz.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use flagme_api::AppState;
use flagme_api::audit::Wake;
use flagme_api::rate_limit::Limits;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use service_core::client::channel;
use service_core::contracts::common::v1::{
    AnonymousPrincipal, ErrorReason, Principal, UserPrincipal, principal::Kind,
};
use service_core::contracts::health::{DB, OVERALL};
use service_core::contracts::iam::v1::account_service_server::{
    AccountService, AccountServiceServer,
};
use service_core::contracts::iam::v1::auth_service_server::{AuthService, AuthServiceServer};
use service_core::contracts::iam::v1::{
    Account, CreateAccountRequest, CreateAccountResponse, CreateGroupRequest, CreateGroupResponse,
    CreateSetupLinkRequest, CreateSetupLinkResponse, FinishLoginRequest, FinishLoginResponse,
    FinishSetupRequest, FinishSetupResponse, FinishTotpSetupRequest, FinishTotpSetupResponse,
    Group, ListAccountsRequest, ListAccountsResponse, ListGroupsRequest, ListGroupsResponse,
    LoginWithTotpRequest, LoginWithTotpResponse, LogoutRequest, LogoutResponse,
    ResetFactorsRequest, ResetFactorsResponse, ResolveSessionRequest, ResolveSessionResponse,
    SetupLink, StartLoginRequest, StartLoginResponse, StartSetupRequest, StartSetupResponse,
    StartTotpSetupRequest, StartTotpSetupResponse, UpdateAccountRequest, UpdateAccountResponse,
};
use service_core::health::{Serving, health_reporter};
use service_core::rejection;
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Code, Response, Status};
use tower::ServiceExt as _;
use tracing_subscriber::layer::SubscriberExt as _;

const USER: &str = "0198c0de-0000-7000-8000-000000000001";
const CEREMONY: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
const SESSION: &str = "sitzung-1";
const ANONYMOUS: &str = "anonym";
const TOTP_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const ACCOUNTS: &str = "/api/v1/accounts";
const GROUPS: &str = "/api/v1/groups";
const COOKIE: &str = "__Host-flagme_session=sitzung-1";
const CSRF: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const CSRF_COOKIE: &str =
    "__Host-flagme_csrf=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Kennt genau eine Session. `fail` lässt jeden Aufruf mit diesem Code scheitern.
#[derive(Clone, Default)]
struct FakeIam {
    fail: Option<Code>,
    reason: Option<ErrorReason>,
    /// Nur der `AccountService` scheitert, so.
    accounts: Option<(Code, Option<ErrorReason>)>,
    /// Antwortet nie.
    hang: bool,
    calls: Arc<Mutex<Vec<String>>>,
}

impl FakeIam {
    fn failing(code: Code) -> Self {
        Self {
            fail: Some(code),
            ..Self::default()
        }
    }

    fn rejecting(code: Code, reason: ErrorReason) -> Self {
        Self {
            reason: Some(reason),
            ..Self::failing(code)
        }
    }

    async fn called(&self, what: String) -> Result<(), Status> {
        self.calls.lock().unwrap().push(what);
        if self.hang {
            std::future::pending::<()>().await;
        }
        match (self.fail, self.reason) {
            (Some(code), Some(reason)) => Err(rejection::status(code, reason, "geheimer Grund")),
            (Some(code), None) => Err(Status::new(code, "geheimer Grund")),
            _ => Ok(()),
        }
    }
}

#[tonic::async_trait]
impl AuthService for FakeIam {
    async fn start_setup(
        &self,
        r: tonic::Request<StartSetupRequest>,
    ) -> Result<Response<StartSetupResponse>, Status> {
        self.called(format!("start_setup {}", r.into_inner().link_token))
            .await?;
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
        ))
        .await?;
        Ok(Response::new(FinishSetupResponse {
            session_token: SESSION.into(),
            principal: Some(Principal { kind: Some(user()) }),
            has_totp: true,
        }))
    }
    async fn start_login(
        &self,
        _: tonic::Request<StartLoginRequest>,
    ) -> Result<Response<StartLoginResponse>, Status> {
        self.called("start_login".into()).await?;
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
        ))
        .await?;
        Ok(Response::new(FinishLoginResponse {
            session_token: SESSION.into(),
            principal: Some(Principal { kind: Some(user()) }),
            has_totp: true,
        }))
    }
    async fn resolve_session(
        &self,
        r: tonic::Request<ResolveSessionRequest>,
    ) -> Result<Response<ResolveSessionResponse>, Status> {
        let token = r.into_inner().session_token;
        self.called(format!("resolve_session {token}")).await?;
        let kind = match token.as_str() {
            SESSION => user(),
            ANONYMOUS => Kind::Anonymous(AnonymousPrincipal::default()),
            _ => {
                return Err(rejection::status(
                    Code::Unauthenticated,
                    ErrorReason::SessionInvalid,
                    "geheimer Grund",
                ));
            }
        };
        Ok(Response::new(ResolveSessionResponse {
            principal: Some(Principal { kind: Some(kind) }),
            has_totp: true,
        }))
    }
    async fn logout(
        &self,
        r: tonic::Request<LogoutRequest>,
    ) -> Result<Response<LogoutResponse>, Status> {
        self.called(format!("logout {}", r.into_inner().session_token))
            .await?;
        Ok(Response::new(LogoutResponse {}))
    }
    async fn start_totp_setup(
        &self,
        r: tonic::Request<StartTotpSetupRequest>,
    ) -> Result<Response<StartTotpSetupResponse>, Status> {
        self.called(format!("start_totp {}", r.into_inner().session_token))
            .await?;
        Ok(Response::new(StartTotpSetupResponse {
            secret: TOTP_SECRET.into(),
            qr_rows: vec!["10".into(), "01".into()],
        }))
    }
    async fn finish_totp_setup(
        &self,
        r: tonic::Request<FinishTotpSetupRequest>,
    ) -> Result<Response<FinishTotpSetupResponse>, Status> {
        let r = r.into_inner();
        self.called(format!("finish_totp {} {}", r.session_token, r.code))
            .await?;
        Ok(Response::new(FinishTotpSetupResponse {}))
    }
    async fn login_with_totp(
        &self,
        r: tonic::Request<LoginWithTotpRequest>,
    ) -> Result<Response<LoginWithTotpResponse>, Status> {
        let r = r.into_inner();
        self.called(format!("login_with_totp {} {}", r.user_name, r.code))
            .await?;
        Ok(Response::new(LoginWithTotpResponse {
            session_token: SESSION.into(),
            principal: Some(Principal { kind: Some(user()) }),
            has_totp: true,
        }))
    }
}

#[tonic::async_trait]
impl AccountService for FakeIam {
    async fn list_accounts(
        &self,
        r: tonic::Request<ListAccountsRequest>,
    ) -> Result<Response<ListAccountsResponse>, Status> {
        let r = r.into_inner();
        self.account_call(
            r.principal,
            format!("list_accounts {} {}", r.limit, r.offset),
        )
        .await?;
        Ok(Response::new(ListAccountsResponse {
            accounts: vec![eva()],
            total: 7,
        }))
    }
    async fn create_account(
        &self,
        r: tonic::Request<CreateAccountRequest>,
    ) -> Result<Response<CreateAccountResponse>, Status> {
        let mut r = r.into_inner();
        self.account_call(r.principal.take(), format!("create_account {r:?}"))
            .await?;
        Ok(Response::new(CreateAccountResponse {
            account: Some(eva()),
            setup_link: Some(link()),
        }))
    }
    async fn update_account(
        &self,
        r: tonic::Request<UpdateAccountRequest>,
    ) -> Result<Response<UpdateAccountResponse>, Status> {
        let mut r = r.into_inner();
        let groups = r.groups.take().map(|g| g.group_ids);
        let what = format!(
            "update_account {} {:?} {:?} {groups:?}",
            r.account_id, r.role, r.status
        );
        self.account_call(r.principal, what).await?;
        Ok(Response::new(UpdateAccountResponse {
            account: Some(eva()),
        }))
    }
    async fn create_setup_link(
        &self,
        r: tonic::Request<CreateSetupLinkRequest>,
    ) -> Result<Response<CreateSetupLinkResponse>, Status> {
        let r = r.into_inner();
        self.account_call(r.principal, format!("create_setup_link {}", r.account_id))
            .await?;
        Ok(Response::new(CreateSetupLinkResponse {
            setup_link: Some(link()),
        }))
    }
    /// Nur `USER` ist aktiv und bekommt einen Link.
    async fn reset_factors(
        &self,
        r: tonic::Request<ResetFactorsRequest>,
    ) -> Result<Response<ResetFactorsResponse>, Status> {
        let r = r.into_inner();
        self.account_call(r.principal, format!("reset_factors {}", r.account_id))
            .await?;
        Ok(Response::new(ResetFactorsResponse {
            account: Some(eva()),
            setup_link: (r.account_id == USER).then(link),
        }))
    }
    async fn list_groups(
        &self,
        r: tonic::Request<ListGroupsRequest>,
    ) -> Result<Response<ListGroupsResponse>, Status> {
        let r = r.into_inner();
        self.account_call(r.principal, format!("list_groups {} {}", r.limit, r.offset))
            .await?;
        Ok(Response::new(ListGroupsResponse {
            groups: vec![family()],
            total: 1,
        }))
    }
    async fn create_group(
        &self,
        r: tonic::Request<CreateGroupRequest>,
    ) -> Result<Response<CreateGroupResponse>, Status> {
        let r = r.into_inner();
        self.account_call(r.principal, format!("create_group {}", r.name))
            .await?;
        Ok(Response::new(CreateGroupResponse {
            group: Some(family()),
        }))
    }
}

impl FakeIam {
    async fn account_call(&self, principal: Option<Principal>, what: String) -> Result<(), Status> {
        // Der Principal kommt unverändert an, auch mit seinen Berechtigungen.
        assert_eq!(principal, Some(Principal { kind: Some(user()) }));
        self.called(what).await?;
        match self.accounts {
            Some((code, Some(reason))) => Err(rejection::status(code, reason, "geheimer Grund")),
            Some((code, None)) => Err(Status::new(code, "geheimer Grund")),
            None => Ok(()),
        }
    }
}

const GROUP: &str = "0198c0de-0000-7000-8000-000000000002";
const LINK: &str = "http://localhost:4200/setup#token=streng-geheim";

fn eva() -> Account {
    Account {
        id: USER.into(),
        user_name: "eva".into(),
        display_name: "Eva".into(),
        status: "active".into(),
        role: "admin".into(),
        group_ids: vec![GROUP.into()],
        has_passkey: true,
    }
}

fn eva_json() -> Value {
    json!({
        "id": USER, "userName": "eva", "displayName": "Eva", "status": "active",
        "role": "admin", "groupIds": [GROUP], "hasPasskey": true,
    })
}

fn link() -> SetupLink {
    SetupLink {
        url: LINK.into(),
        expires_at_micros: 1_798_549_200_123_456,
    }
}

fn link_json() -> Value {
    json!({"url": LINK, "expiresAt": "2026-12-29T13:00:00.123456Z"})
}

fn family() -> Group {
    Group {
        id: GROUP.into(),
        name: "Familie".into(),
    }
}

fn user() -> Kind {
    Kind::User(UserPrincipal {
        user_id: USER.into(),
        group_ids: vec![],
        permissions: vec!["user.read".into()],
    })
}

struct Api {
    state: AppState,
    iam: FakeIam,
    /// Millisekunden auf der Uhr des Rate Limits; sie steht, bis ein Test sie stellt.
    clock: Arc<AtomicU64>,
    _dir: tempfile::TempDir,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

/// Jedes Cookie der api trägt alle Merkmale, in jedem Test (AD-47).
fn assert_protected(cookie: &str) {
    assert!(cookie.starts_with("__Host-"), "{cookie}");
    let parts: Vec<&str> = cookie.split("; ").collect();
    for part in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/"] {
        assert!(parts.contains(&part), "{part} fehlt: {cookie}");
    }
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
            .add_service(AccountServiceServer::new(iam.clone()))
            .serve_with_incoming(UnixListenerStream::new(listener)),
    );
    let clock = Arc::new(AtomicU64::new(0));
    let shown = clock.clone();
    Api {
        state: AppState {
            iam: channel(path, "api"),
            webauthn: channel(dir.path().join("webauthn.sock"), "api"),
            audit: Wake::default(),
            limits: Limits::with_clock(move || Duration::from_millis(shown.load(Ordering::SeqCst))),
        },
        iam,
        clock,
        _dir: dir,
    }
}

impl Api {
    /// Mit gültigem CSRF-Token, wie es die Weboberfläche immer mitschickt.
    async fn send(&self, mut request: Request<Body>) -> Reply {
        let headers = request.headers_mut();
        headers.append(header::COOKIE, HeaderValue::from_static(CSRF_COOKIE));
        headers.append("x-csrf-token", HeaderValue::from_static(CSRF));
        self.send_as_is(request).await
    }

    async fn send_as_is(&self, request: Request<Body>) -> Reply {
        let response = flagme_api::router(self.state.clone())
            .oneshot(request)
            .await
            .unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], status.as_u16());
        assert_eq!(headers["x-request-id"], body["id"].as_str().unwrap());
        for cookie in headers.get_all(header::SET_COOKIE) {
            assert_protected(cookie.to_str().unwrap());
        }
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

    /// JSON mit gültiger Session.
    async fn send_json(&self, method: &str, path: &str, body: &Value) -> Reply {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, COOKIE)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()));
        self.send(request.unwrap()).await
    }

    /// Wurde der Abholer des Audit-Logs seit der letzten Frage geweckt?
    async fn woken(&self) -> bool {
        let called = self.state.audit.called();
        tokio::time::timeout(Duration::from_millis(50), called)
            .await
            .is_ok()
    }

    fn calls(&self) -> Vec<String> {
        self.iam.calls.lock().unwrap().clone()
    }
}

const TOTP_LOGIN: &str = "/api/v1/login/totp";
const TOTP_START: &str = "/api/v1/totp/start";
const TOTP_FINISH: &str = "/api/v1/totp/finish";

fn totp_login() -> Value {
    json!({"userName": "eva", "code": "123456"})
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
        assert_eq!(
            finish.body["data"],
            json!({"userId": USER, "permissions": ["user.read"], "hasTotp": true})
        );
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
    for (reason, grpc, path, body, status, code) in [
        (
            ErrorReason::SetupLinkInvalid,
            Code::NotFound,
            "/api/v1/setup/start",
            json!({"token": "x"}),
            StatusCode::GONE,
            "SETUP_LINK_INVALID",
        ),
        (
            ErrorReason::SetupRejected,
            Code::InvalidArgument,
            "/api/v1/setup/finish",
            finish_body(),
            StatusCode::BAD_REQUEST,
            "SETUP_FAILED",
        ),
        (
            ErrorReason::LoginRejected,
            Code::InvalidArgument,
            "/api/v1/login/finish",
            finish_body(),
            StatusCode::UNAUTHORIZED,
            "LOGIN_FAILED",
        ),
        (
            ErrorReason::LoginRejected,
            Code::InvalidArgument,
            TOTP_LOGIN,
            totp_login(),
            StatusCode::UNAUTHORIZED,
            "LOGIN_FAILED",
        ),
    ] {
        api(FakeIam::rejecting(grpc, reason))
            .await
            .post(path, &body)
            .await
            .failed(status, code);
    }
}

/// Der Statuscode allein ist kein fachlicher Grund, und ein unbekannter Grund ein Defekt.
#[tokio::test]
async fn only_known_reasons_are_rejections() {
    let unknown = FakeIam::rejecting(Code::NotFound, ErrorReason::Unspecified);
    api(unknown)
        .await
        .post("/api/v1/setup/start", &json!({"token": "x"}))
        .await
        .failed(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR");
    api(FakeIam::failing(Code::NotFound))
        .await
        .post("/api/v1/setup/start", &json!({"token": "x"}))
        .await
        .failed(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE");
}

#[tokio::test]
async fn a_silent_iam_ends_as_503_within_the_budget() {
    let api = api(FakeIam {
        hang: true,
        ..FakeIam::default()
    })
    .await;
    let started = Instant::now();
    api.post("/api/v1/login/start", &json!({}))
        .await
        .failed(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE");
    let ms = started.elapsed().as_millis();
    assert!((4_900..6_000).contains(&ms), "{ms}");
    assert_eq!(api.calls(), ["start_login"]);
}

#[tokio::test]
async fn outages_are_503_everywhere() {
    for code in [
        Code::Unavailable,
        Code::Cancelled,
        Code::Unknown,
        Code::DeadlineExceeded,
        Code::PermissionDenied,
    ] {
        let api = api(FakeIam::failing(code)).await;
        for (path, body) in [
            ("/api/v1/setup/start", json!({"token": "x"})),
            ("/api/v1/setup/finish", finish_body()),
            ("/api/v1/login/start", json!({})),
            ("/api/v1/login/finish", finish_body()),
            (TOTP_LOGIN, totp_login()),
        ] {
            api.post(path, &body)
                .await
                .failed(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE");
        }
        let cookie = "__Host-flagme_session=sitzung-1";
        for (method, path) in [
            ("GET", "/api/v1/me"),
            ("GET", ACCOUNTS),
            ("POST", "/api/v1/logout"),
        ] {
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
        (TOTP_LOGIN, json!({"userName": "eva"})),
        (TOTP_LOGIN, json!({"userName": "eva", "code": 123_456})),
        (TOTP_START, json!({"mehr": 1})),
        (TOTP_FINISH, json!({})),
    ] {
        api.post(path, &body)
            .await
            .failed(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    }
    // Ohne JSON-Typ, wie ihn ein fremdes Formular senden könnte.
    for (path, body) in [
        ("/api/v1/login/finish", finish_body()),
        (TOTP_LOGIN, totp_login()),
        (TOTP_START, json!({})),
        (TOTP_FINISH, json!({"code": "123456"})),
    ] {
        let form = Request::post(path)
            .header(header::COOKIE, COOKIE)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from(body.to_string()));
        api.send(form.unwrap())
            .await
            .failed(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    }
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
        assert_eq!(
            me.body["data"],
            json!({"userId": USER, "permissions": ["user.read"], "hasTotp": true})
        );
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
async fn a_totp_login_sets_the_session_cookie() {
    let api = api(FakeIam::default()).await;
    let login = api.post(TOTP_LOGIN, &totp_login()).await;
    assert_eq!(login.status, StatusCode::OK);
    assert_eq!(
        login.body["data"],
        json!({"userId": USER, "permissions": ["user.read"], "hasTotp": true})
    );
    assert!(!login.body.to_string().contains(SESSION));
    assert_eq!(
        login.headers[header::SET_COOKIE],
        "__Host-flagme_session=sitzung-1; Path=/; Max-Age=2592000; Secure; HttpOnly; SameSite=Strict"
    );
    assert_eq!(api.calls(), ["login_with_totp eva 123456"]);
    assert!(api.woken().await);
}

#[tokio::test]
async fn totp_setup_passes_the_session_to_iam() {
    let api = api(FakeIam::default()).await;
    let start = api.send_json("POST", TOTP_START, &json!({})).await;
    assert_eq!(start.status, StatusCode::OK);
    assert_eq!(
        start.body["data"],
        json!({"secret": TOTP_SECRET, "qrRows": ["10", "01"]})
    );
    // Noch ist nichts geändert.
    assert!(!api.woken().await);
    let finish = api
        .send_json("POST", TOTP_FINISH, &json!({"code": "123456"}))
        .await;
    assert_eq!(
        (finish.status, &finish.body["code"]),
        (StatusCode::OK, &json!("OK"))
    );
    assert!(finish.body["data"].is_null());
    assert!(api.woken().await);
    assert_eq!(
        api.calls(),
        ["start_totp sitzung-1", "finish_totp sitzung-1 123456"]
    );

    // Ohne Cookie fragt die api iam gar nicht erst.
    for (path, body) in [(TOTP_START, json!({})), (TOTP_FINISH, json!({"code": "1"}))] {
        api.post(path, &body)
            .await
            .failed(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED");
    }
    assert_eq!(api.calls().len(), 2);
}

#[tokio::test]
async fn refused_totp_setups_name_their_reason() {
    for (reason, grpc, status, code) in [
        (
            ErrorReason::TotpCodeInvalid,
            Code::InvalidArgument,
            StatusCode::BAD_REQUEST,
            "TOTP_CODE_INVALID",
        ),
        (
            ErrorReason::LoginTooOld,
            Code::FailedPrecondition,
            StatusCode::FORBIDDEN,
            "LOGIN_TOO_OLD",
        ),
        (
            ErrorReason::ChangeNotAllowed,
            Code::FailedPrecondition,
            StatusCode::CONFLICT,
            "CHANGE_NOT_ALLOWED",
        ),
        (
            ErrorReason::SessionInvalid,
            Code::Unauthenticated,
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
        ),
    ] {
        let api = api(FakeIam::rejecting(grpc, reason)).await;
        for (path, body) in [(TOTP_START, json!({})), (TOTP_FINISH, json!({"code": "1"}))] {
            api.send_json("POST", path, &body)
                .await
                .failed(status, code);
        }
        assert!(!api.woken().await);
    }
}

#[tokio::test]
async fn accounts_are_a_page_with_its_position() {
    let api = api(FakeIam::default()).await;
    for (query, limit, offset) in [
        ("", 50, 0),
        ("?limit=1", 1, 0),
        ("?offset=4294967295&limit=100", 100, u32::MAX),
    ] {
        let reply = api
            .with_cookie("GET", &format!("{ACCOUNTS}{query}"), COOKIE)
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.body["data"], json!([eva_json()]));
        let meta = &reply.body["meta"];
        assert_eq!(
            [&meta["count"], &meta["limit"], &meta["offset"]],
            [&json!(7), &json!(limit), &json!(offset)]
        );
        let called = format!("list_accounts {limit} {offset}");
        assert_eq!(api.calls().last(), Some(&called));
    }
    assert!(!api.woken().await);
    // Andere Antworten haben keine Seite.
    let me = api.with_cookie("GET", "/api/v1/me", COOKIE).await;
    assert_eq!(me.body["meta"].as_object().unwrap().len(), 2);
}

#[tokio::test]
async fn unreadable_pages_never_reach_iam() {
    let api = api(FakeIam::default()).await;
    for query in [
        "limit=0",
        "limit=101",
        "limit=-1",
        "limit=x",
        "limit=",
        "offset=-1",
        "offset=4294967296",
        "limit=1&limit=2",
        "seite=1",
    ] {
        api.with_cookie("GET", &format!("{ACCOUNTS}?{query}"), COOKIE)
            .await
            .failed(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    }
    assert!(api.calls().iter().all(|c| c.starts_with("resolve_session")));
}

#[tokio::test]
async fn accounts_need_a_session() {
    let api = api(FakeIam::default()).await;
    for cookie in [
        "a=1",
        "__Host-flagme_session=falsch",
        "__Host-flagme_session=anonym",
    ] {
        api.with_cookie("GET", ACCOUNTS, cookie)
            .await
            .failed(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED");
    }
    assert!(api.calls().iter().all(|c| c.starts_with("resolve_session")));
    assert!(!api.woken().await);
}

/// Dem Konto fehlt die Berechtigung: 403. Die api darf iam nicht aufrufen: weiter 503.
#[tokio::test]
async fn only_a_missing_permission_is_403_and_wakes_the_audit_log() {
    let failing = |code, reason| {
        api(FakeIam {
            accounts: Some((code, reason)),
            ..FakeIam::default()
        })
    };
    let missing = Some(ErrorReason::PermissionMissing);
    let denied = failing(Code::PermissionDenied, missing).await;
    denied
        .with_cookie("GET", ACCOUNTS, COOKIE)
        .await
        .failed(StatusCode::FORBIDDEN, "FORBIDDEN");
    assert!(denied.woken().await);

    for (code, status, name) in [
        (
            Code::PermissionDenied,
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
        ),
        (
            Code::Unavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
        ),
        (
            Code::Internal,
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
        ),
    ] {
        let api = failing(code, None).await;
        api.with_cookie("GET", ACCOUNTS, COOKIE)
            .await
            .failed(status, name);
        assert!(!api.woken().await, "{code:?}");
    }
}

/// Jede Änderung an Konten und Gruppen mit einer gültigen Anfrage.
fn changes() -> [(&'static str, String, Value); 5] {
    [
        (
            "POST",
            ACCOUNTS.into(),
            json!({"userName": "eva", "displayName": "Eva", "role": "editor", "groupIds": [GROUP]}),
        ),
        (
            "PATCH",
            format!("{ACCOUNTS}/{USER}"),
            json!({"role": "viewer", "status": "locked", "groupIds": []}),
        ),
        ("POST", format!("{ACCOUNTS}/{USER}/setup-link"), json!({})),
        (
            "POST",
            format!("{ACCOUNTS}/{USER}/reset-factors"),
            json!({}),
        ),
        ("POST", GROUPS.into(), json!({"name": "Familie"})),
    ]
}

#[tokio::test]
async fn changes_reach_iam_and_wake_the_audit_log() {
    let answers = [
        (
            StatusCode::CREATED,
            json!({"account": eva_json(), "setupLink": link_json()}),
            format!(
                "create_account {:?}",
                CreateAccountRequest {
                    principal: None,
                    user_name: "eva".into(),
                    display_name: "Eva".into(),
                    role: "editor".into(),
                    group_ids: vec![GROUP.into()],
                }
            ),
        ),
        (
            StatusCode::OK,
            eva_json(),
            format!(r#"update_account {USER} Some("viewer") Some("locked") Some([])"#),
        ),
        (
            StatusCode::CREATED,
            link_json(),
            format!("create_setup_link {USER}"),
        ),
        (
            StatusCode::OK,
            json!({"account": eva_json(), "setupLink": link_json()}),
            format!("reset_factors {USER}"),
        ),
        (
            StatusCode::CREATED,
            json!({"id": GROUP, "name": "Familie"}),
            "create_group Familie".into(),
        ),
    ];
    let api = api(FakeIam::default()).await;
    for ((method, path, body), (status, data, call)) in changes().into_iter().zip(answers) {
        let reply = api.send_json(method, &path, &body).await;
        assert_eq!((reply.status, &reply.body["code"]), (status, &json!("OK")));
        assert_eq!(reply.body["data"], data, "{path}");
        assert_eq!(api.calls().last(), Some(&call));
        assert!(api.woken().await, "{path}");
    }
}

/// Ein Konto, das nicht aktiv ist: Der Schlüssel fehlt, statt leer zu sein.
#[tokio::test]
async fn a_reset_without_a_link_names_none() {
    let api = api(FakeIam::default()).await;
    let path = format!("{ACCOUNTS}/{GROUP}/reset-factors");
    let reply = api.send_json("POST", &path, &json!({})).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["data"], json!({"account": eva_json()}));
    assert!(api.woken().await);
}

#[tokio::test]
async fn an_update_names_only_what_changes() {
    let api = api(FakeIam::default()).await;
    let path = format!("{ACCOUNTS}/{USER}");
    for (body, sent) in [
        (
            json!({"role": "admin"}),
            r#"Some("admin") None None"#.to_owned(),
        ),
        (
            json!({"status": "active"}),
            r#"None Some("active") None"#.to_owned(),
        ),
        (
            json!({"groupIds": [GROUP]}),
            format!(r#"None None Some(["{GROUP}"])"#),
        ),
    ] {
        api.send_json("PATCH", &path, &body).await;
        let call = format!("update_account {USER} {sent}");
        assert_eq!(api.calls().last(), Some(&call));
    }
}

#[tokio::test]
async fn groups_are_a_page_with_its_position() {
    let api = api(FakeIam::default()).await;
    let reply = api
        .with_cookie("GET", &format!("{GROUPS}?limit=2&offset=1"), COOKIE)
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.body["data"],
        json!([{"id": GROUP, "name": "Familie"}])
    );
    let meta = &reply.body["meta"];
    assert_eq!(
        [&meta["count"], &meta["limit"], &meta["offset"]],
        [&json!(1), &json!(2), &json!(1)]
    );
    assert_eq!(api.calls().last(), Some(&"list_groups 2 1".to_owned()));
    api.with_cookie("GET", &format!("{GROUPS}?limit=0"), COOKIE)
        .await
        .failed(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    assert!(!api.woken().await);
}

#[tokio::test]
async fn unreadable_changes_never_reach_iam() {
    let api = api(FakeIam::default()).await;
    let account = format!("{ACCOUNTS}/{USER}");
    let link = format!("{account}/setup-link");
    let reset = format!("{account}/reset-factors");
    for (method, path, body) in [
        ("POST", ACCOUNTS, json!({})),
        (
            "POST",
            ACCOUNTS,
            json!({"userName": "e", "displayName": "E", "role": "viewer", "groupIds": ["x"]}),
        ),
        (
            "POST",
            ACCOUNTS,
            json!({"userName": "e", "displayName": "E", "role": "viewer", "groupIds": [],
                   "status": "locked"}),
        ),
        // Der Benutzername ist fest, und `null` ist keine Angabe.
        ("PATCH", &account, json!({"userName": "neu"})),
        ("PATCH", &account, json!({"role": null, "status": "locked"})),
        ("PATCH", &account, json!({"groupIds": null})),
        ("POST", &link, json!({"mehr": 1})),
        ("POST", &reset, json!({"mehr": 1})),
        ("POST", GROUPS, json!({"name": 1})),
    ] {
        api.send_json(method, path, &body)
            .await
            .failed(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    }
    // Eine ID, die keine ist, sieht aus wie ein unbekanntes Konto.
    for (method, path) in [
        ("PATCH", "x"),
        ("POST", "x/setup-link"),
        ("POST", "x/reset-factors"),
    ] {
        api.send_json(method, &format!("{ACCOUNTS}/{path}"), &json!({}))
            .await
            .failed(StatusCode::NOT_FOUND, "NOT_FOUND");
    }
    // Ohne JSON-Typ, wie ihn ein fremdes Formular senden könnte.
    for (method, path, body) in changes() {
        let form = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, COOKIE)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from(body.to_string()));
        api.send(form.unwrap())
            .await
            .failed(StatusCode::BAD_REQUEST, "INVALID_REQUEST");
    }
    assert!(api.calls().iter().all(|c| c.starts_with("resolve_session")));
    assert!(!api.woken().await);
}

#[tokio::test]
async fn changes_need_a_session() {
    let api = api(FakeIam::default()).await;
    for (method, path, body) in changes() {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()));
        api.send(request.unwrap())
            .await
            .failed(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED");
    }
    assert!(api.calls().is_empty());
}

#[tokio::test]
async fn rejected_changes_name_their_code() {
    for (code, reason, status, name, wakes) in [
        (
            Code::PermissionDenied,
            Some(ErrorReason::PermissionMissing),
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            true,
        ),
        (
            Code::Unauthenticated,
            Some(ErrorReason::SessionInvalid),
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            false,
        ),
        (
            Code::InvalidArgument,
            Some(ErrorReason::InputInvalid),
            StatusCode::BAD_REQUEST,
            "INVALID_REQUEST",
            false,
        ),
        (
            Code::NotFound,
            Some(ErrorReason::AccountNotFound),
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            false,
        ),
        (
            Code::AlreadyExists,
            Some(ErrorReason::UserNameTaken),
            StatusCode::CONFLICT,
            "USER_NAME_TAKEN",
            false,
        ),
        (
            Code::AlreadyExists,
            Some(ErrorReason::GroupNameTaken),
            StatusCode::CONFLICT,
            "GROUP_NAME_TAKEN",
            false,
        ),
        (
            Code::FailedPrecondition,
            Some(ErrorReason::ChangeNotAllowed),
            StatusCode::CONFLICT,
            "CHANGE_NOT_ALLOWED",
            false,
        ),
        (
            Code::Unavailable,
            None,
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            false,
        ),
    ] {
        let api = api(FakeIam {
            accounts: Some((code, reason)),
            ..FakeIam::default()
        })
        .await;
        for (method, path, body) in changes() {
            api.send_json(method, &path, &body)
                .await
                .failed(status, name);
            assert_eq!(api.woken().await, wakes, "{name}");
        }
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
async fn only_changes_in_iam_wake_the_audit_log() {
    let ok = api(FakeIam::default()).await;
    for path in ["/api/v1/setup/finish", "/api/v1/login/finish"] {
        ok.post(path, &finish_body()).await;
        assert!(ok.woken().await, "{path}");
    }
    ok.with_cookie("POST", "/api/v1/logout", COOKIE).await;
    assert!(ok.woken().await);

    ok.post("/api/v1/login/start", &json!({})).await;
    ok.with_cookie("GET", "/api/v1/me", COOKIE).await;
    ok.with_cookie("POST", "/api/v1/logout", "a=1").await;
    assert!(!ok.woken().await);

    let failing = api(FakeIam::failing(Code::Unavailable)).await;
    failing.post("/api/v1/login/finish", &finish_body()).await;
    failing.with_cookie("POST", "/api/v1/logout", COOKIE).await;
    assert!(!failing.woken().await);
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

/// Die Anfrage beginnt, ihr Inhalt kommt aber nie an.
#[tokio::test]
async fn a_body_that_never_ends_is_503_within_the_budget() {
    let api = api(FakeIam::default()).await;
    let body = tokio_stream::pending::<Result<Vec<u8>, std::convert::Infallible>>();
    let request = Request::post("/api/v1/login/finish")
        .header(header::CONTENT_TYPE, "application/json")
        .header("X-Request-ID", CEREMONY)
        .body(Body::from_stream(body));
    let sent = api.send(request.unwrap());
    let reply = tokio::time::timeout(Duration::from_secs(7), sent)
        .await
        .expect("kein Zeitlimit");
    reply.failed(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_UNAVAILABLE");
    assert_eq!(reply.headers["x-request-id"], CEREMONY);
    assert_eq!(reply.body["id"], CEREMONY);
    assert!(api.calls().is_empty());
}

/// Request-ID und Felder jedes Eintrags „Anfrage“ des aktuellen Threads.
#[derive(Clone, Default)]
struct Entries(Arc<Mutex<Vec<(String, Fields)>>>);

#[derive(Debug, Default)]
struct Fields(BTreeMap<String, String>);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().into(), format!("{value:?}"));
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Entries {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        if fields.0.get("message").is_some_and(|m| m == "Anfrage") {
            let id = service_core::context::request_id().map(|id| id.to_string());
            self.0
                .lock()
                .unwrap()
                .push((id.unwrap_or_default(), fields));
        }
    }
}

#[tokio::test]
async fn a_dropped_request_is_logged_without_a_status() {
    let entries = Entries::default();
    // Gibt es nur einen Empfänger, fragt tracing den Thread, der eine Meldung zuerst
    // auslöst. Das kann ein anderer Test sein, und sie bliebe überall abgeschaltet.
    let _second = tracing::Dispatch::new(tracing_subscriber::registry());
    let _guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(entries.clone()));
    let request = |method: &str, path: &str| {
        Request::builder()
            .method(method)
            .uri(path)
            .header("X-Request-ID", CEREMONY)
            .body(Body::empty())
            .unwrap()
    };

    let hanging = api(FakeIam {
        hang: true,
        ..FakeIam::default()
    })
    .await;
    let sent = hanging.send(request("POST", "/api/v1/login/start"));
    // Der Client trennt die Verbindung, während iam noch arbeitet.
    assert!(
        tokio::time::timeout(Duration::from_millis(300), sent)
            .await
            .is_err()
    );
    assert_eq!(hanging.calls(), ["start_login"]);

    let api = api(FakeIam::default()).await;
    api.send(request("POST", "/api/v1/login/start")).await;
    api.send(request("GEHEIM", "/api/v1/me")).await;
    api.send(request("GET", "/geheim")).await;

    let entries = entries.0.lock().unwrap();
    assert_eq!(entries.len(), 3, "{entries:?}");
    assert!(entries.iter().all(|(id, _)| id == CEREMONY));
    assert_eq!(entries[0].1.0["method"], "\"POST\"");
    assert_eq!(entries[0].1.0["route"], "\"/api/v1/login/start\"");
    assert!(!entries[0].1.0.contains_key("status"));
    assert_eq!(entries[1].1.0["status"], "200");
    assert_eq!(entries[2].1.0["method"], "\"andere\"");
    assert!(!format!("{entries:?}").to_lowercase().contains("geheim"));
}

/// Alle Routen, die etwas ändern oder iam dazu auffordern, mit gültigem Inhalt.
fn changing_routes() -> Vec<(&'static str, String, Value)> {
    let mut routes: Vec<(&'static str, String, Value)> = [
        ("/api/v1/setup/start", json!({"token": "x"})),
        ("/api/v1/setup/finish", finish_body()),
        ("/api/v1/login/start", json!({})),
        ("/api/v1/login/finish", finish_body()),
        (TOTP_LOGIN, totp_login()),
        ("/api/v1/logout", json!({})),
        (TOTP_START, json!({})),
        (TOTP_FINISH, json!({"code": "123456"})),
    ]
    .map(|(path, body)| ("POST", path.to_owned(), body))
    .into();
    routes.extend(changes());
    routes
}

/// Mit gültiger Session und genau diesen weiteren Kopfzeilen.
fn plain(method: &str, path: &str, body: &Value, headers: &[(&str, &str)]) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, COOKIE)
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(Body::from(body.to_string())).unwrap()
}

fn from(address: &str) -> Request<Body> {
    Request::get("/api/v1/csrf")
        .header("X-Forwarded-For", address)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn every_change_needs_the_csrf_token() {
    let api = api(FakeIam::default()).await;
    let other = CSRF.replace('0', "1");
    let (upper, short) = (CSRF.to_uppercase(), &CSRF[..63]);
    let short_cookie = format!("__Host-flagme_csrf={short}");
    let upper_cookie = format!("__Host-flagme_csrf={upper}");
    let (cookie, sent) = (("Cookie", CSRF_COOKIE), ("X-CSRF-Token", CSRF));
    for (method, path, body) in changing_routes() {
        for headers in [
            &[][..],
            &[cookie],
            &[sent],
            &[cookie, ("X-CSRF-Token", other.as_str())],
            &[cookie, ("X-CSRF-Token", "")],
            &[cookie, sent, sent],
            &[cookie, cookie, sent],
            // Beide gleich, aber nicht von der api.
            &[("Cookie", "__Host-flagme_csrf="), ("X-CSRF-Token", "")],
            &[("Cookie", short_cookie.as_str()), ("X-CSRF-Token", short)],
            &[("Cookie", upper_cookie.as_str()), ("X-CSRF-Token", &upper)],
        ] {
            // Hier zählt nur das Token, nicht die Zahl der Anfragen.
            api.wait(60_000);
            api.send_as_is(plain(method, &path, &body, headers))
                .await
                .failed(StatusCode::FORBIDDEN, "CSRF_TOKEN_INVALID");
        }
    }
    assert!(api.calls().is_empty());
    assert!(!api.woken().await);

    for (method, path, body) in changing_routes() {
        let calls = api.calls().len();
        let reply = api
            .send_as_is(plain(method, &path, &body, &[cookie, sent]))
            .await;
        assert!(reply.status.is_success(), "{path}: {}", reply.body);
        assert!(api.calls().len() > calls, "{path}");
    }
}

/// Auch unbekannte Methoden und Adressen; nur Lesen geht ohne.
#[tokio::test]
async fn only_get_and_head_need_no_token() {
    let api = api(FakeIam::default()).await;
    for (method, path) in [
        ("DELETE", "/api/v1/me"),
        ("OPTIONS", "/api/v1/logout"),
        ("PUT", "/gibt/es/nicht"),
        ("POST", "/health"),
    ] {
        api.send_as_is(plain(method, path, &json!({}), &[]))
            .await
            .failed(StatusCode::FORBIDDEN, "CSRF_TOKEN_INVALID");
    }
    let me = api
        .send_as_is(plain("GET", "/api/v1/me", &json!({}), &[]))
        .await;
    assert_eq!(me.status, StatusCode::OK);
    let head = flagme_api::router(api.state.clone())
        .oneshot(plain("HEAD", "/api/v1/me", &json!({}), &[]))
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_csrf_token_stays_while_its_cookie_is_valid() {
    let api = api(FakeIam::default()).await;
    let ask = |cookies: &[&str]| {
        let mut request = Request::get("/api/v1/csrf");
        for cookie in cookies {
            request = request.header(header::COOKIE, *cookie);
        }
        api.send_as_is(request.body(Body::empty()).unwrap())
    };
    let mut seen = Vec::new();
    for cookies in [
        &[][..],
        &["__Host-flagme_csrf=unlesbar"],
        &[CSRF_COOKIE, CSRF_COOKIE],
    ] {
        let reply = ask(cookies).await;
        assert_eq!(reply.status, StatusCode::OK);
        let token = reply.body["data"]["token"].as_str().unwrap().to_owned();
        assert_eq!(
            reply.headers[header::SET_COOKIE],
            format!("__Host-flagme_csrf={token}; Path=/; Secure; HttpOnly; SameSite=Strict")
        );
        assert_eq!(token.len(), 64);
        assert!(!seen.contains(&token));
        seen.push(token);
    }
    let cookie = format!("__Host-flagme_csrf={}", seen[0]);
    let again = ask(&[&cookie]).await;
    assert_eq!(again.body["data"], json!({"token": seen[0]}));
    assert!(!again.headers.contains_key(header::SET_COOKIE));

    let sent = [("Cookie", cookie.as_str()), ("X-CSRF-Token", &seen[0])];
    let logout = plain("POST", "/api/v1/logout", &json!({}), &sent);
    assert_eq!(api.send_as_is(logout).await.status, StatusCode::OK);
    assert_eq!(api.calls(), ["logout sitzung-1"]);
}

impl Reply {
    fn limited(&self, seconds: &str) {
        self.failed(StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED");
        assert_eq!(self.headers[header::RETRY_AFTER], seconds);
    }
}

impl Api {
    fn wait(&self, ms: u64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
    }

    async fn all_ok(&self, count: usize, request: impl Fn() -> Request<Body>) {
        for n in 0..count {
            let reply = self.send(request()).await;
            assert_eq!(reply.status, StatusCode::OK, "Anfrage {n}");
        }
    }
}

#[tokio::test]
async fn one_address_gets_200_at_once_and_10_per_second() {
    let api = api(FakeIam::default()).await;
    api.all_ok(200, || from("192.0.2.1")).await;
    api.send(from("192.0.2.1")).await.limited("1");
    // Auch mit gültigem Token kommt nichts bei iam an.
    let login = || {
        Request::post("/api/v1/login/start")
            .header("X-Forwarded-For", "192.0.2.1")
            .body(Body::empty())
            .unwrap()
    };
    api.send(login()).await.limited("1");
    assert!(api.calls().is_empty());
    // Ein anderer Client merkt davon nichts.
    api.all_ok(1, || from("192.0.2.2")).await;

    api.wait(1_000);
    api.all_ok(10, || from("192.0.2.1")).await;
    api.send(from("192.0.2.1")).await.limited("1");
}

#[tokio::test]
async fn the_client_cannot_choose_its_address() {
    let api = api(FakeIam::default()).await;
    for n in 0..200 {
        let forged = from(&format!("198.51.100.{n}, 192.0.2.1"));
        assert_eq!(api.send(forged).await.status, StatusCode::OK);
    }
    api.send(from("203.0.113.5, 192.0.2.1")).await.limited("1");
    let mut two = from("203.0.113.5");
    two.headers_mut()
        .append("x-forwarded-for", HeaderValue::from_static("192.0.2.1"));
    api.send(two).await.limited("1");
    // Wer nur vorn steht, verbraucht nichts.
    api.all_ok(1, || from("198.51.100.1")).await;
}

#[tokio::test]
async fn requests_without_an_address_share_one_quota() {
    let api = api(FakeIam::default()).await;
    api.all_ok(100, || from("unbekannt")).await;
    let without = || Request::get("/api/v1/csrf").body(Body::empty()).unwrap();
    api.all_ok(100, without).await;
    api.send(from("")).await.limited("1");
    api.all_ok(1, || from("192.0.2.1")).await;
}

#[tokio::test]
async fn one_ipv6_network_is_one_client() {
    let api = api(FakeIam::default()).await;
    api.all_ok(100, || from("2001:db8:0:1::1")).await;
    api.all_ok(100, || from("2001:db8:0:1:ffff::2")).await;
    api.send(from("2001:db8:0:1:aaaa::3")).await.limited("1");
    api.all_ok(1, || from("2001:db8:0:2::1")).await;
}

#[tokio::test]
async fn one_session_gets_100_at_once_and_5_per_second() {
    let api = api(FakeIam::default()).await;
    // Von wechselnden Adressen, damit nur die Session zählt.
    let me = |n: usize, session: &str| {
        Request::get("/api/v1/me")
            .header(header::COOKIE, format!("__Host-flagme_session={session}"))
            .header("X-Forwarded-For", format!("192.0.2.{}", n % 200))
            .body(Body::empty())
            .unwrap()
    };
    for n in 0..100 {
        assert_eq!(api.send(me(n, SESSION)).await.status, StatusCode::OK);
    }
    api.send(me(100, SESSION)).await.limited("1");
    assert_eq!(api.calls().len(), 100);
    api.send(me(100, "andere"))
        .await
        .failed(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED");
    api.wait(1_000);
    for n in 0..5 {
        assert_eq!(api.send(me(n, SESSION)).await.status, StatusCode::OK);
    }
    api.send(me(5, SESSION)).await.limited("1");
}

#[tokio::test]
async fn invented_sessions_do_not_get_around_the_address() {
    let api = api(FakeIam::default()).await;
    let me = |n: usize| {
        Request::get("/api/v1/me")
            .header(
                header::COOKIE,
                format!("__Host-flagme_session=erfunden-{n}"),
            )
            .header("X-Forwarded-For", "192.0.2.1")
            .body(Body::empty())
            .unwrap()
    };
    for n in 0..200 {
        api.send(me(n))
            .await
            .failed(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED");
    }
    api.send(me(200)).await.limited("1");
    assert_eq!(api.calls().len(), 200);
}

/// Alle Schritte von Anmelden und Einrichten zählen zusammen.
#[tokio::test]
async fn one_address_gets_30_sign_in_steps_and_30_per_minute() {
    let api = api(FakeIam::default()).await;
    let steps = [
        ("/api/v1/setup/start", json!({"token": "x"})),
        ("/api/v1/setup/finish", finish_body()),
        ("/api/v1/login/start", json!({})),
        ("/api/v1/login/finish", finish_body()),
        (TOTP_LOGIN, totp_login()),
    ];
    let request = |n: usize, address: &str| {
        let (path, body) = &steps[n % steps.len()];
        Request::post(*path)
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-Forwarded-For", address)
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    for n in 0..30 {
        assert_eq!(
            api.send(request(n, "192.0.2.1")).await.status,
            StatusCode::OK
        );
    }
    for n in 0..steps.len() {
        api.send(request(n, "192.0.2.1")).await.limited("2");
    }
    assert_eq!(api.calls().len(), 30);
    // Alles andere geht von dort weiter, und Anmelden von anderswo auch.
    api.all_ok(1, || from("192.0.2.1")).await;
    api.all_ok(1, || request(0, "192.0.2.2")).await;
    api.wait(2_000);
    api.all_ok(1, || request(0, "192.0.2.1")).await;
    api.send(request(0, "192.0.2.1")).await.limited("2");
}

#[tokio::test]
async fn ten_denials_at_once_use_up_the_session() {
    let api = api(FakeIam {
        accounts: Some((Code::PermissionDenied, Some(ErrorReason::PermissionMissing))),
        ..FakeIam::default()
    })
    .await;
    let denials = |api: &Api| {
        let calls = api.calls();
        calls.iter().filter(|c| c.starts_with("list_")).count()
    };
    for _ in 0..10 {
        api.with_cookie("GET", ACCOUNTS, COOKIE)
            .await
            .failed(StatusCode::FORBIDDEN, "FORBIDDEN");
    }
    api.with_cookie("GET", ACCOUNTS, COOKIE).await.limited("1");
    assert_eq!(denials(&api), 10);
    // Auch der nächste Versuch kostet wieder zehn.
    api.wait(1_000);
    api.with_cookie("GET", ACCOUNTS, COOKIE)
        .await
        .failed(StatusCode::FORBIDDEN, "FORBIDDEN");
    api.with_cookie("GET", ACCOUNTS, COOKIE).await.limited("2");
    assert_eq!(denials(&api), 11);
}

#[tokio::test]
async fn parallel_denials_do_not_get_around_the_limit() {
    let api = api(FakeIam {
        accounts: Some((Code::PermissionDenied, Some(ErrorReason::PermissionMissing))),
        ..FakeIam::default()
    })
    .await;
    let mut sent = tokio::task::JoinSet::new();
    for _ in 0..100 {
        let router = flagme_api::router(api.state.clone());
        sent.spawn(router.oneshot(plain("GET", ACCOUNTS, &json!({}), &[])));
    }
    let mut statuses = BTreeMap::new();
    while let Some(response) = sent.join_next().await {
        let status = response.unwrap().unwrap().status().as_u16();
        *statuses.entry(status).or_insert(0) += 1;
    }
    assert_eq!(statuses, BTreeMap::from([(403, 10), (429, 90)]));
    let calls = api.calls();
    let denials = calls.iter().filter(|c| c.starts_with("list_"));
    assert_eq!(denials.count(), 10);
}

/// Ohne Antwort weiß die api nicht, ob iam abgelehnt hat.
#[tokio::test]
async fn a_dropped_request_gives_nothing_back() {
    let api = api(FakeIam {
        hang: true,
        ..FakeIam::default()
    })
    .await;
    for _ in 0..10 {
        let sent = api.with_cookie("GET", ACCOUNTS, COOKIE);
        let dropped = tokio::time::timeout(Duration::from_millis(50), sent).await;
        assert!(dropped.is_err());
    }
    api.with_cookie("GET", ACCOUNTS, COOKIE).await.limited("1");
}

#[tokio::test]
async fn allowed_requests_for_accounts_count_once() {
    let api = api(FakeIam::default()).await;
    api.all_ok(100, || plain("GET", ACCOUNTS, &json!({}), &[]))
        .await;
    api.with_cookie("GET", ACCOUNTS, COOKIE).await.limited("1");
}

/// Anmelden von dieser Adresse, mit gültigem Token über `send`.
fn login_from(address: &str) -> Request<Body> {
    Request::post("/api/v1/login/start")
        .header("X-Forwarded-For", address)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn the_longest_wait_counts() {
    let api = api(FakeIam::default()).await;
    api.all_ok(30, || login_from("192.0.2.1")).await;
    api.all_ok(170, || from("192.0.2.1")).await;
    api.send(from("192.0.2.1")).await.limited("1");
    api.send(login_from("192.0.2.1")).await.limited("2");
    api.wait(2_000);
    api.all_ok(1, || login_from("192.0.2.1")).await;
}

#[tokio::test]
async fn a_refused_request_uses_up_no_other_quota() {
    let api = api(FakeIam::default()).await;
    api.all_ok(30, || login_from("192.0.2.1")).await;
    for _ in 0..200 {
        api.send(login_from("192.0.2.1")).await.limited("2");
    }
    api.all_ok(170, || from("192.0.2.1")).await;
    api.send(from("192.0.2.1")).await.limited("1");

    let me = || {
        let address = [("X-Forwarded-For", "192.0.2.2")];
        plain("GET", "/api/v1/me", &json!({}), &address)
    };
    api.all_ok(100, me).await;
    for _ in 0..200 {
        api.send(me()).await.limited("1");
    }
    api.all_ok(100, || from("192.0.2.2")).await;
    api.send(from("192.0.2.2")).await.limited("1");
}

/// Bilder und Formulare fremder Seiten kosten nur das allgemeine Kontingent der Adresse.
#[tokio::test]
async fn foreign_pages_cannot_use_up_the_sign_in_steps() {
    let api = api(FakeIam::default()).await;
    let address = [("X-Forwarded-For", "192.0.2.1")];
    for _ in 0..40 {
        for (method, status) in [
            ("GET", StatusCode::METHOD_NOT_ALLOWED),
            ("POST", StatusCode::FORBIDDEN),
        ] {
            let foreign = plain(method, "/api/v1/login/start", &json!({}), &address);
            assert_eq!(api.send_as_is(foreign).await.status, status);
        }
    }
    api.all_ok(30, || login_from("192.0.2.1")).await;
    api.send(login_from("192.0.2.1")).await.limited("2");
    // Die Adresse hat trotzdem 80 + 30 Anfragen verbraucht.
    api.all_ok(90, || from("192.0.2.1")).await;
    api.send(from("192.0.2.1")).await.limited("1");
}

/// Andere Antworten mit 403 sind keine Ablehnung und hinterlassen keinen Eintrag.
#[tokio::test]
async fn only_forbidden_counts_tenfold() {
    let api = api(FakeIam::rejecting(
        Code::FailedPrecondition,
        ErrorReason::LoginTooOld,
    ))
    .await;
    for _ in 0..100 {
        api.send_json("POST", TOTP_START, &json!({}))
            .await
            .failed(StatusCode::FORBIDDEN, "LOGIN_TOO_OLD");
    }
    api.send_json("POST", TOTP_START, &json!({}))
        .await
        .limited("1");
}

#[tokio::test]
async fn a_rejected_totp_login_takes_at_least_half_a_second() {
    let timed = async |iam: FakeIam| {
        let api = api(iam).await;
        let started = Instant::now();
        let reply = api.post(TOTP_LOGIN, &totp_login()).await;
        (reply, started.elapsed())
    };
    let rejected = FakeIam::rejecting(Code::InvalidArgument, ErrorReason::LoginRejected);
    let (reply, took) = timed(rejected).await;
    reply.failed(StatusCode::UNAUTHORIZED, "LOGIN_FAILED");
    assert!((500..2_000).contains(&took.as_millis()), "{took:?}");
    // Wer hineinkommt, wartet nicht.
    let (reply, took) = timed(FakeIam::default()).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(took.as_millis() < 500, "{took:?}");
}
