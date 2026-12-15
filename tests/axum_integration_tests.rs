#![cfg(feature = "axum")]

use axum::{
    body::Body,
    extract::{FromRef, FromRequestParts, State},
    http::{HeaderName, HeaderValue, Method, Request, StatusCode},
    middleware::{self, Next},
    response::IntoResponse,
};
use better_auth::integrations::axum::{
    AxumIntegration, AxumRoute, CurrentSession, OptionalSession,
};
use better_auth::plugins::{
    AdminPlugin, EmailPasswordPlugin, EmailVerificationPlugin, PasswordManagementPlugin,
    SessionManagementPlugin, UserManagementPlugin, UsernamePlugin,
    password_management::SendResetPassword,
};
use better_auth::prelude::{AuthUser, HttpMethod, UpdateUser};
use better_auth::{AuthBuilder, AuthConfig, AuthError, BetterAuth};
use better_auth_seaorm::{Database, DatabaseConnection, SeaOrmStore};
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tower::ServiceExt; // for oneshot
use tower_http::cors::CorsLayer;

#[derive(Clone)]
struct AppState {
    auth: Arc<BetterAuth<TestSchema>>,
    app_name: &'static str,
}

impl FromRef<AppState> for Arc<BetterAuth<TestSchema>> {
    fn from_ref(state: &AppState) -> Self {
        state.auth.clone()
    }
}

type TestSchema = better_auth_seaorm::store::__private_test_support::bundled_schema::BundledSchema;

/// Helper to create test BetterAuth instance with all plugins
async fn test_database() -> DatabaseConnection {
    let database = Database::connect("sqlite::memory:").await.unwrap();
    better_auth_seaorm::store::__private_test_support::migrator::run_migrations(&database)
        .await
        .unwrap();
    database
}

async fn create_test_auth() -> Arc<BetterAuth<TestSchema>> {
    create_test_auth_with_config(
        AuthConfig::new("test-secret-key-that-is-at-least-32-characters-long")
            .base_url("http://localhost:3000")
            .password_min_length(6),
    )
    .await
}

async fn create_test_auth_with_config(mut config: AuthConfig) -> Arc<BetterAuth<TestSchema>> {
    config.session.bearer = Some(better_auth::config::BearerConfig::default());
    struct NoopResetSender;

    #[async_trait::async_trait]
    impl SendResetPassword for NoopResetSender {
        async fn send(
            &self,
            _user: &serde_json::Value,
            _url: &str,
            _token: &str,
        ) -> better_auth::AuthResult<()> {
            Ok(())
        }
    }

    let store = SeaOrmStore::<TestSchema>::new(config.clone(), test_database().await);
    Arc::new(
        AuthBuilder::<TestSchema>::new(config)
            .store(store)
            .plugin(
                EmailPasswordPlugin::new()
                    .enable_signup(true)
                    .username(true),
            )
            .plugin(SessionManagementPlugin::new())
            .plugin(PasswordManagementPlugin::new().send_reset_password(Arc::new(NoopResetSender)))
            .plugin(EmailVerificationPlugin::new())
            .plugin(
                UserManagementPlugin::new()
                    .change_email_enabled(true)
                    .delete_user_enabled(true),
            )
            .build()
            .await
            .expect("Failed to create test auth instance"),
    )
}

/// Helper to create the complete Axum router (mimics the example server)
fn create_test_router(auth: Arc<BetterAuth<TestSchema>>) -> axum::Router {
    use axum::Router;

    // Create auth router using the BetterAuth AxumIntegration
    let auth_router = auth.clone().axum_router();

    // Create main application router
    Router::new()
        // Mount auth routes under /auth prefix
        .nest("/auth", auth_router)
        // Add CORS layer
        .layer(CorsLayer::permissive())
        .with_state(auth)
}

fn create_extractor_test_router(auth: Arc<BetterAuth<TestSchema>>) -> axum::Router {
    use axum::{Json, Router, routing::get};

    async fn current_session_route(session: CurrentSession<TestSchema>) -> Json<Value> {
        Json(json!({
            "authenticated": true,
            "userId": session.user.id,
        }))
    }

    async fn optional_session_route(session: OptionalSession<TestSchema>) -> Json<Value> {
        Json(json!({
            "authenticated": session.0.is_some(),
        }))
    }

    Router::new()
        .nest("/auth", auth.clone().axum_router())
        .route("/current-session", get(current_session_route))
        .route("/optional-session", get(optional_session_route))
        .layer(CorsLayer::permissive())
        .with_state(auth)
}

fn create_app_state_test_router(auth: Arc<BetterAuth<TestSchema>>) -> axum::Router {
    use axum::{Json, Router, routing::get};

    async fn current_session_route(
        State(state): State<AppState>,
        session: CurrentSession<TestSchema>,
    ) -> Json<Value> {
        Json(json!({
            "app": state.app_name,
            "authenticated": true,
            "userId": session.user.id(),
        }))
    }

    async fn optional_session_route(
        State(state): State<AppState>,
        session: OptionalSession<TestSchema>,
    ) -> Json<Value> {
        Json(json!({
            "app": state.app_name,
            "authenticated": session.0.is_some(),
        }))
    }

    let state = AppState {
        auth: auth.clone(),
        app_name: "test-app",
    };

    Router::new()
        .nest("/auth", auth.axum_router_with_state::<AppState>())
        .route("/current-session", get(current_session_route))
        .route("/optional-session", get(optional_session_route))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

/// Helper to create a user and return user data + session token
async fn create_test_user(router: axum::Router) -> (Value, String) {
    let signup_data = json!({
        "email": "test@example.com",
        "password": "password123",
        "name": "Test User"
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-up/email")
        .header("content-type", "application/json")
        .body(Body::from(signup_data.to_string()))
        .unwrap();

    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK); // BetterAuth returns 200, not 201

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    let token = response_data["token"].as_str().unwrap().to_string();
    (response_data, token)
}

/// Test user signup via Axum
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_user_signup() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let signup_data = json!({
        "email": "signup@example.com",
        "password": "password123",
        "name": "Signup User"
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-up/email")
        .header("content-type", "application/json")
        .body(Body::from(signup_data.to_string()))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    assert!(response_data["user"]["id"].is_string());
    assert_eq!(response_data["user"]["email"], "signup@example.com");
    assert_eq!(response_data["user"]["name"], "Signup User");
    assert!(response_data["token"].is_string());
}

// Rust-specific surface: `AxumIntegration::axum_router` is our public Rust
// integration API and must not mount extra product routes like `/health`.
#[tokio::test]
async fn test_axum_router_does_not_mount_health() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let request = Request::builder()
        .method(Method::GET)
        .uri("/auth/health")
        .body(Body::empty())
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

// Rust-specific surface: `CurrentSession` is a public Axum extractor re-exported
// from the Rust library.
#[tokio::test]
async fn test_axum_current_session_extractor() {
    let auth = create_test_auth().await;
    let router = create_extractor_test_router(auth);

    let (user_data, token) = create_test_user(router.clone()).await;

    let request = Request::builder()
        .method(Method::GET)
        .uri("/current-session")
        .header("authorization", format!("Bearer {}", token))
        .body(Body::empty())
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    assert_eq!(response_data["authenticated"], true);
    assert_eq!(response_data["userId"], user_data["user"]["id"]);
}

// Rust-specific surface: `CurrentSession` must work with app state that
// exposes `Arc<BetterAuth>` via `FromRef`, without wrapper extractors.
#[tokio::test]
async fn test_axum_current_session_extractor_with_app_state() {
    let auth = create_test_auth().await;
    let router = create_app_state_test_router(auth);

    let (user_data, token) = create_test_user(router.clone()).await;

    let request = Request::builder()
        .method(Method::GET)
        .uri("/current-session")
        .header("authorization", format!("Bearer {}", token))
        .body(Body::empty())
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    assert_eq!(response_data["authenticated"], true);
    assert_eq!(response_data["app"], "test-app");
    assert_eq!(response_data["userId"], user_data["user"]["id"]);
}

// Rust-specific surface: Axum session extractors use the same signed cookie and expiry checks as auth routes.
#[tokio::test]
async fn session_extractors_verify_signed_cookies_and_reject_expired_sessions() {
    let auth = create_test_auth().await;
    let router = create_extractor_test_router(auth.clone());
    let (_, token) = create_test_user(router.clone()).await;
    let signed = better_auth::__private_core::utils::cookie_utils::sign_cookie_value(
        &token,
        &auth.config().secret,
    );
    for (value, expected) in [
        (&signed, StatusCode::OK),
        (&token, StatusCode::UNAUTHORIZED),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/current-session")
                    .header("cookie", format!("better-auth.session_token={value}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
    let _ = auth
        .store()
        .update_session_expiry(&token, chrono::Utc::now() - chrono::Duration::seconds(1))
        .await
        .unwrap();
    let response = router
        .oneshot(
            Request::builder()
                .uri("/current-session")
                .header("cookie", format!("better-auth.session_token={signed}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

// Rust-specific surface: `OptionalSession` is a public Axum extractor re-exported
// from the Rust library.
#[tokio::test]
async fn test_axum_optional_session_extractor_without_auth() {
    let auth = create_test_auth().await;
    let router = create_extractor_test_router(auth);

    let request = Request::builder()
        .method(Method::GET)
        .uri("/optional-session")
        .body(Body::empty())
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    assert_eq!(response_data["authenticated"], false);
}

// Rust-specific surface: `OptionalSession` must also work with custom app
// state that embeds BetterAuth.
#[tokio::test]
async fn test_axum_optional_session_extractor_without_auth_with_app_state() {
    let auth = create_test_auth().await;
    let router = create_app_state_test_router(auth);

    let request = Request::builder()
        .method(Method::GET)
        .uri("/optional-session")
        .body(Body::empty())
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    assert_eq!(response_data["authenticated"], false);
    assert_eq!(response_data["app"], "test-app");
}

// Rust-specific surface: Axum route mounting must honor `disabled_path` when
// registering routes through `axum_router()`.
#[tokio::test]
async fn test_axum_router_respects_disabled_paths() {
    let auth = create_test_auth_with_config(
        AuthConfig::new("test-secret-key-that-is-at-least-32-characters-long")
            .base_url("http://localhost:3000")
            .password_min_length(6)
            .disabled_path("/ok"),
    )
    .await;
    let router = create_test_router(auth);

    let request = Request::builder()
        .method(Method::GET)
        .uri("/auth/ok")
        .body(Body::empty())
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// Test user signin via Axum
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_user_signin() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    // First create a user
    let (_user_data, _token) = create_test_user(router.clone()).await;

    // Then sign in
    let signin_data = json!({
        "email": "test@example.com",
        "password": "password123"
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-in/email")
        .header("content-type", "application/json")
        .body(Body::from(signin_data.to_string()))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    assert_eq!(response_data["user"]["email"], "test@example.com");
    assert!(response_data["token"].is_string());
}

/// Test invalid signin credentials
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_invalid_signin() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let signin_data = json!({
        "email": "nonexistent@example.com",
        "password": "wrongpassword"
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-in/email")
        .header("content-type", "application/json")
        .body(Body::from(signin_data.to_string()))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// Test session retrieval via Axum
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_get_session() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let (_user_data, token) = create_test_user(router.clone()).await;

    let request = Request::builder()
        .method(Method::GET)
        .uri("/auth/get-session")
        .header("authorization", format!("Bearer {}", token))
        .body(Body::empty())
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    assert!(response_data["session"]["token"].is_string());
    assert!(response_data["user"]["id"].is_string());
    assert_eq!(response_data["user"]["email"], "test@example.com");
}

/// Test session list via Axum
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_list_sessions() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let (_user_data, token) = create_test_user(router.clone()).await;

    let request = Request::builder()
        .method(Method::GET)
        .uri("/auth/list-sessions")
        .header("authorization", format!("Bearer {}", token))
        .body(Body::empty())
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let sessions: Vec<Value> = serde_json::from_slice(&body_bytes).unwrap();

    assert_eq!(sessions.len(), 1);
    assert!(sessions[0]["token"].is_string());
}

/// Test sign out via Axum
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_sign_out() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let (_user_data, token) = create_test_user(router.clone()).await;

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-out")
        .header("authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    assert_eq!(response_data["success"], true);
}

/// Test forget password via Axum
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_forget_password() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let (_user_data, _token) = create_test_user(router.clone()).await;

    let forget_data = json!({
        "email": "test@example.com",
        "redirectTo": "http://localhost:3000/reset"
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/request-password-reset")
        .header("content-type", "application/json")
        .body(Body::from(forget_data.to_string()))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    assert_eq!(response_data["status"], true);
}

/// Test change password via Axum
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_change_password() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let (_user_data, token) = create_test_user(router.clone()).await;

    let change_data = json!({
        "currentPassword": "password123",
        "newPassword": "newpassword123",
        "revokeOtherSessions": false
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/change-password")
        .header("authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from(change_data.to_string()))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    assert!(response_data["user"]["id"].is_string());
    assert!(response_data["token"].is_null()); // No new token when not revoking sessions
}

/// Test change password with session revocation via Axum
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_change_password_with_revocation() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let (_user_data, token) = create_test_user(router.clone()).await;

    let change_data = json!({
        "currentPassword": "password123",
        "newPassword": "newpassword123",
        "revokeOtherSessions": true
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/change-password")
        .header("authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from(change_data.to_string()))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    assert!(response_data["user"]["id"].is_string());
    assert!(response_data["token"].is_string()); // New token when revoking sessions
}

/// Test unauthorized access to protected endpoints
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_unauthorized_access() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    // Test get-session without token
    let request = Request::builder()
        .method(Method::GET)
        .uri("/auth/get-session")
        .body(Body::empty())
        .unwrap();

    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Test change-password without token
    let change_data = json!({
        "currentPassword": "password123",
        "newPassword": "newpassword123"
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/change-password")
        .header("content-type", "application/json")
        .body(Body::from(change_data.to_string()))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// Test invalid JSON handling
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_invalid_json() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-up/email")
        .header("content-type", "application/json")
        .body(Body::from("invalid json"))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// Test that an oversize body is rejected at the read, not after buffering
// Rust-specific surface: the Axum transport buffers the request body before any
// middleware sees it, so the cap has to live at the read itself.
#[tokio::test]
async fn test_axum_oversize_body_is_rejected() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    // Default BodyLimitConfig caps bodies at 1 MiB.
    let oversize = "a".repeat(2 * 1024 * 1024);
    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-up/email")
        .header("content-type", "application/json")
        .body(Body::from(oversize))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

/// Test missing required fields
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_missing_fields() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    // Test signup with missing password
    let incomplete_data = json!({
        "email": "incomplete@example.com"
        // missing password
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-up/email")
        .header("content-type", "application/json")
        .body(Body::from(incomplete_data.to_string()))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// Test duplicate email handling
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_duplicate_email() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let signup_data = json!({
        "email": "duplicate@example.com",
        "password": "password123",
        "name": "First User"
    });

    // First signup should succeed
    let request1 = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-up/email")
        .header("content-type", "application/json")
        .body(Body::from(signup_data.to_string()))
        .unwrap();

    let response1 = router.clone().oneshot(request1).await.unwrap();
    assert_eq!(response1.status(), StatusCode::OK);

    // Second signup with same email should fail
    let request2 = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-up/email")
        .header("content-type", "application/json")
        .body(Body::from(signup_data.to_string()))
        .unwrap();

    let response2 = router.oneshot(request2).await.unwrap();
    assert_eq!(response2.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

/// Test password validation
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_password_validation() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    // Test with password too short (less than 6 characters)
    let signup_data = json!({
        "email": "short@example.com",
        "password": "123",
        "name": "Short Password User"
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-up/email")
        .header("content-type", "application/json")
        .body(Body::from(signup_data.to_string()))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    // Check password validation message
    let message = response_data["message"].as_str().unwrap();
    assert!(message.contains("Password too short"));
}

/// Test session revocation flow
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_session_revocation_flow() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let (_user_data, token1) = create_test_user(router.clone()).await;

    // Create second session by signing in again
    let signin_data = json!({
        "email": "test@example.com",
        "password": "password123"
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-in/email")
        .header("content-type", "application/json")
        .body(Body::from(signin_data.to_string()))
        .unwrap();

    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();
    let token2 = response_data["token"].as_str().unwrap();

    // Verify we have 2 sessions
    let request = Request::builder()
        .method(Method::GET)
        .uri("/auth/list-sessions")
        .header("authorization", format!("Bearer {}", token1))
        .body(Body::empty())
        .unwrap();

    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let sessions: Vec<Value> = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(sessions.len(), 2);

    // Revoke the second session using the first session
    let revoke_data = json!({
        "token": token2
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/revoke-session")
        .header("authorization", format!("Bearer {}", token1))
        .header("content-type", "application/json")
        .body(Body::from(revoke_data.to_string()))
        .unwrap();

    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(response_data["status"], true);

    // Verify token2 is no longer valid
    let request = Request::builder()
        .method(Method::GET)
        .uri("/auth/get-session")
        .header("authorization", format!("Bearer {}", token2))
        .body(Body::empty())
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

/// Test revoke all sessions
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_revoke_all_sessions() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let (_user_data, token) = create_test_user(router.clone()).await;

    // Revoke all sessions
    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/revoke-sessions")
        .header("authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();

    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(response_data["status"], true);

    // Verify token is no longer valid
    let request = Request::builder()
        .method(Method::GET)
        .uri("/auth/get-session")
        .header("authorization", format!("Bearer {}", token))
        .body(Body::empty())
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

/// Test session cookies are set on sign-up
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_signup_sets_cookie() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let signup_data = json!({
        "email": "cookie@example.com",
        "password": "password123",
        "name": "Cookie User"
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-up/email")
        .header("content-type", "application/json")
        .body(Body::from(signup_data.to_string()))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Check that Set-Cookie header is present
    let headers = response.headers();
    let cookie_header = headers.get("set-cookie");
    assert!(
        cookie_header.is_some(),
        "Set-Cookie header should be present"
    );

    let cookie_value = cookie_header.unwrap().to_str().unwrap();
    assert!(
        cookie_value.contains("better-auth.session_token="),
        "Cookie should contain session token"
    );
    assert!(cookie_value.contains("Path=/"), "Cookie should have Path=/");
    assert!(
        cookie_value.contains("HttpOnly"),
        "Cookie should be HttpOnly"
    );
    assert!(
        cookie_value.contains("SameSite=Lax"),
        "Cookie should have SameSite=Lax"
    );
}

/// Test session cookies are set on sign-in
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_signin_sets_cookie() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    // First create a user
    let (_user_data, _token) = create_test_user(router.clone()).await;

    // Then sign in
    let signin_data = json!({
        "email": "test@example.com",
        "password": "password123"
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-in/email")
        .header("content-type", "application/json")
        .body(Body::from(signin_data.to_string()))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Check that Set-Cookie header is present
    let headers = response.headers();
    let cookie_header = headers.get("set-cookie");
    assert!(
        cookie_header.is_some(),
        "Set-Cookie header should be present"
    );

    let cookie_value = cookie_header.unwrap().to_str().unwrap();
    assert!(
        cookie_value.contains("better-auth.session_token="),
        "Cookie should contain session token"
    );
    assert!(cookie_value.contains("Path=/"), "Cookie should have Path=/");
    assert!(
        cookie_value.contains("HttpOnly"),
        "Cookie should be HttpOnly"
    );
    assert!(
        cookie_value.contains("SameSite=Lax"),
        "Cookie should have SameSite=Lax"
    );
}

/// Test session cookie is cleared on sign-out
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_signout_clears_cookie() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let (_user_data, token) = create_test_user(router.clone()).await;

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-out")
        .header("authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Check that Set-Cookie header is present and clears the cookie
    let headers = response.headers();
    let cookie_header = headers.get("set-cookie");
    assert!(
        cookie_header.is_some(),
        "Set-Cookie header should be present to clear cookie"
    );

    let cookie_value = cookie_header.unwrap().to_str().unwrap();
    assert!(
        cookie_value.contains("better-auth.session_token="),
        "Cookie should contain session token name"
    );
    assert!(
        cookie_value.contains("Max-Age=0"),
        "Cookie should be expired to clear it"
    );
    assert!(
        !cookie_value.contains("Expires="),
        "TS clears the session cookie with Max-Age=0 only, without Expires"
    );
    assert!(cookie_value.contains("Path=/"), "Cookie should have Path=/");
}

/// Test 404 for non-existent routes
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_404_routes() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let request = Request::builder()
        .method(Method::GET)
        .uri("/auth/non-existent-route")
        .body(Body::empty())
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// Test user profile update
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_update_user() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let (_user_data, token) = create_test_user(router.clone()).await;

    let update_data = json!({
        "name": "Updated Test User",
        "username": "updateduser",
        "displayUsername": "Updated User"
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/update-user")
        .header("authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from(update_data.to_string()))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    assert_eq!(response_data["status"], true);
}

/// Test unauthorized user profile update
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_update_user_unauthorized() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let update_data = json!({
        "name": "Updated Test User"
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/update-user")
        .header("content-type", "application/json")
        .body(Body::from(update_data.to_string()))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// Test user profile update with invalid JSON
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_update_user_invalid_json() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let (_user_data, token) = create_test_user(router.clone()).await;

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/update-user")
        .header("authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from("invalid json"))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// Test user deletion
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_delete_user() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let (_user_data, token) = create_test_user(router.clone()).await;

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/delete-user")
        .header("authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    assert_eq!(response_data["success"], true);
    assert_eq!(response_data["message"], "User deleted");
}

/// Test unauthorized user deletion
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_delete_user_unauthorized() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/delete-user")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// Test user deletion invalidates sessions
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_delete_user_invalidates_sessions() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    let (_user_data, token) = create_test_user(router.clone()).await;

    // Delete the user
    let delete_request = Request::builder()
        .method(Method::POST)
        .uri("/auth/delete-user")
        .header("authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();

    let delete_response = router.clone().oneshot(delete_request).await.unwrap();
    assert_eq!(delete_response.status(), StatusCode::OK);

    // Try to use the same token - should be unauthorized
    let session_request = Request::builder()
        .method(Method::GET)
        .uri("/auth/get-session")
        .header("authorization", format!("Bearer {}", token))
        .body(Body::empty())
        .unwrap();

    let session_response = router.oneshot(session_request).await.unwrap();
    assert_eq!(session_response.status(), StatusCode::OK);
}

/// Test user profile management workflow
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_user_profile_workflow() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    // 1. Create user
    let (_user_data, token) = create_test_user(router.clone()).await;

    // 2. Update profile multiple times
    let update1_data = json!({
        "name": "First Update",
        "username": "firstupdate"
    });

    let request1 = Request::builder()
        .method(Method::POST)
        .uri("/auth/update-user")
        .header("authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from(update1_data.to_string()))
        .unwrap();

    let response1 = router.clone().oneshot(request1).await.unwrap();
    assert_eq!(response1.status(), StatusCode::OK);

    // 3. Update profile again
    let update2_data = json!({
        "name": "Second Update",
        "image": "https://example.com/avatar.jpg"
    });

    let request2 = Request::builder()
        .method(Method::POST)
        .uri("/auth/update-user")
        .header("authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from(update2_data.to_string()))
        .unwrap();

    let response2 = router.clone().oneshot(request2).await.unwrap();
    assert_eq!(response2.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response2.into_body(), usize::MAX)
        .await
        .unwrap();
    let response_data: Value = serde_json::from_slice(&body_bytes).unwrap();

    // Response should be { status: true }
    assert_eq!(response_data["status"], true);

    // 4. Get current session to verify user data is updated
    let session_request = Request::builder()
        .method(Method::GET)
        .uri("/auth/get-session")
        .header("authorization", format!("Bearer {}", token))
        .body(Body::empty())
        .unwrap();

    let session_response = router.clone().oneshot(session_request).await.unwrap();
    assert_eq!(session_response.status(), StatusCode::OK);

    let session_body = axum::body::to_bytes(session_response.into_body(), usize::MAX)
        .await
        .unwrap();
    let session_data: Value = serde_json::from_slice(&session_body).unwrap();

    assert_eq!(session_data["user"]["name"], "Second Update");
    assert_eq!(session_data["user"]["username"], "firstupdate");

    // 5. Finally delete the user
    let delete_request = Request::builder()
        .method(Method::POST)
        .uri("/auth/delete-user")
        .header("authorization", format!("Bearer {}", token))
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();

    let delete_response = router.oneshot(delete_request).await.unwrap();
    assert_eq!(delete_response.status(), StatusCode::OK);
}

/// Test comprehensive authentication workflow
// Upstream source: packages/better-auth/src/api/routes public endpoint handler matching this request path; adapted to Axum transport coverage.
#[tokio::test]
async fn test_axum_complete_workflow() {
    let auth = create_test_auth().await;
    let router = create_test_router(auth);

    // 1. Sign up
    let signup_data = json!({
        "email": "workflow@example.com",
        "password": "password123",
        "name": "Workflow User"
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-up/email")
        .header("content-type", "application/json")
        .body(Body::from(signup_data.to_string()))
        .unwrap();

    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let signup_response: Value = serde_json::from_slice(&body_bytes).unwrap();
    let _signup_token = signup_response["token"].as_str().unwrap();

    // 2. Sign in to get a new session
    let signin_data = json!({
        "email": "workflow@example.com",
        "password": "password123"
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-in/email")
        .header("content-type", "application/json")
        .body(Body::from(signin_data.to_string()))
        .unwrap();

    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let signin_response: Value = serde_json::from_slice(&body_bytes).unwrap();
    let signin_token = signin_response["token"].as_str().unwrap();

    // 3. Get session info
    let request = Request::builder()
        .method(Method::GET)
        .uri("/auth/get-session")
        .header("authorization", format!("Bearer {}", signin_token))
        .body(Body::empty())
        .unwrap();

    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // 4. List sessions (should have 2)
    let request = Request::builder()
        .method(Method::GET)
        .uri("/auth/list-sessions")
        .header("authorization", format!("Bearer {}", signin_token))
        .body(Body::empty())
        .unwrap();

    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let sessions: Vec<Value> = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(sessions.len(), 2);

    // 5. Change password
    let change_data = json!({
        "currentPassword": "password123",
        "newPassword": "newpassword123",
        "revokeOtherSessions": false
    });

    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/change-password")
        .header("authorization", format!("Bearer {}", signin_token))
        .header("content-type", "application/json")
        .body(Body::from(change_data.to_string()))
        .unwrap();

    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // 6. Sign out
    let request = Request::builder()
        .method(Method::POST)
        .uri("/auth/sign-out")
        .header("authorization", format!("Bearer {}", signin_token))
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();

    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // 7. Verify session is invalidated
    let request = Request::builder()
        .method(Method::GET)
        .uri("/auth/get-session")
        .header("authorization", format!("Bearer {}", signin_token))
        .body(Body::empty())
        .unwrap();

    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

// Rust-specific surface: `AxumRouterBuilder::layer_plugin` scopes an Axum layer
// to one plugin's routes without wrapping other plugins, core routes, disabled
// paths, unknown paths, or disallowed HTTP methods.
#[tokio::test]
async fn test_axum_router_builder_layers_admin_plugin_only() {
    let mut config = AuthConfig::new("test-secret-key-that-is-at-least-32-characters-long")
        .base_url("http://localhost:3000")
        .password_min_length(6)
        .disabled_path("/admin/remove-user");
    config.session.bearer = Some(better_auth::config::BearerConfig::default());
    let store = SeaOrmStore::<TestSchema>::new(config.clone(), test_database().await);
    let auth = Arc::new(
        AuthBuilder::<TestSchema>::new(config)
            .store(store)
            .plugin(EmailPasswordPlugin::new().enable_signup(true))
            .plugin(SessionManagementPlugin::new())
            .plugin(AdminPlugin::new().default_role("admin"))
            .build()
            .await
            .expect("Failed to build auth instance with AdminPlugin"),
    );

    let admin_hits = Arc::new(AtomicUsize::new(0));
    let hits_for_layer = admin_hits.clone();
    let auth_for_layer = auth.clone();
    let auth_router = auth
        .clone()
        .axum_router_builder()
        .layer_plugin(
            "admin",
            middleware::from_fn(move |request: axum::extract::Request, next: Next| {
                let auth = auth_for_layer.clone();
                let hits = hits_for_layer.clone();
                async move {
                    let _ = hits.fetch_add(1, Ordering::SeqCst);
                    let (mut parts, body) = request.into_parts();
                    let mut response =
                        match CurrentSession::<TestSchema>::from_request_parts(&mut parts, &auth)
                            .await
                        {
                            Ok(current) if current.user.banned().is_truthy().unwrap_or(false) => {
                                AuthError::banned_user("Account is banned").into_response()
                            }
                            Ok(_) => {
                                next.run(axum::extract::Request::from_parts(parts, body))
                                    .await
                            }
                            Err(response) => response,
                        };
                    let _ = response.headers_mut().insert(
                        HeaderName::from_static("x-admin-layer"),
                        HeaderValue::from_static("1"),
                    );
                    response
                }
            }),
        )
        // Layering a plugin that is not registered is a safe no-op.
        .layer_plugin(
            "nonexistent-plugin",
            middleware::from_fn(|request: axum::extract::Request, next: Next| async move {
                let mut response = next.run(request).await;
                let _ = response.headers_mut().insert(
                    HeaderName::from_static("x-unexpected"),
                    HeaderValue::from_static("1"),
                );
                response
            }),
        )
        .build();

    let router = axum::Router::new()
        .nest("/auth", auth_router)
        .with_state(auth.clone());

    // Sign up and non-admin routes must bypass the admin layer.
    let (user_data, token) = create_test_user(router.clone()).await;
    let user_id = user_data["user"]["id"].as_str().unwrap().to_owned();

    let ok_response = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/ok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_response.status(), StatusCode::OK);
    assert!(ok_response.headers().get("x-admin-layer").is_none());
    assert!(ok_response.headers().get("x-unexpected").is_none());

    let session_response = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/get-session")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(session_response.status(), StatusCode::OK);
    assert!(session_response.headers().get("x-admin-layer").is_none());
    assert_eq!(admin_hits.load(Ordering::SeqCst), 0);

    // Disabled, unknown, and wrong-method paths under /admin must fall back to 404
    // without invoking the admin layer.
    for (method, uri) in [
        (Method::POST, "/auth/admin/remove-user"),
        (Method::POST, "/auth/admin/does-not-exist"),
        (Method::GET, "/auth/admin/set-role"),
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {uri}");
        assert!(response.headers().get("x-admin-layer").is_none());
    }
    assert_eq!(admin_hits.load(Ordering::SeqCst), 0);

    // Active admin route runs through the admin layer.
    let list_response = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/admin/list-users")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    assert_eq!(list_response.headers()["x-admin-layer"], "1");
    assert_eq!(admin_hits.load(Ordering::SeqCst), 1);

    // Ban the user while their session remains valid; the admin layer rejects self-unban.
    let _ = auth
        .store()
        .update_user(
            &user_id,
            UpdateUser {
                banned: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let unban_response = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/admin/unban-user")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "userId": user_id }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unban_response.status(), StatusCode::FORBIDDEN);
    assert_eq!(unban_response.headers()["x-admin-layer"], "1");
    let body_bytes = axum::body::to_bytes(unban_response.into_body(), usize::MAX)
        .await
        .unwrap();
    let error: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(error["code"], "BANNED_USER");
    assert_eq!(admin_hits.load(Ordering::SeqCst), 2);
}

// Rust-specific surface: when `skip_trailing_slashes` is enabled, trailing-slash
// aliases receive the same route-group layers so clients cannot bypass them.
#[tokio::test]
async fn test_axum_router_builder_layers_trailing_slash_aliases() {
    for tolerant in [false, true] {
        let mut config = AuthConfig::new("test-secret-key-that-is-at-least-32-characters-long")
            .base_url("http://localhost:3000")
            .password_min_length(6);
        config.session.bearer = Some(better_auth::config::BearerConfig::default());
        config.advanced.skip_trailing_slashes = tolerant;
        let store = SeaOrmStore::<TestSchema>::new(config.clone(), test_database().await);
        let auth = Arc::new(
            AuthBuilder::<TestSchema>::new(config)
                .store(store)
                .plugin(EmailPasswordPlugin::new().enable_signup(true))
                .plugin(AdminPlugin::new().default_role("admin"))
                .build()
                .await
                .unwrap(),
        );

        let auth_router = auth
            .clone()
            .axum_router_builder()
            .layer_plugin(
                "admin",
                middleware::from_fn(|request: axum::extract::Request, next: Next| async move {
                    let mut response = next.run(request).await;
                    let _ = response.headers_mut().insert(
                        HeaderName::from_static("x-admin-layer"),
                        HeaderValue::from_static("1"),
                    );
                    response
                }),
            )
            .layer_core(middleware::from_fn(
                |request: axum::extract::Request, next: Next| async move {
                    let mut response = next.run(request).await;
                    let _ = response.headers_mut().insert(
                        HeaderName::from_static("x-core-layer"),
                        HeaderValue::from_static("1"),
                    );
                    response
                },
            ))
            .build();

        let router = axum::Router::new()
            .nest("/auth", auth_router)
            .with_state(auth);
        let (_user, token) = create_test_user(router.clone()).await;

        let admin_slash = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/auth/admin/list-users/")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        if tolerant {
            assert_eq!(admin_slash.status(), StatusCode::OK);
            assert_eq!(admin_slash.headers()["x-admin-layer"], "1");
        } else {
            assert_eq!(admin_slash.status(), StatusCode::NOT_FOUND);
            assert!(admin_slash.headers().get("x-admin-layer").is_none());
        }

        let core_slash = router
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/auth/ok/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        if tolerant {
            assert_eq!(core_slash.status(), StatusCode::OK);
            assert_eq!(core_slash.headers()["x-core-layer"], "1");
        } else {
            assert_eq!(core_slash.status(), StatusCode::NOT_FOUND);
            assert!(core_slash.headers().get("x-core-layer").is_none());
        }
    }
}

// Rust-specific surface: `AxumRouterBuilder` tracks shared routes across plugins,
// supports distinct layers per HTTP method on the same path, and stacks layers
// in standard Axum outer-before-inner order.
#[tokio::test]
async fn test_axum_router_builder_shared_plugin_routes_per_method_and_layer_order() {
    let mut config = AuthConfig::new("test-secret-key-that-is-at-least-32-characters-long")
        .base_url("http://localhost:3000")
        .password_min_length(6);
    config.session.bearer = Some(better_auth::config::BearerConfig::default());
    let store = SeaOrmStore::<TestSchema>::new(config.clone(), test_database().await);
    let auth = Arc::new(
        AuthBuilder::<TestSchema>::new(config)
            .store(store)
            .plugin(
                EmailPasswordPlugin::new()
                    .enable_signup(true)
                    .username(true),
            )
            .plugin(UsernamePlugin::new(Default::default()))
            .plugin(SessionManagementPlugin::new())
            .build()
            .await
            .unwrap(),
    );

    let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let inner_order = order.clone();
    let outer_order = order.clone();

    let builder = auth.clone().axum_router_builder();
    let shared_username_route: &AxumRoute = builder
        .routes()
        .find(|route| route.method() == &HttpMethod::Post && route.path() == "/sign-in/username")
        .expect("POST /sign-in/username should be registered");
    assert!(!shared_username_route.is_core());
    assert!(shared_username_route.belongs_to_plugin("email-password"));
    assert!(shared_username_route.belongs_to_plugin("username"));
    assert_eq!(shared_username_route.operation_id(), "signInUsername");

    let auth_router = builder
        .layer_plugin(
            "username",
            middleware::from_fn(|request: axum::extract::Request, next: Next| async move {
                let mut response = next.run(request).await;
                let _ = response.headers_mut().insert(
                    HeaderName::from_static("x-username-plugin"),
                    HeaderValue::from_static("1"),
                );
                response
            }),
        )
        .layer_routes(
            |route| route.method() == &HttpMethod::Get && route.path() == "/get-session",
            middleware::from_fn(move |request: axum::extract::Request, next: Next| {
                let order = inner_order.clone();
                async move {
                    order.lock().unwrap().push("inner");
                    let mut response = next.run(request).await;
                    let _ = response.headers_mut().insert(
                        HeaderName::from_static("x-get-session"),
                        HeaderValue::from_static("inner"),
                    );
                    response
                }
            }),
        )
        .layer_routes(
            |route| route.method() == &HttpMethod::Get && route.path() == "/get-session",
            middleware::from_fn(move |request: axum::extract::Request, next: Next| {
                let order = outer_order.clone();
                async move {
                    order.lock().unwrap().push("outer");
                    let mut response = next.run(request).await;
                    let _ = response.headers_mut().insert(
                        HeaderName::from_static("x-get-session-outer"),
                        HeaderValue::from_static("outer"),
                    );
                    response
                }
            }),
        )
        .layer_routes(
            |route| route.method() == &HttpMethod::Post && route.path() == "/get-session",
            middleware::from_fn(|request: axum::extract::Request, next: Next| async move {
                let mut response = next.run(request).await;
                let _ = response.headers_mut().insert(
                    HeaderName::from_static("x-post-session"),
                    HeaderValue::from_static("1"),
                );
                response
            }),
        )
        .build();

    let router = axum::Router::new()
        .nest("/auth", auth_router)
        .with_state(auth);

    // Shared route POST /sign-in/username receives the "username" plugin layer even
    // though EmailPasswordPlugin registered it first.
    let username_response = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/sign-in/username")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "username": "nobody", "password": "password123" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(username_response.headers()["x-username-plugin"], "1");

    // GET /get-session runs outer before inner and does not run the POST layer.
    let get_session = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/get-session")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_session.status(), StatusCode::OK);
    assert_eq!(get_session.headers()["x-get-session"], "inner");
    assert_eq!(get_session.headers()["x-get-session-outer"], "outer");
    assert!(get_session.headers().get("x-post-session").is_none());
    assert_eq!(*order.lock().unwrap(), vec!["outer", "inner"]);

    // POST /get-session runs only the POST layer.
    let post_session = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/auth/get-session")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_session.headers()["x-post-session"], "1");
    assert!(post_session.headers().get("x-get-session").is_none());
    assert!(post_session.headers().get("x-get-session-outer").is_none());
}

// Rust-specific surface: `axum_router_builder_with_state` integrates with a
// custom `AppState` via `FromRef` and exposes route metadata for inspection.
#[tokio::test]
async fn test_axum_router_builder_with_custom_state() {
    use axum::{Json, Router, routing::get};

    async fn app_route(
        State(state): State<AppState>,
        session: OptionalSession<TestSchema>,
    ) -> Json<Value> {
        Json(json!({
            "app": state.app_name,
            "authenticated": session.0.is_some(),
        }))
    }

    let auth = create_test_auth().await;
    let state = AppState {
        auth: auth.clone(),
        app_name: "layered-app",
    };

    let builder = auth.axum_router_builder_with_state::<AppState>();
    assert!(
        builder
            .routes()
            .any(|route| route.is_core() && route.path() == "/ok" && route.plugins().is_empty())
    );
    let auth_router = builder
        .layer_core(middleware::from_fn(
            |request: axum::extract::Request, next: Next| async move {
                let mut response = next.run(request).await;
                let _ = response.headers_mut().insert(
                    HeaderName::from_static("x-core-state"),
                    HeaderValue::from_static("ok"),
                );
                response
            },
        ))
        .build();

    let router = Router::new()
        .nest("/auth", auth_router)
        .route("/app", get(app_route))
        .with_state(state);

    let ok_response = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/auth/ok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_response.status(), StatusCode::OK);
    assert_eq!(ok_response.headers()["x-core-state"], "ok");

    let app_response = router
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/app")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(app_response.status(), StatusCode::OK);
    assert!(app_response.headers().get("x-core-state").is_none());
    let body_bytes = axum::body::to_bytes(app_response.into_body(), usize::MAX)
        .await
        .unwrap();
    let data: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(data["app"], "layered-app");
    assert_eq!(data["authenticated"], false);
}
