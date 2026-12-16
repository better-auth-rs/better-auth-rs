#![cfg(not(target_arch = "wasm32"))]
#![expect(
    clippy::panic_in_result_fn,
    reason = "Result propagates fixture and HTTP errors; assertions verify the client contract"
)]

use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode, header},
    response::Redirect,
    routing::{get, post},
};
use better_auth::{
    AuthConfig, BetterAuth,
    integrations::axum::AxumIntegration,
    plugins::{
        EmailPasswordPlugin, SessionManagementPlugin,
        oauth::{OAuthPlugin, OAuthProvider},
    },
};
use better_auth_client::{
    BetterAuthClient, Error, SignInEmail, SignInResponse, SignInSocial, SignUpEmail,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::{net::TcpListener, task::JoinHandle};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const MOUNT: &str = "/gateway/v1/auth";

struct Server {
    url: String,
    client: BetterAuthClient,
    task: JoinHandle<std::io::Result<()>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(routes: impl AsyncFnOnce(&str) -> TestResult<Router>) -> TestResult<Server> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let app = Router::new().nest(MOUNT, routes(&origin).await?);
    let url = format!("{origin}{MOUNT}");
    let client = BetterAuthClient::new(&format!("{url}/"))?;
    let task = tokio::spawn(axum::serve(listener, app).into_future());
    Ok(Server { url, client, task })
}

async fn auth_routes(origin: &str) -> TestResult<Router> {
    let config = AuthConfig::new("rust-client-test-only-secret-with-32-characters")
        .base_url(origin.to_owned())
        .base_path(MOUNT);
    let auth = Arc::new(
        BetterAuth::stateless(config)
            .plugin(
                EmailPasswordPlugin::new()
                    .enable_signup(true)
                    .auto_sign_in(false),
            )
            .plugin(SessionManagementPlugin::new())
            .plugin(
                OAuthPlugin::new()
                    .add_provider("github", OAuthProvider::github("test-id", "test-secret")),
            )
            .build()
            .await?,
    );
    Ok(auth.clone().axum_router().with_state(auth))
}

#[test]
fn request_bodies_distinguish_omitted_options_from_explicit_false() -> TestResult {
    let email = "client@example.com";
    let password = "test-only";
    assert_eq!(
        serde_json::to_value(SignUpEmail::new("Test", email, password))?,
        json!({ "name": "Test", "email": email, "password": password })
    );
    let mut login = SignInEmail::new(email, password);
    login.remember_me = Some(false);
    assert_eq!(
        serde_json::to_value(login)?,
        json!({ "email": email, "password": password, "rememberMe": false })
    );
    let mut social = SignInSocial::new("github");
    social.callback_url = Some("/ok");
    social.error_callback_url = Some("/retry");
    assert_eq!(
        serde_json::to_value(social)?,
        json!({
            "provider": "github", "callbackURL": "/ok", "errorCallbackURL": "/retry",
            "disableRedirect": true,
        })
    );
    Ok(())
}

#[tokio::test]
async fn email_flow_uses_real_signed_cookies_and_isolates_native_clients() -> TestResult {
    let server = serve(auth_routes).await?;
    let client = &server.client;
    let cloned = client.clone();
    let separate = BetterAuthClient::new(&server.url)?;
    let email = "client@example.com";
    let password = "example-passphrase";
    let created = client
        .sign_up_email(SignUpEmail::new("Test", email, password))
        .await?;
    assert!(created.token.is_none());
    assert!(client.get_session().await?.is_none());
    let rejected = client
        .sign_in_email(SignInEmail::new(email, "wrong-password"))
        .await;
    assert!(
        matches!(rejected, Err(Error::Http { status: 401, code: Some(code), .. }) if code == "INVALID_EMAIL_OR_PASSWORD")
    );

    let mut input = SignInEmail::new(email, password);
    input.remember_me = Some(false);
    input.callback_url = Some("/dashboard");
    let SignInResponse::SignedIn {
        user,
        redirect,
        url,
        ..
    } = client.sign_in_email(input).await?
    else {
        return Err("unexpected two-factor challenge".into());
    };
    assert_eq!(created.user.id, user.id);
    assert!(redirect);
    assert_eq!(url.as_deref(), Some("/dashboard"));
    let current = cloned
        .get_session()
        .await?
        .ok_or("missing session after login")?;
    assert_eq!(current.user.email.as_deref(), Some(email));
    assert_eq!(current.session.user_id, user.id);
    assert!(separate.get_session().await?.is_none());
    cloned.sign_out().await?;
    assert!(client.get_session().await?.is_none());
    Ok(())
}

#[tokio::test]
async fn social_login_returns_a_provider_url_without_visiting_it() -> TestResult {
    let server = serve(auth_routes).await?;
    let mut input = SignInSocial::new("github");
    input.callback_url = Some("/ok");
    input.error_callback_url = Some("/retry");
    let url = server.client.sign_in_social(input).await?;
    assert_eq!(url.host_str(), Some("github.com"));
    assert!(
        url.query_pairs()
            .any(|(key, value)| key == "state" && !value.is_empty())
    );
    assert!(server.client.get_session().await?.is_none());
    Ok(())
}

#[tokio::test]
async fn plugin_routes_use_the_same_mount_and_cookie_jar() -> TestResult {
    async fn options() -> impl axum::response::IntoResponse {
        let cookie = format!("state=ready; HttpOnly; Path={MOUNT}");
        (
            [(header::SET_COOKIE, cookie)],
            Json(json!({ "enabled": true })),
        )
    }
    async fn confirm(headers: HeaderMap, Json(body): Json<Value>) -> Json<Value> {
        Json(json!({
            "origin": headers.get(header::ORIGIN).and_then(|h| h.to_str().ok()),
            "hasCookie": headers.get(header::COOKIE).is_some_and(|c| c == "state=ready"),
            "authorization": headers.contains_key(header::AUTHORIZATION),
            "input": body,
        }))
    }
    let server = serve(async |_| {
        Ok(Router::new()
            .route("/options", get(options))
            .route("/plugin/confirm", post(confirm)))
    })
    .await?;
    let options: Value = server.client.get("/options").await?;
    assert_eq!(options, json!({ "enabled": true }));
    let result: Value = server
        .client
        .post("plugin/confirm", &json!({ "accept": true }))
        .await?;
    assert_eq!(
        result,
        json!({
            "origin": server.url.trim_end_matches(MOUNT),
            "hasCookie": true,
            "authorization": false,
            "input": { "accept": true },
        })
    );
    Ok(())
}

#[test]
fn challenge_requires_an_explicit_two_factor_redirect() {
    for payload in [
        json!({ "twoFactorMethods": ["totp"] }),
        json!({ "twoFactorRedirect": false, "twoFactorMethods": ["totp"] }),
    ] {
        assert!(serde_json::from_value::<SignInResponse>(payload).is_err());
    }
}

#[tokio::test]
async fn login_challenge_and_plugin_fields_survive_decoding() -> TestResult {
    let server = serve(async |_| {
        let challenge = json!({ "twoFactorRedirect": true, "twoFactorMethods": ["totp"] });
        let current = json!({
            "session": {
                "id": "s1", "userId": "u1", "expiresAt": "2030-01-01T00:00:00Z",
                "activeTeamId": "t1"
            },
            "user": { "id": "u1", "role": "admin", "banned": false }
        });
        Ok(Router::new()
            .route("/sign-in/email", post(|| async move { Json(challenge) }))
            .route("/get-session", get(|| async move { Json(current) })))
    })
    .await?;
    let response = server
        .client
        .sign_in_email(SignInEmail::new("a@example.com", "test-only"))
        .await?;
    assert!(
        matches!(response, SignInResponse::TwoFactorRequired(challenge) if challenge.methods == ["totp"])
    );
    let data = server
        .client
        .get_session()
        .await?
        .ok_or("missing session")?;
    assert_eq!(
        data.user.additional_fields.get("role"),
        Some(&json!("admin"))
    );
    assert_eq!(
        data.user.additional_fields.get("banned"),
        Some(&json!(false))
    );
    assert_eq!(
        data.session.additional_fields.get("activeTeamId"),
        Some(&json!("t1"))
    );
    Ok(())
}

#[tokio::test]
async fn failures_do_not_look_like_guest_sessions_or_leak_response_bodies() -> TestResult {
    let server = serve(async |_| {
        Ok(Router::new()
            .route(
                "/get-session",
                get(|| async {
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({"code":"DENIED","message":"private detail"})),
                    )
                }),
            )
            .route(
                "/unavailable",
                get(|| async { (StatusCode::BAD_GATEWAY, "unavailable") }),
            )
            .route("/bad-json", get(|| async { "<html>not JSON</html>" }))
            .route(
                "/sign-out",
                post(|| async { Json(json!({"success":false})) }),
            )
            .route(
                "/sign-in/email",
                post(|| async { Redirect::temporary("/unexpected") }),
            )
            .route(
                "/sign-in/social",
                post(|| async { Json(json!({"url":"javascript:void(0)"})) }),
            ))
    })
    .await?;
    let client = &server.client;
    let error = client
        .get_session()
        .await
        .err()
        .ok_or("401 was swallowed")?;
    assert!(!format!("{error:?} {error}").contains("private detail"));
    assert!(
        matches!(error, Error::Http { status:401, message: Some(message), .. } if message == "private detail")
    );
    assert!(matches!(
        client.get::<Value>("unavailable").await,
        Err(Error::Http {
            status: 502,
            code: None,
            ..
        })
    ));
    assert!(matches!(
        client.get::<Value>("bad-json").await,
        Err(Error::Decode(_))
    ));
    assert!(matches!(
        client.sign_out().await,
        Err(Error::SignOutRejected)
    ));
    assert!(matches!(
        client
            .sign_in_email(SignInEmail::new("test@example.com", "test-only"))
            .await,
        Err(Error::Http { status: 307, .. })
    ));
    assert!(matches!(
        client.sign_in_social(SignInSocial::new("github")).await,
        Err(Error::InvalidRedirectUrl)
    ));
    Ok(())
}

#[tokio::test]
async fn invalid_mounts_and_path_escapes_are_rejected_before_io() -> TestResult {
    for base in [
        "/auth",
        "ftp://example.org",
        "https://key:password@example.org/auth",
        "https://example.org/auth?q",
        "https://example.org/auth#fragment",
    ] {
        assert!(matches!(
            BetterAuthClient::new(base),
            Err(Error::InvalidBaseUrl)
        ));
    }
    let client = BetterAuthClient::new("http://127.0.0.1:1/sub/auth")?;
    for path in [
        "",
        "/",
        "//127.0.0.1",
        "http://127.0.0.1/",
        "/../secrets",
        "path/./other",
        "a//b",
        "a\\b",
        "%2e%2E/secret",
        "a%2fb",
        "a?query",
        "a#fragment",
    ] {
        assert!(
            matches!(client.get::<Value>(path).await, Err(Error::InvalidPath)),
            "{path}"
        );
    }
    Ok(())
}
