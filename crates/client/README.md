# Better Auth Rust client

`better-auth-client` calls a Better Auth server from native Rust or a browser Wasm app. It does not link the server, database adapters or provider secrets. While the crate is unpublished, use a path dependency pointing to `crates/client` in this checkout.

Pass the **full auth mount** including any reverse proxy prefix. For example, `https://example.org/gateway/auth` sends session requests to `https://example.org/gateway/auth/get-session`.

```rust,no_run
use better_auth_client::{BetterAuthClient, Error, SignInEmail, SignInResponse};

async fn sign_in(email: &str, password: &str) -> Result<(), Error> {
    let auth = BetterAuthClient::new("https://example.org/gateway/auth")?;
    let mut input = SignInEmail::new(email, password);
    input.remember_me = Some(false);
    match auth.sign_in_email(input).await? {
        SignInResponse::SignedIn { .. } => {
            if let Some(current) = auth.get_session().await? {
                // Use the profile for display. Authorization stays on the server.
                let _name = current.user.name;
            }
            auth.sign_out().await?;
        }
        SignInResponse::TwoFactorRequired(challenge) => {
            // Present challenge.methods and complete the chosen verification
            // endpoint with this same client before loading a session.
            let _methods = challenge.methods;
        }
    }
    Ok(())
}
```

`sign_up_email` can return a user without a session when verification is required. `get_session` returns `Ok(None)` for JSON `null`. A non-2xx response is `Error::Http` with its status and optional Better Auth `code` and `message`, even if a gateway returned a non-JSON error page. Treat messages and tokens as sensitive.

## Session ownership

- **Native:** use a Tokio runtime. Each new client owns an in-memory cookie jar. Clones share it. Native TLS is the default; use `default-features = false, features = ["rustls"]` for Rustls.
- **Browser:** build for `wasm32-unknown-unknown` with `wasm-bindgen`. Window Fetch uses `credentials: include` and `cache: no-store`. The browser owns the cookies, including HttpOnly cookies. Cross-origin deployments need credentialed CORS, trusted origins and compatible cookie attributes.

Use HTTPS outside local development. Requests time out after ten seconds and never follow HTTP redirects. Dropping an in-flight browser request aborts Fetch.

## Social sign-in

```rust,no_run
# async fn start(auth: &better_auth_client::BetterAuthClient) -> Result<(), better_auth_client::Error> {
use better_auth_client::SignInSocial;

let mut input = SignInSocial::new("github");
input.callback_url = Some("https://app.example.org/");
input.error_callback_url = Some("https://app.example.org/login");
let authorization_url = auth.sign_in_social(input).await?;
# let _ = authorization_url;
# Ok(())
# }
```

The client sends `disableRedirect: true`. Check the returned provider URL against your expected providers, then navigate the initiating browser to it. The server handles the callback and token exchange. A native client's cookie jar is not shared with an external browser; opening a URL there does not transfer the session to the native app.

## Plugin endpoints

`User` and `Session` retain extra fields in `additional_fields`. For custom payloads or plugin endpoints, use `get` and `post` with your own Serde types. Paths are relative to the auth mount and accept only nonempty URL-unreserved segments, with an optional leading slash. Absolute URLs, `.`/`..`, percent escapes, queries and fragments are rejected.

```rust,no_run
# async fn plugin(auth: &better_auth_client::BetterAuthClient) -> Result<(), better_auth_client::Error> {
use serde_json::{Value, json};

let sessions: Vec<Value> = auth.get("/list-sessions").await?;
let result: Value = auth.post("revoke-other-sessions", &json!({})).await?;
# let _ = (sessions, result);
# Ok(())
# }
```
