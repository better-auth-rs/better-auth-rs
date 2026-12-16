#![doc = include_str!("../README.md")]

mod email;
mod error;
mod session;
mod social;
mod transport;

pub use email::{SignInEmail, SignInResponse, SignUpEmail, SignUpResponse, TwoFactorChallenge};
pub use error::Error;
pub use session::{Session, SessionData, User};
pub use social::SignInSocial;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use transport::{Request, Transport};
use url::Url;

/// A client for one Better Auth mount, including any gateway path prefix.
///
/// Clones share the same session. On native targets create a separate client per user;
/// on the web all clients use the browser's cookie store.
#[derive(Clone)]
pub struct BetterAuthClient {
    base_url: Url,
    http: transport::Client,
}

impl BetterAuthClient {
    /// Connect to the full mount URL, e.g. `https://example.org/api/auth`.
    /// No path is appended automatically and no request is sent until a method is awaited.
    ///
    /// # Errors
    /// Rejects non-HTTP(S) URLs, credentials, query strings and fragments. Native HTTP
    /// initialization can also fail, for example when loading TLS configuration.
    pub fn new(base_url: &str) -> Result<Self, Error> {
        let base_url = http_url(base_url)
            .filter(|url| url.query().is_none() && url.fragment().is_none())
            .ok_or(Error::InvalidBaseUrl)?;
        Ok(Self {
            base_url,
            http: transport::Client::new()?,
        })
    }

    /// Register with email and password. The server decides whether to start a session.
    ///
    /// # Errors
    /// Returns the server rejection, transport or response decoding error.
    pub async fn sign_up_email(&self, input: SignUpEmail<'_>) -> Result<SignUpResponse, Error> {
        self.post("sign-up/email", &input).await
    }

    /// Sign in with email and password. A second-factor challenge is not a session.
    ///
    /// # Errors
    /// Returns the server rejection, transport or response decoding error.
    pub async fn sign_in_email(&self, input: SignInEmail<'_>) -> Result<SignInResponse, Error> {
        self.post("sign-in/email", &input).await
    }

    /// Start provider sign-in without automatically navigating or following a redirect.
    /// Open the returned URL in the same browser that initiated the request.
    ///
    /// # Errors
    /// Also rejects missing or non-HTTP(S) authorization URLs.
    pub async fn sign_in_social(&self, input: SignInSocial<'_>) -> Result<Url, Error> {
        #[derive(Deserialize)]
        struct Authorization {
            url: String,
        }
        let response: Authorization = self.post("sign-in/social", &input).await?;
        http_url(&response.url).ok_or(Error::InvalidRedirectUrl)
    }

    /// Return the current session, or `None` for a successful JSON `null` response.
    ///
    /// # Errors
    /// A failed request (including HTTP 401) or malformed response is never a guest session.
    pub async fn get_session(&self) -> Result<Option<SessionData>, Error> {
        self.get("get-session").await
    }

    /// End the current cookie session.
    ///
    /// # Errors
    /// Returns an error unless the server acknowledges success.
    pub async fn sign_out(&self) -> Result<(), Error> {
        #[derive(Deserialize)]
        struct SignOut {
            success: bool,
        }
        let result: SignOut = self.post("sign-out", &serde_json::json!({})).await?;
        if !result.success {
            return Err(Error::SignOutRejected);
        }
        Ok(())
    }

    /// GET a plugin's JSON response, relative to the configured auth mount.
    /// The optional leading slash does not reset the mount path.
    ///
    /// # Errors
    /// Rejects non-route paths and propagates HTTP, transport and JSON errors.
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, Error> {
        self.execute(path, Request::Get).await
    }

    /// POST a JSON body to a plugin route using the same cookie session as built-in methods.
    ///
    /// # Errors
    /// Rejects non-route paths and propagates HTTP, transport and JSON errors.
    pub async fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &(impl Serialize + ?Sized),
    ) -> Result<T, Error> {
        let body = serde_json::to_string(body).map_err(Error::Encode)?;
        self.execute(path, Request::Post(body)).await
    }

    fn endpoint(&self, path: &str) -> Result<Url, Error> {
        // Do not use URL resolution here: an absolute path or authority could send
        // the caller's credentials to a different service.
        let parts = path.strip_prefix('/').unwrap_or(path).split('/');
        if parts.clone().any(|part| {
            matches!(part, "" | "." | "..")
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        }) {
            return Err(Error::InvalidPath);
        }
        let mut url = self.base_url.clone();
        let _ = url
            .path_segments_mut()
            .map_err(|_| Error::InvalidBaseUrl)?
            .pop_if_empty()
            .extend(parts);
        Ok(url)
    }

    async fn execute<T: DeserializeOwned>(&self, path: &str, request: Request) -> Result<T, Error> {
        let response = self.http.send(self.endpoint(path)?, request).await?;
        if !(200..300).contains(&response.status) {
            return Err(Error::http(response.status, &response.body));
        }
        serde_json::from_slice(&response.body).map_err(Error::Decode)
    }
}

fn http_url(input: &str) -> Option<Url> {
    Url::parse(input).ok().filter(|url| {
        matches!(url.scheme(), "https" | "http")
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
    })
}
