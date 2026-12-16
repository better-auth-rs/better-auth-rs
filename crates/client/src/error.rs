use std::fmt;

/// Failures reported by the Better Auth client. Formatting never includes a request
/// URL, credentials, the server's message or the response body.
#[derive(thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The base URL must be an absolute HTTP(S) mount without credentials, query or fragment.
    #[error("invalid Better Auth base URL")]
    InvalidBaseUrl,
    /// A route must contain only unreserved path segments, not a URL or query string.
    #[error("invalid Better Auth endpoint path")]
    InvalidPath,
    /// The provider response did not contain a usable HTTP(S) authorization URL.
    #[error("invalid Better Auth authorization URL")]
    InvalidRedirectUrl,
    /// The server explicitly returned `success: false` for sign-out.
    #[error("Better Auth did not confirm sign-out")]
    SignOutRejected,
    /// The request payload could not be serialized.
    #[error("could not encode the Better Auth request")]
    Encode(#[source] serde_json::Error),
    /// A successful HTTP response did not match the expected JSON shape.
    #[error("could not decode the Better Auth response")]
    Decode(#[source] serde_json::Error),
    /// The request timed out, including while reading the response.
    #[error("Better Auth request timed out")]
    Timeout,
    /// The HTTP client or browser could not complete the request.
    #[error("Better Auth transport failed")]
    Transport(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// A non-success HTTP status, even when the response is not JSON.
    #[error("Better Auth returned HTTP {status}")]
    Http {
        /// HTTP response status.
        status: u16,
        /// Stable Better Auth code, when sent by the server.
        code: Option<String>,
        /// Untrusted server message. Do not log it indiscriminately.
        message: Option<String>,
    },
}

impl Error {
    pub(crate) fn http(status: u16, body: &[u8]) -> Self {
        let payload = serde_json::from_slice::<serde_json::Value>(body).ok();
        let field = |name: &str| payload.as_ref()?.get(name)?.as_str().map(str::to_owned);
        Self::Http {
            status,
            code: field("code"),
            message: field("message"),
        }
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
