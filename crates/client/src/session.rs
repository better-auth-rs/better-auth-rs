use serde::Deserialize;
use serde_json::{Map, Value};

/// The authenticated identity returned by `GET /get-session`.
#[derive(Deserialize)]
pub struct SessionData {
    /// Current session, including plugin-defined session fields.
    pub session: Session,
    /// Current public user profile.
    pub user: User,
}

/// Session fields in the default Better Auth HTTP representation.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    /// Session identifier, distinct from the session token.
    pub id: String,
    /// Identifier of the user who owns the session.
    pub user_id: String,
    /// Expiration timestamp as returned by the server.
    pub expires_at: String,
    /// Session token if the server exposes it. Never use this as a signed cookie.
    pub token: Option<String>,
    /// Remaining fields, including plugin data and timestamps.
    #[serde(flatten)]
    pub additional_fields: Map<String, Value>,
}

/// Public user fields. Server-side field policies can omit optional properties.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    /// Unique user identifier.
    pub id: String,
    /// Display name, when provided.
    pub name: Option<String>,
    /// Email address, when provided.
    pub email: Option<String>,
    /// Whether the address has been verified.
    pub email_verified: Option<bool>,
    /// Profile image URL.
    pub image: Option<String>,
    /// Remaining fields, including application and plugin data such as `role` and `banned`.
    #[serde(flatten)]
    pub additional_fields: Map<String, Value>,
}
