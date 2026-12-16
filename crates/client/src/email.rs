use crate::User;
use serde::{Deserialize, Deserializer, Serialize};

/// Input to [`BetterAuthClient::sign_up_email`](crate::BetterAuthClient::sign_up_email).
#[derive(Serialize)]
pub struct SignUpEmail<'a> {
    /// Display name.
    pub name: &'a str,
    /// Email address.
    pub email: &'a str,
    /// Account password.
    pub password: &'a str,
    /// Profile image URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<&'a str>,
    /// Destination after email verification.
    #[serde(rename = "callbackURL", skip_serializing_if = "Option::is_none")]
    pub callback_url: Option<&'a str>,
    /// Set to `Some(false)` to request a non-persistent cookie.
    #[serde(rename = "rememberMe", skip_serializing_if = "Option::is_none")]
    pub remember_me: Option<bool>,
}

impl<'a> SignUpEmail<'a> {
    /// Register with the server's default session and verification options.
    pub fn new(name: &'a str, email: &'a str, password: &'a str) -> Self {
        Self {
            name,
            email,
            password,
            image: None,
            callback_url: None,
            remember_me: None,
        }
    }
}

/// User returned by registration. The server may require verification before sign-in.
#[derive(Deserialize)]
pub struct SignUpResponse {
    /// Public user fields returned by the server.
    pub user: User,
    /// Session token, absent if sign-up did not create a session.
    pub token: Option<String>,
}

/// Input to [`BetterAuthClient::sign_in_email`](crate::BetterAuthClient::sign_in_email).
#[derive(Serialize)]
pub struct SignInEmail<'a> {
    /// Email address.
    pub email: &'a str,
    /// Account password.
    pub password: &'a str,
    /// Destination to return on successful sign-in. The client does not navigate.
    #[serde(rename = "callbackURL", skip_serializing_if = "Option::is_none")]
    pub callback_url: Option<&'a str>,
    /// Set to `Some(false)` to request a non-persistent cookie.
    #[serde(rename = "rememberMe", skip_serializing_if = "Option::is_none")]
    pub remember_me: Option<bool>,
}

impl<'a> SignInEmail<'a> {
    /// Sign in without specifying a redirect or overriding the server's session policy.
    pub fn new(email: &'a str, password: &'a str) -> Self {
        Self {
            email,
            password,
            callback_url: None,
            remember_me: None,
        }
    }
}

/// Result of email sign-in. A challenge must be completed before using the session.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum SignInResponse {
    /// The Two Factor plugin requires another verification step.
    TwoFactorRequired(TwoFactorChallenge),
    /// Password authentication completed without an additional challenge.
    SignedIn {
        /// Public user fields returned by the server.
        user: Box<User>,
        /// Session token, when returned by the server. Cookies are handled separately.
        token: Option<String>,
        /// Whether the server requests navigation to `url`.
        redirect: bool,
        /// Requested callback URL, if any.
        url: Option<String>,
    },
}

/// Second-factor methods currently available to the signing-in user.
pub struct TwoFactorChallenge {
    /// Method names reported by the Two Factor plugin, such as `totp` or `otp`.
    pub methods: Vec<String>,
}

impl<'de> Deserialize<'de> for TwoFactorChallenge {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Challenge {
            two_factor_redirect: bool,
            #[serde(default)]
            two_factor_methods: Vec<String>,
        }

        let challenge = Challenge::deserialize(deserializer)?;
        if !challenge.two_factor_redirect {
            return Err(serde::de::Error::custom("expected a two-factor redirect"));
        }
        Ok(Self {
            methods: challenge.two_factor_methods,
        })
    }
}
