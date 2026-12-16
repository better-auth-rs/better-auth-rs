use serde::Serialize;

/// Start an authorization-code flow with a configured social provider.
#[derive(Serialize)]
pub struct SignInSocial<'a> {
    /// Server-side provider identifier.
    pub provider: &'a str,
    /// Destination after successful authentication.
    #[serde(rename = "callbackURL", skip_serializing_if = "Option::is_none")]
    pub callback_url: Option<&'a str>,
    /// Destination after the first sign-in for a new user.
    #[serde(rename = "newUserCallbackURL", skip_serializing_if = "Option::is_none")]
    pub new_user_callback_url: Option<&'a str>,
    /// Destination if provider authentication fails.
    #[serde(rename = "errorCallbackURL", skip_serializing_if = "Option::is_none")]
    pub error_callback_url: Option<&'a str>,
    #[serde(rename = "disableRedirect")]
    disable_redirect: bool,
}

impl<'a> SignInSocial<'a> {
    /// Ask the server for an authorization URL without navigating automatically.
    pub fn new(provider: &'a str) -> Self {
        Self {
            provider,
            callback_url: None,
            new_user_callback_url: None,
            error_callback_url: None,
            disable_redirect: true,
        }
    }
}
