use std::fmt;

use openvolvo_protocol::{DEFAULT_API_BASE_URL, DEFAULT_AUTH_BASE_URL};

/// The operator's own credentials from the Volvo Cars developer portal, and where to send them.
#[derive(Clone, PartialEq, Eq)]
pub struct VolvoClientConfig {
    /// `vcc-api-key` of the application.
    pub vcc_api_key: String,
    /// The application's other key. Reads move to it when the first one is refused, so that
    /// keys can be rotated without an interruption.
    pub vcc_api_key_secondary: Option<String>,
    pub client_id: String,
    pub client_secret: String,
    /// Also the expected issuer of ID tokens.
    pub auth_base_url: String,
    pub api_base_url: String,
}

impl VolvoClientConfig {
    /// Configuration for Volvo's production servers.
    #[must_use]
    pub fn new(
        vcc_api_key: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        Self {
            vcc_api_key: vcc_api_key.into(),
            vcc_api_key_secondary: None,
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            auth_base_url: DEFAULT_AUTH_BASE_URL.to_owned(),
            api_base_url: DEFAULT_API_BASE_URL.to_owned(),
        }
    }
}

impl fmt::Debug for VolvoClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VolvoClientConfig")
            .field("vcc_api_key", &"***")
            .field(
                "vcc_api_key_secondary",
                &self.vcc_api_key_secondary.as_ref().map(|_| "***"),
            )
            .field("client_id", &"***")
            .field("client_secret", &"***")
            .field("auth_base_url", &self.auth_base_url)
            .field("api_base_url", &self.api_base_url)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_no_credentials() {
        let config = VolvoClientConfig {
            vcc_api_key_secondary: Some("second-key".into()),
            ..VolvoClientConfig::new("first-key", "the-id", "the-secret")
        };
        let debug = format!("{config:?}");
        for leak in ["first-key", "second-key", "the-id", "the-secret"] {
            assert!(!debug.contains(leak), "{debug}");
        }
        assert!(debug.contains(DEFAULT_API_BASE_URL));
    }
}
