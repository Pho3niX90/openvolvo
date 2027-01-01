//! Protocol error taxonomy.
//!
//! No variant carries a raw upstream message: the free-text variants hold text written by this
//! library, and the one upstream word that is kept (`invoke_status`) is filtered on display.

use thiserror::Error;

/// Convenience result alias for `openvolvo-protocol`.
pub type Result<T> = std::result::Result<T, ProtocolError>;

/// Errors produced while building requests, talking to Volvo, or decoding answers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    /// The authorization code or refresh token is no longer valid: the owner has to sign in again.
    #[error("the authorization code or refresh token was refused; sign in again")]
    InvalidGrant,

    /// The access token was refused. Refresh it, or sign in again.
    #[error("access token expired or not accepted")]
    Unauthorized,

    /// The operator's own credentials (`vcc-api-key`, client id, or client secret) were refused.
    /// This says nothing about the vehicle owner's sign-in.
    #[error("the application's API key or client credentials are missing or were refused")]
    NotConfigured,

    /// Too many calls. Wait before making another.
    #[error("rate limited{}", retry_hint(*.retry_after_secs))]
    RateLimited { retry_after_secs: Option<u64> },

    /// The vehicle, region, or granted scopes do not offer this.
    #[error("not supported for this vehicle, region, or set of granted scopes")]
    NotSupported,

    /// Volvo could not reach the vehicle.
    #[error("the vehicle could not be reached")]
    VehicleUnreachable,

    /// The command was definitely not carried out.
    #[error("the command was rejected ({})", safe_word(.invoke_status))]
    CommandRejected { invoke_status: String },

    /// A command or single-use token request may have been carried out, but nothing confirms it.
    /// Never repeat a command on this error without checking the vehicle first.
    #[error("the outcome is unknown: the request may have been carried out")]
    OutcomeUnknown,

    /// Invalid caller input or configuration.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// A response did not have the expected shape.
    #[error("decode error: {0}")]
    Decode(String),

    /// The request did not complete (DNS, TCP, TLS, or timeout).
    #[error("transport error: {0}")]
    Transport(String),

    /// Any other HTTP status.
    #[error("unexpected HTTP status {0}")]
    HttpStatus(u16),
}

impl ProtocolError {
    pub fn input(message: impl Into<String>) -> Self {
        Self::InvalidInput(message.into())
    }

    /// A rejection with the upstream status word, kept only when it looks like one.
    #[must_use]
    pub fn rejected(invoke_status: &str) -> Self {
        Self::CommandRejected {
            invoke_status: safe_word(invoke_status).to_owned(),
        }
    }

    /// Stable machine-readable name of the variant, for logs and reports.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidGrant => "invalid_grant",
            Self::Unauthorized => "unauthorized",
            Self::NotConfigured => "not_configured",
            Self::RateLimited { .. } => "rate_limited",
            Self::NotSupported => "not_supported",
            Self::VehicleUnreachable => "vehicle_unreachable",
            Self::CommandRejected { .. } => "command_rejected",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::InvalidInput(_) => "invalid_input",
            Self::Decode(_) => "decode",
            Self::Transport(_) => "transport",
            Self::HttpStatus(_) => "http_status",
        }
    }
}

fn retry_hint(secs: Option<u64>) -> String {
    secs.map(|s| format!("; retry after {s}s"))
        .unwrap_or_default()
}

/// An upstream status word, or a placeholder when it is anything but a short constant.
fn safe_word(word: &str) -> &str {
    let constant = |b: u8| b.is_ascii_uppercase() || b == b'_';
    if !word.is_empty() && word.len() <= 48 && word.bytes().all(constant) {
        word
    } else {
        "UNRECOGNISED"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_never_repeats_an_upstream_message() {
        let raw = "token eyJhbGciOi for YV1ABCDEFG1234567 refused";
        let direct = ProtocolError::CommandRejected {
            invoke_status: raw.into(),
        };
        assert_eq!(
            direct.to_string(),
            "the command was rejected (UNRECOGNISED)"
        );
        assert!(!format!("{:?}", ProtocolError::rejected(raw)).contains("YV1"));
        assert!(
            ProtocolError::rejected("NOT_ALLOWED_PRIVACY_ENABLED")
                .to_string()
                .contains("NOT_ALLOWED_PRIVACY_ENABLED")
        );
    }

    #[test]
    fn rate_limit_display_includes_the_wait_when_known() {
        let limited = |retry_after_secs| ProtocolError::RateLimited { retry_after_secs };
        assert_eq!(
            limited(Some(30)).to_string(),
            "rate limited; retry after 30s"
        );
        assert_eq!(limited(None).to_string(), "rate limited");
    }
}
