//! Volvo ID sign-in (OAuth 2.0 authorization code with PKCE, OpenID Connect).
//!
//! Volvo ID rotates refresh tokens: each refresh answers with a new one, and the one that was
//! used stops working. Store the new token before doing anything else, and never refresh the
//! same session from two places at once.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::error::{ProtocolError, Result};

/// Volvo ID. This is also the issuer (`iss`) of its ID tokens.
pub const DEFAULT_AUTH_BASE_URL: &str = "https://auth.volvocars.com/realms/volvocars";

/// The gateway of the Connected Vehicle, Energy, and Location APIs.
pub const DEFAULT_API_BASE_URL: &str = "https://api.volvocars.com";

/// Everything the read-only calls of this library need. `location:read` is a restricted scope
/// that Volvo has to approve for a published application.
pub const READ_SCOPES: &[&str] = &[
    "openid",
    "location:read",
    "energy:state:read",
    "energy:capability:read",
    "conve:vehicle_relation",
    "conve:odometer_status",
    "conve:fuel_status",
    "conve:battery_charge_level",
    "conve:engine_status",
    "conve:trip_statistics",
    "conve:doors_status",
    "conve:lock_status",
    "conve:windows_status",
    "conve:tyre_status",
    "conve:commands",
];

/// What the remote commands need on top of [`READ_SCOPES`].
pub const CONTROL_SCOPES: &[&str] = &[
    "conve:lock",
    "conve:unlock",
    "conve:climatization_start_stop",
    "conve:engine_start_stop",
    "conve:honk_flash",
];

/// Clock difference with Volvo ID that an ID token's `exp` is allowed.
const ID_TOKEN_SKEW_SECS: u64 = 60;

/// The space-separated `scope` parameter for reading, and for commands if asked.
#[must_use]
pub fn requested_scope(include_controls: bool) -> String {
    let controls: &[&str] = if include_controls {
        CONTROL_SCOPES
    } else {
        &[]
    };
    [READ_SCOPES, controls].concat().join(" ")
}

/// PKCE `S256` code challenge for a verifier (RFC 7636, section 4.2).
#[must_use]
pub fn pkce_challenge_s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Lower-case hex SHA-256, for example to store an OAuth `state` without the value itself.
#[must_use]
pub fn sha256_hex(input: &str) -> String {
    Sha256::digest(input.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Check a base URL and drop its trailing slashes.
///
/// Only `https` is accepted, except for plain `http` to a loopback address (for tests): tokens
/// and API keys are sent to this host.
pub fn normalize_base_url(url: &str) -> Result<String> {
    let bad = |why: &str| Err(ProtocolError::input(format!("base URL {why}")));
    let url = url.trim().trim_end_matches('/');
    let Some((scheme, rest)) = url.split_once("://") else {
        return bad("must start with https://");
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty()
        || url.contains(|c: char| matches!(c, '?' | '#' | '@' | '\\') || !c.is_ascii_graphic())
    {
        return bad("must be a plain host and path");
    }
    match scheme {
        "https" => Ok(url.to_owned()),
        "http" if is_loopback(authority) => Ok(url.to_owned()),
        _ => bad("must use https"),
    }
}

fn is_loopback(authority: &str) -> bool {
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    };
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

/// Percent-encode everything but the unreserved characters of RFC 3986.
#[must_use]
pub fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Input of [`build_authorize_url`].
#[derive(Clone, Copy)]
pub struct AuthorizeParams<'a> {
    /// Usually [`DEFAULT_AUTH_BASE_URL`].
    pub auth_base_url: &'a str,
    pub client_id: &'a str,
    /// Must be registered for the application in the developer portal, character for character.
    pub redirect_uri: &'a str,
    /// Space-separated scopes, see [`requested_scope`].
    pub scope: &'a str,
    /// Unguessable value that has to come back with the authorization code.
    pub state: &'a str,
    /// See [`pkce_challenge_s256`].
    pub code_challenge: &'a str,
}

/// The address to send the vehicle owner to.
pub fn build_authorize_url(params: &AuthorizeParams<'_>) -> Result<String> {
    let base = normalize_base_url(params.auth_base_url)?;
    for (name, value) in [
        ("client_id", params.client_id),
        ("redirect_uri", params.redirect_uri),
        ("scope", params.scope),
        ("state", params.state),
    ] {
        if value.trim().is_empty() {
            return Err(ProtocolError::input(format!("{name} is empty")));
        }
    }
    if !params.redirect_uri.contains("://")
        || params
            .redirect_uri
            .contains(|c: char| c == '#' || !c.is_ascii_graphic())
    {
        return Err(ProtocolError::input(
            "redirect_uri must be an absolute URL without a fragment",
        ));
    }
    let challenge_ok = params.code_challenge.len() == 43
        && params
            .code_challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if !challenge_ok {
        return Err(ProtocolError::input(
            "code_challenge is not an S256 challenge",
        ));
    }
    let query = [
        ("response_type", "code"),
        ("client_id", params.client_id),
        ("redirect_uri", params.redirect_uri),
        ("scope", params.scope),
        ("state", params.state),
        ("code_challenge", params.code_challenge),
        ("code_challenge_method", "S256"),
    ]
    .map(|(key, value)| format!("{key}={}", percent_encode(value)))
    .join("&");
    Ok(format!("{base}/protocol/openid-connect/auth?{query}"))
}

/// Answer of the token endpoint.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    /// The refresh token to use from now on. When a refresh answers without one, the previous
    /// token stays in use.
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub id_token: Option<String>,
    #[serde(default)]
    pub token_type: Option<String>,
    /// Lifetime of the access token in seconds.
    #[serde(default)]
    pub expires_in: Option<u64>,
    /// Lifetime of the refresh token in seconds, where Volvo ID gives it.
    #[serde(default)]
    pub refresh_expires_in: Option<u64>,
    /// The scopes that were granted, which can be fewer than were asked for.
    #[serde(default)]
    pub scope: Option<String>,
}

impl TokenResponse {
    /// Read the body of a successful answer. Empty tokens count as absent.
    pub fn from_json(body: &[u8]) -> Result<Self> {
        let mut tokens: Self = serde_json::from_slice(body)
            .map_err(|_| ProtocolError::Decode("token response".into()))?;
        if tokens.access_token.is_empty() {
            return Err(ProtocolError::Decode(
                "token response has no access token".into(),
            ));
        }
        tokens.refresh_token = tokens.refresh_token.filter(|t| !t.is_empty());
        tokens.id_token = tokens.id_token.filter(|t| !t.is_empty());
        Ok(tokens)
    }

    /// Whether `scope` was granted. `None` when the answer did not list the scopes.
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> Option<bool> {
        let granted = self.scope.as_deref()?;
        Some(granted.split_whitespace().any(|s| s == scope))
    }
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"***")
            .field("refresh_token", &self.refresh_token.as_ref().map(|_| "***"))
            .field("id_token", &self.id_token.as_ref().map(|_| "***"))
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// Who signed in, read from a validated ID token.
#[derive(Clone, PartialEq, Eq)]
pub struct IdTokenClaims {
    /// Stable identifier of the Volvo ID. Use this, not the email address, as a key.
    pub sub: String,
    pub email: Option<String>,
    pub preferred_username: Option<String>,
    pub iss: String,
    pub aud: Vec<String>,
    pub azp: Option<String>,
    /// Unix seconds.
    pub exp: u64,
}

impl fmt::Debug for IdTokenClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdTokenClaims")
            .field("sub", &"***")
            .field("email", &self.email.as_ref().map(|_| "***"))
            .field("iss", &self.iss)
            .field("exp", &self.exp)
            .finish_non_exhaustive()
    }
}

/// Validate the claims of an ID token (OpenID Connect Core 1.0, section 3.1.3.7).
///
/// **The signature is not verified.** That is allowed only for a token received directly from
/// the token endpoint over TLS. Never call this on a token that came from a browser or client.
pub fn validate_id_token_claims(
    id_token: &str,
    expected_issuer: &str,
    expected_client_id: &str,
    now_unix_secs: u64,
) -> Result<IdTokenClaims> {
    let refused = |why: &str| ProtocolError::Decode(format!("ID token {why}"));
    if expected_issuer.is_empty() || expected_client_id.is_empty() {
        return Err(ProtocolError::input(
            "expected issuer or client id is empty",
        ));
    }
    let claims = id_token_payload(id_token).ok_or_else(|| refused("is malformed"))?;
    let text = |key: &str| {
        claims
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    };

    let iss = text("iss")
        .filter(|iss| iss == expected_issuer)
        .ok_or_else(|| refused("has an unexpected issuer"))?;

    let aud: Vec<String> = match claims.get("aud") {
        Some(Value::String(one)) => vec![one.clone()],
        Some(Value::Array(many)) => many
            .iter()
            .map(|one| one.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(|| refused("has a malformed audience"))?,
        _ => return Err(refused("has no audience")),
    };
    let azp = match claims.get("azp") {
        None | Some(Value::Null) => None,
        Some(Value::String(azp)) => Some(azp.clone()),
        Some(_) => return Err(refused("has a malformed authorized party")),
    };
    let azp_ok = match azp.as_deref() {
        Some(azp) => azp == expected_client_id,
        // With several audiences, only `azp` says which of them asked for the token.
        None => aud.len() == 1,
    };
    if !aud.iter().any(|one| one == expected_client_id) || !azp_ok {
        return Err(refused("was issued to another application"));
    }

    let exp = claims
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or_else(|| refused("has no valid expiry"))?;
    if exp.saturating_add(ID_TOKEN_SKEW_SECS) <= now_unix_secs {
        return Err(refused("has expired"));
    }

    Ok(IdTokenClaims {
        sub: text("sub").ok_or_else(|| refused("has no subject"))?,
        email: text("email"),
        preferred_username: text("preferred_username"),
        iss,
        aud,
        azp,
        exp,
    })
}

fn id_token_payload(id_token: &str) -> Option<serde_json::Map<String, Value>> {
    let mut parts = id_token.trim().split('.');
    let (Some(_), Some(payload), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

/// Map an unsuccessful token response (RFC 6749, section 5.2) to an error.
///
/// Only `invalid_grant` ends the owner's sign-in. Trouble with the application's own
/// credentials is [`ProtocolError::NotConfigured`], so an operator mistake never looks like
/// every owner having to sign in again.
#[must_use]
pub fn classify_token_error(status: u16, body: &[u8], retry_after: Option<u64>) -> ProtocolError {
    #[derive(Deserialize)]
    struct OAuthError {
        error: String,
    }

    if status == 429 {
        return ProtocolError::RateLimited {
            retry_after_secs: retry_after,
        };
    }
    if matches!(status, 400 | 401) {
        let error = serde_json::from_slice::<OAuthError>(body).map(|e| e.error);
        match error.as_deref() {
            Ok("invalid_grant") => return ProtocolError::InvalidGrant,
            Ok("invalid_client" | "unauthorized_client") => return ProtocolError::NotConfigured,
            _ => {}
        }
    }
    ProtocolError::HttpStatus(status)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use serde_json::json;

    use super::*;

    const ISSUER: &str = DEFAULT_AUTH_BASE_URL;
    const CLIENT: &str = "test-client";
    const NOW: u64 = 1_800_000_000;

    fn token(claims: &Value) -> String {
        let part = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
        format!("{}.{}.c2ln", part(&json!({"alg": "RS256"})), part(claims))
    }

    fn claims() -> Value {
        json!({
            "iss": ISSUER, "aud": CLIENT, "azp": CLIENT, "sub": "subject-1",
            "exp": NOW + 300, "email": "driver@example.test", "preferred_username": "driver",
        })
    }

    fn check(claims: &Value) -> Result<IdTokenClaims> {
        validate_id_token_claims(&token(claims), ISSUER, CLIENT, NOW)
    }

    fn with(key: &str, value: Value) -> Value {
        let mut all = claims();
        all[key] = value;
        all
    }

    fn without(key: &str) -> Value {
        let mut all = claims();
        all.as_object_mut().unwrap().remove(key);
        all
    }

    fn params<'a>(challenge: &'a str) -> AuthorizeParams<'a> {
        AuthorizeParams {
            auth_base_url: DEFAULT_AUTH_BASE_URL,
            client_id: CLIENT,
            redirect_uri: "https://app.example.test/callback?x=1",
            scope: "openid conve:lock",
            state: "st&te",
            code_challenge: challenge,
        }
    }

    #[test]
    fn pkce_matches_rfc_7636_appendix_b() {
        assert_eq!(
            pkce_challenge_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn sha256_hex_matches_the_fips_vector() {
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn scopes_are_complete_and_distinct() {
        assert_eq!((READ_SCOPES.len(), CONTROL_SCOPES.len()), (15, 5));
        let all: HashSet<_> = READ_SCOPES.iter().chain(CONTROL_SCOPES).collect();
        assert_eq!(all.len(), 20);
        assert!(!requested_scope(false).contains("unlock"));
        assert_eq!(requested_scope(true).split(' ').count(), 20);
    }

    #[test]
    fn authorize_url_is_encoded_and_complete() {
        let challenge = pkce_challenge_s256("verifier");
        let url = build_authorize_url(&params(&challenge)).unwrap();
        assert_eq!(
            url,
            format!(
                "https://auth.volvocars.com/realms/volvocars/protocol/openid-connect/auth\
                 ?response_type=code&client_id=test-client\
                 &redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback%3Fx%3D1\
                 &scope=openid%20conve%3Alock&state=st%26te\
                 &code_challenge={challenge}&code_challenge_method=S256"
            )
        );
    }

    #[test]
    fn authorize_url_refuses_bad_input() {
        let challenge = pkce_challenge_s256("verifier");
        let good = params(&challenge);
        for bad in [
            AuthorizeParams { state: " ", ..good },
            AuthorizeParams {
                client_id: "",
                ..good
            },
            AuthorizeParams {
                redirect_uri: "/callback",
                ..good
            },
            AuthorizeParams {
                redirect_uri: "https://a.test/#frag",
                ..good
            },
            AuthorizeParams {
                code_challenge: "plain",
                ..good
            },
            AuthorizeParams {
                auth_base_url: "http://auth.example.test",
                ..good
            },
        ] {
            assert!(matches!(
                build_authorize_url(&bad),
                Err(ProtocolError::InvalidInput(_))
            ));
        }
    }

    #[test]
    fn base_url_is_https_or_loopback_only() {
        for (given, kept) in [
            ("https://api.example.test/", "https://api.example.test"),
            ("http://127.0.0.1:8080/x/", "http://127.0.0.1:8080/x"),
            ("http://[::1]:80", "http://[::1]:80"),
            ("http://localhost", "http://localhost"),
        ] {
            assert_eq!(normalize_base_url(given).unwrap(), kept);
        }
        for bad in [
            "",
            "api.example.test",
            "https://",
            "http://api.example.test",
            "http://localhost@evil.test",
            "http://127.0.0.1.evil.test",
            "http://localhost:80.evil.test",
            "https://a.test?x=1",
            "https://a.test/\nb",
            "ftp://localhost",
        ] {
            assert!(normalize_base_url(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn valid_id_token_is_read() {
        let read = check(&claims()).unwrap();
        assert_eq!(read.sub, "subject-1");
        assert_eq!(read.email.as_deref(), Some("driver@example.test"));
        assert_eq!(read.preferred_username.as_deref(), Some("driver"));
        assert_eq!((read.iss.as_str(), read.exp), (ISSUER, NOW + 300));
        assert_eq!(
            (read.aud, read.azp.as_deref()),
            (vec![CLIENT.into()], Some(CLIENT))
        );
        assert!(check(&without("azp")).is_ok());
        assert_eq!(check(&without("email")).unwrap().email, None);
    }

    #[test]
    fn id_token_issuer_must_match_exactly() {
        assert!(check(&with("iss", json!("https://evil.test"))).is_err());
        assert!(check(&with("iss", json!(format!("{ISSUER}/")))).is_err());
        assert!(check(&without("iss")).is_err());
    }

    #[test]
    fn id_token_audience_and_authorized_party_are_enforced() {
        let many = json!(["account", CLIENT]);
        assert!(check(&with("aud", many.clone())).is_ok(), "azp names us");
        let mut shared = with("aud", many);
        shared.as_object_mut().unwrap().remove("azp");
        assert!(check(&shared).is_err(), "several audiences need azp");
        shared["aud"] = json!([CLIENT]);
        assert!(check(&shared).is_ok(), "a list of one is not shared");

        for bad in [
            with("aud", json!("other")),
            with("aud", json!(["a", "b"])),
            with("aud", json!([])),
            with("aud", json!([CLIENT, 5])),
            with("azp", json!("other")),
            with("azp", json!(7)),
            without("aud"),
        ] {
            assert!(check(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn id_token_expiry_has_sixty_seconds_of_skew() {
        assert!(check(&with("exp", json!(NOW - 59))).is_ok());
        assert!(check(&with("exp", json!(NOW - 60))).is_err());
        assert!(check(&with("exp", json!("soon"))).is_err());
        assert!(check(&without("exp")).is_err());
    }

    #[test]
    fn id_token_needs_a_subject_and_a_sound_shape() {
        assert!(check(&without("sub")).is_err());
        assert!(check(&with("sub", json!("  "))).is_err());
        for bad in [
            "",
            "a.b",
            "a.b.c.d",
            "a.!!.c",
            &format!("a.{}.c", URL_SAFE_NO_PAD.encode("[1]")),
        ] {
            assert!(validate_id_token_claims(bad, ISSUER, CLIENT, NOW).is_err());
        }
        assert!(validate_id_token_claims(&token(&claims()), ISSUER, "", NOW).is_err());
    }

    #[test]
    fn token_refusals_are_told_apart() {
        let of = |status, body: &str| classify_token_error(status, body.as_bytes(), Some(9));
        assert_eq!(
            of(
                400,
                r#"{"error":"invalid_grant","error_description":"Token is not active"}"#
            ),
            ProtocolError::InvalidGrant
        );
        for (status, error) in [(401, "invalid_client"), (400, "unauthorized_client")] {
            assert_eq!(
                of(status, &format!(r#"{{"error":"{error}"}}"#)),
                ProtocolError::NotConfigured
            );
        }
        assert_eq!(
            of(429, ""),
            ProtocolError::RateLimited {
                retry_after_secs: Some(9)
            }
        );
        // A failing server must not end a sign-in, whatever it says.
        assert_eq!(
            of(503, r#"{"error":"invalid_grant"}"#),
            ProtocolError::HttpStatus(503)
        );
        assert_eq!(
            of(400, "<html>invalid_grant</html>"),
            ProtocolError::HttpStatus(400)
        );
    }

    #[test]
    fn token_response_is_lenient_and_redacted() {
        let tokens = TokenResponse::from_json(
            br#"{"access_token":"AAA","refresh_token":"RRR","id_token":"","expires_in":1799,
                "scope":"openid conve:lock","session_state":"x"}"#,
        )
        .unwrap();
        assert_eq!(tokens.refresh_token.as_deref(), Some("RRR"));
        assert_eq!(tokens.id_token, None);
        assert_eq!(tokens.has_scope("conve:lock"), Some(true));
        assert_eq!(tokens.has_scope("conve:unlock"), Some(false));
        let debug = format!("{tokens:?} {:?}", check(&claims()).unwrap());
        for leak in ["AAA", "RRR", "driver", "subject-1"] {
            assert!(!debug.contains(leak), "{leak} in {debug}");
        }
        assert!(TokenResponse::from_json(br#"{"access_token":""}"#).is_err());
        assert!(TokenResponse::from_json(b"[]").is_err());
    }
}
