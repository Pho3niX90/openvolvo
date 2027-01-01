use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openvolvo_protocol::oauth::percent_encode;
use openvolvo_protocol::rest::{VEHICLES_PATH, blames_api_key};
use openvolvo_protocol::{
    CommandInvokeResponse, DoorsData, EnergyCapabilitiesData, EnergyStateData, EngineStatusData,
    FuelData, IdTokenClaims, LocationData, OdometerData, ProtocolError, Result, StatisticsData,
    TokenResponse, TyresData, VehicleCommandEntry, VehicleDetails, VehicleRef, VehicleResource,
    WindowsData, classify_command_response, classify_read_error, classify_token_error,
    command_path, decode_data, normalize_base_url, validate_id_token_claims, vehicle_path,
};
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue, RETRY_AFTER};
use reqwest::{RequestBuilder, Response};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::config::VolvoClientConfig;

const API_KEY_HEADER: &str = "vcc-api-key";
const USER_AGENT: &str = concat!("openvolvo/", env!("CARGO_PKG_VERSION"));

/// Far above any documented answer.
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Longest `Retry-After` that is passed on.
const MAX_RETRY_AFTER_SECS: u64 = 86_400;

/// How long to wait for Volvo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    pub connect: Duration,
    /// For reads and token requests.
    pub read: Duration,
    /// For commands, which answer only when the vehicle has reacted.
    pub command: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            read: Duration::from_secs(30),
            command: Duration::from_secs(45),
        }
    }
}

/// Client for one application. Cheap to clone, and shared by all of its vehicle owners: each
/// call takes the access token of the owner it is for.
///
/// It stores no tokens and never refreshes them by itself.
#[derive(Clone)]
pub struct VolvoClient {
    /// For `GET`s, which are safe to repeat.
    reads: reqwest::Client,
    /// For everything that must reach Volvo at most once. It keeps no idle connections, because
    /// an HTTP client may send a request again when a reused connection turns out to be closed.
    once: reqwest::Client,
    inner: Arc<Inner>,
}

struct Inner {
    /// With normalized base URLs.
    config: VolvoClientConfig,
    timeouts: Timeouts,
    api_keys: Vec<HeaderValue>,
    /// The key that worked last.
    current_key: AtomicUsize,
}

struct Answer {
    status: u16,
    retry_after: Option<u64>,
    body: Vec<u8>,
}

impl Answer {
    fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Why there is no answer, and whether Volvo may have received the request all the same.
struct NoAnswer {
    error: ProtocolError,
    may_have_arrived: bool,
}

impl NoAnswer {
    /// The error for a request that must not simply be made again.
    fn into_single_use_error(self) -> ProtocolError {
        if self.may_have_arrived {
            ProtocolError::OutcomeUnknown
        } else {
            self.error
        }
    }
}

impl VolvoClient {
    /// Check the configuration and set up TLS. This makes no connection.
    pub fn new(config: VolvoClientConfig) -> Result<Self> {
        Self::with_timeouts(config, Timeouts::default())
    }

    pub fn with_timeouts(mut config: VolvoClientConfig, timeouts: Timeouts) -> Result<Self> {
        config.auth_base_url = normalize_base_url(&config.auth_base_url)?;
        config.api_base_url = normalize_base_url(&config.api_base_url)?;
        config.vcc_api_key_secondary = config
            .vcc_api_key_secondary
            .filter(|key| !key.trim().is_empty());
        if config.client_id.trim().is_empty()
            || config.client_secret.trim().is_empty()
            || config.vcc_api_key.trim().is_empty()
        {
            return Err(ProtocolError::NotConfigured);
        }
        let api_keys = std::iter::once(&config.vcc_api_key)
            .chain(&config.vcc_api_key_secondary)
            .map(|key| sensitive_value(key.trim()).ok_or(ProtocolError::NotConfigured))
            .collect::<Result<Vec<_>>>()?;

        // Plain HTTP is only let through for loopback addresses, which no proxy can reach.
        let loopback = [&config.auth_base_url, &config.api_base_url]
            .iter()
            .any(|url| url.starts_with("http://"));
        let builder = || {
            let builder = reqwest::Client::builder()
                .use_rustls_tls()
                .https_only(!loopback)
                // A redirect would carry the API key to another address.
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .connect_timeout(timeouts.connect)
                .user_agent(USER_AGENT);
            if loopback {
                builder.no_proxy()
            } else {
                builder
            }
        };
        let build = |builder: reqwest::ClientBuilder| {
            builder
                .build()
                .map_err(|_| ProtocolError::Transport("could not set up TLS".into()))
        };
        Ok(Self {
            reads: build(builder())?,
            once: build(builder().pool_max_idle_per_host(0))?,
            inner: Arc::new(Inner {
                config,
                timeouts,
                api_keys,
                current_key: AtomicUsize::new(0),
            }),
        })
    }

    #[must_use]
    pub fn config(&self) -> &VolvoClientConfig {
        &self.inner.config
    }

    // -----------------------------------------------------------------------------------------
    // Volvo ID

    /// Exchange the authorization code of a sign-in for tokens. A code works once.
    ///
    /// Check the `state` that came with the code before calling this, and
    /// [`validate_id_token`](Self::validate_id_token) on the answer.
    pub async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
        redirect_uri: &str,
    ) -> Result<TokenResponse> {
        self.request_tokens(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", code_verifier),
        ])
        .await
    }

    /// Get new tokens. Volvo ID rotates refresh tokens, so this ends `refresh_token`: store the
    /// one in the answer before using anything else of it.
    ///
    /// Never run this twice at once for the same session. After
    /// [`ProtocolError::OutcomeUnknown`] the old token may or may not still work; if the next
    /// refresh gives [`ProtocolError::InvalidGrant`], the owner has to sign in again.
    pub async fn refresh_token(&self, refresh_token: &str) -> Result<TokenResponse> {
        self.request_tokens(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ])
        .await
    }

    /// Validate the ID token of an answer that came from this client just now.
    pub fn validate_id_token(&self, tokens: &TokenResponse) -> Result<IdTokenClaims> {
        let id_token = tokens
            .id_token
            .as_deref()
            .ok_or_else(|| ProtocolError::Decode("token response has no ID token".into()))?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ProtocolError::input("the system clock is before 1970"))?;
        validate_id_token_claims(
            id_token,
            &self.inner.config.auth_base_url,
            &self.inner.config.client_id,
            now.as_secs(),
        )
    }

    async fn request_tokens(&self, form: &[(&str, &str)]) -> Result<TokenResponse> {
        if form.iter().any(|(_, value)| value.trim().is_empty()) {
            return Err(ProtocolError::input("token request with an empty value"));
        }
        let config = &self.inner.config;
        let url = format!("{}/protocol/openid-connect/token", config.auth_base_url);
        let request = self
            .once
            .post(url)
            .timeout(self.inner.timeouts.read)
            // RFC 6749, 2.3.1: both parts are form-encoded first. This marks the header sensitive.
            .basic_auth(
                percent_encode(&config.client_id),
                Some(percent_encode(&config.client_secret)),
            )
            .header(ACCEPT, "application/json")
            .form(form);
        let answer = send(request)
            .await
            .map_err(NoAnswer::into_single_use_error)?;
        if answer.is_success() {
            TokenResponse::from_json(&answer.body)
        } else {
            Err(classify_token_error(
                answer.status,
                &answer.body,
                answer.retry_after,
            ))
        }
    }

    // -----------------------------------------------------------------------------------------
    // Reads

    pub async fn list_vehicles(&self, access_token: &str) -> Result<Vec<VehicleRef>> {
        self.get(access_token, VEHICLES_PATH).await
    }

    pub async fn vehicle_details(&self, access_token: &str, vin: &str) -> Result<VehicleDetails> {
        self.resource(access_token, vin, VehicleResource::Details)
            .await
    }

    pub async fn odometer(&self, access_token: &str, vin: &str) -> Result<OdometerData> {
        self.resource(access_token, vin, VehicleResource::Odometer)
            .await
    }

    pub async fn engine_status(&self, access_token: &str, vin: &str) -> Result<EngineStatusData> {
        self.resource(access_token, vin, VehicleResource::EngineStatus)
            .await
    }

    pub async fn fuel(&self, access_token: &str, vin: &str) -> Result<FuelData> {
        self.resource(access_token, vin, VehicleResource::Fuel)
            .await
    }

    pub async fn statistics(&self, access_token: &str, vin: &str) -> Result<StatisticsData> {
        self.resource(access_token, vin, VehicleResource::Statistics)
            .await
    }

    pub async fn doors(&self, access_token: &str, vin: &str) -> Result<DoorsData> {
        self.resource(access_token, vin, VehicleResource::Doors)
            .await
    }

    pub async fn windows(&self, access_token: &str, vin: &str) -> Result<WindowsData> {
        self.resource(access_token, vin, VehicleResource::Windows)
            .await
    }

    pub async fn tyres(&self, access_token: &str, vin: &str) -> Result<TyresData> {
        self.resource(access_token, vin, VehicleResource::Tyres)
            .await
    }

    /// The commands the vehicle offers.
    pub async fn commands(
        &self,
        access_token: &str,
        vin: &str,
    ) -> Result<Vec<VehicleCommandEntry>> {
        self.resource(access_token, vin, VehicleResource::Commands)
            .await
    }

    pub async fn energy_state(&self, access_token: &str, vin: &str) -> Result<EnergyStateData> {
        self.resource(access_token, vin, VehicleResource::EnergyState)
            .await
    }

    pub async fn energy_capabilities(
        &self,
        access_token: &str,
        vin: &str,
    ) -> Result<EnergyCapabilitiesData> {
        self.resource(access_token, vin, VehicleResource::EnergyCapabilities)
            .await
    }

    /// The last known position, or `None` when the vehicle has none.
    ///
    /// Volvo offers this only in Europe, the Middle East, and Africa: elsewhere, and without
    /// the `location:read` scope, this is [`ProtocolError::NotSupported`].
    pub async fn location(&self, access_token: &str, vin: &str) -> Result<Option<LocationData>> {
        let feature: Value = self
            .resource(access_token, vin, VehicleResource::Location)
            .await?;
        LocationData::from_geojson(&feature)
    }

    async fn resource<T: DeserializeOwned>(
        &self,
        access_token: &str,
        vin: &str,
        resource: VehicleResource,
    ) -> Result<T> {
        self.get(access_token, &vehicle_path(vin, resource)?).await
    }

    /// Read something. When the API key is refused, the read is made once more with the other
    /// key, which then stays in use.
    async fn get<T: DeserializeOwned>(&self, access_token: &str, path: &str) -> Result<T> {
        let keys = &self.inner.api_keys;
        let first = self.inner.current_key.load(Ordering::Relaxed);
        let mut answer = self.get_with_key(access_token, path, first).await?;
        if answer.status == 401 && keys.len() > 1 && blames_api_key(&answer.body) {
            let other = (first + 1) % keys.len();
            let second = self.get_with_key(access_token, path, other).await?;
            if second.status != 401 || !blames_api_key(&second.body) {
                self.inner.current_key.store(other, Ordering::Relaxed);
                answer = second;
            }
        }
        if answer.is_success() {
            decode_data(&answer.body)
        } else {
            Err(classify_read_error(
                answer.status,
                &answer.body,
                answer.retry_after,
            ))
        }
    }

    async fn get_with_key(&self, access_token: &str, path: &str, key: usize) -> Result<Answer> {
        let request = self
            .reads
            .get(format!("{}{path}", self.inner.config.api_base_url))
            .timeout(self.inner.timeouts.read);
        send(self.authorize(request, access_token, key)?)
            .await
            .map_err(|no_answer| no_answer.error)
    }

    // -----------------------------------------------------------------------------------------
    // Commands

    /// Send a command to a vehicle, **at most once**.
    ///
    /// `href` comes from [`VolvoCommand::resolve_href`](openvolvo_protocol::VolvoCommand) and
    /// `body` from `request_body`; without a body, an empty object is sent.
    ///
    /// Nothing leads to a second request: not a refused token or API key, not an HTTP 415, not
    /// a timeout. `Ok` means that the command was carried out or is on its way. After
    /// [`ProtocolError::OutcomeUnknown`] the vehicle may have acted: check it before sending
    /// anything again.
    pub async fn invoke_command(
        &self,
        access_token: &str,
        vin: &str,
        href: &str,
        body: Option<&Value>,
    ) -> Result<CommandInvokeResponse> {
        let url = format!(
            "{}{}",
            self.inner.config.api_base_url,
            command_path(vin, href)?
        );
        let request = self
            .once
            .post(url)
            .timeout(self.inner.timeouts.command)
            .json(body.unwrap_or(&json!({})));
        let key = self.inner.current_key.load(Ordering::Relaxed);
        let answer = send(self.authorize(request, access_token, key)?)
            .await
            .map_err(NoAnswer::into_single_use_error)?;
        classify_command_response(answer.status, &answer.body, answer.retry_after)
    }

    fn authorize(
        &self,
        request: RequestBuilder,
        access_token: &str,
        key: usize,
    ) -> Result<RequestBuilder> {
        let bearer = Some(access_token)
            .filter(|token| !token.trim().is_empty())
            .and_then(|token| sensitive_value(&format!("Bearer {token}")))
            .ok_or_else(|| ProtocolError::input("access token is empty or malformed"))?;
        Ok(request
            .header(API_KEY_HEADER, self.inner.api_keys[key].clone())
            .header(AUTHORIZATION, bearer)
            .header(ACCEPT, "application/json"))
    }
}

impl fmt::Debug for VolvoClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VolvoClient")
            .field("config", &self.inner.config)
            .field("timeouts", &self.inner.timeouts)
            .finish_non_exhaustive()
    }
}

fn sensitive_value(value: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(value).ok().map(|mut header| {
        header.set_sensitive(true);
        header
    })
}

async fn send(request: RequestBuilder) -> std::result::Result<Answer, NoAnswer> {
    let response = request.send().await.map_err(|error| no_answer(&error))?;
    let status = response.status().as_u16();
    let retry_after = retry_after(response.headers(), SystemTime::now());
    match read_body(response).await {
        Ok(body) => Ok(Answer {
            status,
            retry_after,
            body,
        }),
        // The status alone settles a refusal, such as a 429.
        Err(_) if (400..500).contains(&status) => Ok(Answer {
            status,
            retry_after,
            body: Vec::new(),
        }),
        Err(error) => Err(NoAnswer {
            error,
            may_have_arrived: true,
        }),
    }
}

async fn read_body(mut response: Response) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| transport_error(&error))?
    {
        if body.len() + chunk.len() > MAX_BODY_BYTES {
            return Err(ProtocolError::Decode("response is too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn no_answer(error: &reqwest::Error) -> NoAnswer {
    NoAnswer {
        error: transport_error(error),
        may_have_arrived: !(error.is_connect() || error.is_builder()),
    }
}

/// `reqwest`'s own text has the URL in it, and with that a VIN.
fn transport_error(error: &reqwest::Error) -> ProtocolError {
    ProtocolError::Transport(
        if error.is_timeout() {
            "timed out"
        } else if error.is_connect() {
            "could not connect"
        } else if error.is_builder() {
            "could not build the request"
        } else {
            "connection failed"
        }
        .into(),
    )
}

/// `Retry-After` in seconds, given as a number or as a date.
fn retry_after(headers: &HeaderMap, now: SystemTime) -> Option<u64> {
    let text = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    let secs = match text.parse::<u64>() {
        Ok(secs) => secs,
        Err(_) => httpdate::parse_http_date(text)
            .ok()?
            .duration_since(now)
            .map_or(0, |wait| wait.as_secs()),
    };
    Some(secs.min(MAX_RETRY_AFTER_SECS))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> VolvoClientConfig {
        VolvoClientConfig::new("key", "id", "secret")
    }

    #[test]
    fn retry_after_is_read_as_seconds_or_date() {
        let now = UNIX_EPOCH + Duration::from_secs(1_445_412_440);
        let of = |text: &'static str| {
            let value = HeaderValue::from_static(text);
            retry_after(&HeaderMap::from_iter([(RETRY_AFTER, value)]), now)
        };
        assert_eq!(of("45"), Some(45));
        assert_eq!(of("604800"), Some(MAX_RETRY_AFTER_SECS));
        assert_eq!(of("Wed, 21 Oct 2015 07:28:00 GMT"), Some(40));
        assert_eq!(of("Wed, 21 Oct 2015 07:00:00 GMT"), Some(0));
        assert_eq!(of("-1"), None);
        assert_eq!(of("in a minute"), None);
        assert_eq!(retry_after(&HeaderMap::new(), now), None);
    }

    #[test]
    fn incomplete_or_insecure_configuration_is_refused() {
        assert!(VolvoClient::new(config()).is_ok());
        for broken in [
            VolvoClientConfig {
                vcc_api_key: " ".into(),
                ..config()
            },
            VolvoClientConfig {
                client_secret: String::new(),
                ..config()
            },
            VolvoClientConfig {
                vcc_api_key: "bad\nkey".into(),
                ..config()
            },
        ] {
            assert_eq!(
                VolvoClient::new(broken).err(),
                Some(ProtocolError::NotConfigured)
            );
        }
        let insecure = VolvoClientConfig {
            api_base_url: "http://api.example.test".into(),
            ..config()
        };
        assert!(matches!(
            VolvoClient::new(insecure),
            Err(ProtocolError::InvalidInput(_))
        ));
    }

    #[test]
    fn request_credentials_are_marked_sensitive() {
        let client = VolvoClient::new(config()).unwrap();
        let request = client
            .authorize(client.reads.get("https://api.example.test/"), "token", 0)
            .unwrap()
            .build()
            .unwrap();
        for name in [API_KEY_HEADER, "authorization"] {
            assert!(request.headers()[name].is_sensitive(), "{name}");
        }
        assert!(!format!("{client:?} {request:?}").contains("token"));
    }
}
