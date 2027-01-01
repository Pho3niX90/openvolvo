//! Loopback stand-in for Volvo ID and the Volvo Cars APIs, and the offline self-test on top of
//! it. Every credential, VIN, and position here is made up.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use openvolvo_protocol::{
    AuthorizeParams, CONTROL_SCOPES, Powertrain, ProtocolError, READ_SCOPES, Result, TokenResponse,
    TyreWarning, VolvoCommand, build_authorize_url, pkce_challenge_s256, requested_scope,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::{Timeouts, VolvoClient, VolvoClientConfig};

pub const FAKE_API_KEY: &str = "fake-api-key-primary";
pub const FAKE_API_KEY_SECONDARY: &str = "fake-api-key-secondary";
pub const FAKE_CLIENT_ID: &str = "fake-client-id";
pub const FAKE_CLIENT_SECRET: &str = "fake-client-secret";
pub const FAKE_REDIRECT_URI: &str = "https://app.example.test/callback";
pub const FAKE_SUBJECT: &str = "fake-subject-0001";
/// An electric EX30.
pub const FAKE_VIN_ELECTRIC: &str = "YV1FAKE0000000001";
/// A petrol XC90, which has no energy readings but can start its engine.
pub const FAKE_VIN_PETROL: &str = "YV1FAKE0000000002";

/// How the fake server treats a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandBehaviour {
    /// Answer HTTP 200 with this `invokeStatus`.
    Status(&'static str),
    /// Answer with this HTTP status and no result.
    Http(u16),
    /// Take the request and close the connection without an answer.
    DropConnection,
    /// Take the request and never answer.
    Stall,
}

/// A request that the fake server received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedRequest {
    pub method: String,
    pub path: String,
    /// Names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl ReceivedRequest {
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// What tests can change about the server, and what it has seen.
#[derive(Debug)]
pub struct FakeState {
    pub requests: Vec<ReceivedRequest>,
    /// Refuse [`FAKE_API_KEY`], as if it was revoked.
    pub primary_key_revoked: bool,
    /// Answer location requests with 403, as Volvo does outside Europe, the Middle East, and
    /// Africa.
    pub location_forbidden: bool,
    /// Answer the next API requests with these statuses and `Retry-After` values.
    pub next_failures: VecDeque<(u16, Option<&'static str>)>,
    /// Answer every API request whose path ends like this with 429 and `Retry-After: 60`.
    pub limited_path: Option<&'static str>,
    pub command: CommandBehaviour,
    /// Leave the refresh token out of the answer to a refresh.
    pub omit_rotated_token: bool,
    /// Issuer to put in ID tokens instead of the right one.
    pub id_token_issuer: Option<String>,
    sign_in: Option<PendingSignIn>,
    access_token: Option<String>,
    refresh_token: Option<String>,
    issued: u32,
}

#[derive(Debug)]
struct PendingSignIn {
    code: String,
    challenge: String,
    redirect_uri: String,
    scope: String,
}

impl Default for FakeState {
    fn default() -> Self {
        Self {
            requests: Vec::new(),
            primary_key_revoked: false,
            location_forbidden: false,
            next_failures: VecDeque::new(),
            limited_path: None,
            command: CommandBehaviour::Status("COMPLETED"),
            omit_rotated_token: false,
            id_token_issuer: None,
            sign_in: None,
            access_token: None,
            refresh_token: None,
            issued: 0,
        }
    }
}

/// HTTP server on a loopback port. It stops when dropped.
pub struct FakeVolvoServer {
    base_url: String,
    state: Arc<Mutex<FakeState>>,
    task: JoinHandle<()>,
}

impl Drop for FakeVolvoServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeVolvoServer {
    pub async fn start() -> Result<Self> {
        let io = |_| ProtocolError::Transport("could not open a loopback port".into());
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(io)?;
        let base_url = format!("http://{}", listener.local_addr().map_err(io)?);
        let state = Arc::new(Mutex::new(FakeState::default()));
        let (shared, issuer) = (Arc::clone(&state), format!("{base_url}/realms/volvocars"));
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, Arc::clone(&shared), issuer.clone()));
            }
        });
        Ok(Self {
            base_url,
            state,
            task,
        })
    }

    #[must_use]
    pub fn auth_base_url(&self) -> String {
        format!("{}/realms/volvocars", self.base_url)
    }

    #[must_use]
    pub fn api_base_url(&self) -> &str {
        &self.base_url
    }

    /// Configuration with both API keys.
    #[must_use]
    pub fn config(&self) -> VolvoClientConfig {
        VolvoClientConfig {
            vcc_api_key_secondary: Some(FAKE_API_KEY_SECONDARY.into()),
            auth_base_url: self.auth_base_url(),
            api_base_url: self.base_url.clone(),
            ..VolvoClientConfig::new(FAKE_API_KEY, FAKE_CLIENT_ID, FAKE_CLIENT_SECRET)
        }
    }

    pub fn client(&self) -> Result<VolvoClient> {
        VolvoClient::new(self.config())
    }

    /// Look at or change the server's state. Do not hold this across an `.await`.
    pub fn state(&self) -> MutexGuard<'_, FakeState> {
        lock(&self.state)
    }

    /// How many requests of a method were received for paths that contain `part`.
    #[must_use]
    pub fn count(&self, method: &str, part: &str) -> usize {
        self.state()
            .requests
            .iter()
            .filter(|request| request.method == method && request.path.contains(part))
            .count()
    }

    /// Play the owner who signs in on Volvo's page, and give the authorization code that the
    /// browser would bring back.
    pub fn approve_sign_in(&self, authorize_url: &str) -> Result<String> {
        let bad = || ProtocolError::input("not an authorize URL of this server");
        let query = authorize_url
            .strip_prefix(&format!(
                "{}/protocol/openid-connect/auth?",
                self.auth_base_url()
            ))
            .ok_or_else(bad)?;
        let form = parse_form(query);
        let field = |name: &str| form_value(&form, name).map(str::to_owned).ok_or_else(bad);
        if field("client_id")? != FAKE_CLIENT_ID
            || field("response_type")? != "code"
            || field("code_challenge_method")? != "S256"
        {
            return Err(bad());
        }
        let mut state = self.state();
        state.issued += 1;
        let code = format!("fake-code-{}", state.issued);
        state.sign_in = Some(PendingSignIn {
            code: code.clone(),
            challenge: field("code_challenge")?,
            redirect_uri: field("redirect_uri")?,
            scope: field("scope")?,
        });
        Ok(code)
    }

    /// A complete sign-in with `client`, for tests that start with tokens.
    pub async fn sign_in(&self, client: &VolvoClient) -> Result<TokenResponse> {
        let verifier = "fake-verifier-of-at-least-forty-three-characters";
        let url = build_authorize_url(&AuthorizeParams {
            auth_base_url: &self.auth_base_url(),
            client_id: FAKE_CLIENT_ID,
            redirect_uri: FAKE_REDIRECT_URI,
            scope: &requested_scope(true),
            state: "fake-state",
            code_challenge: &pkce_challenge_s256(verifier),
        })?;
        let code = self.approve_sign_in(&url)?;
        client
            .exchange_code(&code, verifier, FAKE_REDIRECT_URI)
            .await
    }
}

fn lock(state: &Mutex<FakeState>) -> MutexGuard<'_, FakeState> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---------------------------------------------------------------------------------------------
// Minimal HTTP/1.1

enum Reply {
    Json {
        status: u16,
        retry_after: Option<&'static str>,
        body: Value,
    },
    Drop,
    Stall,
}

fn reply(status: u16, body: Value) -> Reply {
    Reply::Json {
        status,
        retry_after: None,
        body,
    }
}

fn refusal(status: u16, message: &str) -> Reply {
    reply(
        status,
        json!({"status": status, "error": {"message": message}}),
    )
}

async fn serve(mut stream: TcpStream, state: Arc<Mutex<FakeState>>, issuer: String) {
    let Some(request) = read_request(&mut stream).await else {
        return;
    };
    let answer = {
        let mut state = lock(&state);
        state.requests.push(request.clone());
        route(&request, &mut state, &issuer)
    };
    match answer {
        Reply::Json {
            status,
            retry_after,
            body,
        } => {
            let body = body.to_string();
            let wait = retry_after
                .map(|value| format!("Retry-After: {value}\r\n"))
                .unwrap_or_default();
            let head = format!(
                "HTTP/1.1 {status} Fake\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\n{wait}Connection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all((head + &body).as_bytes()).await;
            let _ = stream.shutdown().await;
        }
        Reply::Drop => {}
        Reply::Stall => tokio::time::sleep(Duration::from_secs(600)).await,
    }
}

async fn read_request(stream: &mut TcpStream) -> Option<ReceivedRequest> {
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4096];
    let head_end = loop {
        if let Some(at) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break at;
        }
        let read = stream.read(&mut chunk).await.ok().filter(|n| *n > 0)?;
        raw.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8(raw[..head_end].to_vec()).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, path) = (first.next()?.to_owned(), first.next()?.to_owned());
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let length: usize = headers
        .iter()
        .find(|(key, _)| key == "content-length")
        .and_then(|(_, value)| value.parse().ok())
        .unwrap_or(0);
    let mut body = raw[head_end + 4..].to_vec();
    while body.len() < length {
        let read = stream.read(&mut chunk).await.ok().filter(|n| *n > 0)?;
        body.extend_from_slice(&chunk[..read]);
    }
    Some(ReceivedRequest {
        method,
        path,
        headers,
        body: String::from_utf8(body).ok()?,
    })
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = text
            .get(at + 1..at + 3)
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match (bytes[at], hex) {
            (b'%', Some(byte)) => {
                out.push(byte);
                at += 3;
                continue;
            }
            (b'+', _) => out.push(b' '),
            (byte, _) => out.push(byte),
        }
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_form(text: &str) -> Vec<(String, String)> {
    text.split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(key, value)| (percent_decode(key), percent_decode(value)))
        .collect()
}

fn form_value<'a>(form: &'a [(String, String)], name: &str) -> Option<&'a str> {
    form.iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

// ---------------------------------------------------------------------------------------------
// Volvo ID and the APIs

fn route(request: &ReceivedRequest, state: &mut FakeState, issuer: &str) -> Reply {
    if request.path == "/realms/volvocars/protocol/openid-connect/token" {
        return token(request, state, issuer);
    }
    if let Some((status, retry_after)) = state.next_failures.pop_front() {
        return Reply::Json {
            status,
            retry_after,
            body: json!({"error": {"message": "fake failure"}}),
        };
    }
    if state
        .limited_path
        .is_some_and(|end| request.path.ends_with(end))
    {
        return Reply::Json {
            status: 429,
            retry_after: Some("60"),
            body: json!({"error": {"message": "Too many requests"}}),
        };
    }
    let key_ok = match request.header("vcc-api-key") {
        Some(FAKE_API_KEY) => !state.primary_key_revoked,
        Some(FAKE_API_KEY_SECONDARY) => true,
        _ => false,
    };
    if !key_ok {
        return refusal(401, "Access denied due to invalid VCC-API-KEY");
    }
    let bearer = state.access_token.as_ref().map(|t| format!("Bearer {t}"));
    if bearer.is_none() || request.header("authorization") != bearer.as_deref() {
        return refusal(401, "Unauthorized");
    }

    let path: Vec<&str> = request.path.trim_start_matches('/').split('/').collect();
    match (request.method.as_str(), path.as_slice()) {
        ("GET", ["connected-vehicle", "v2", "vehicles"]) => reply(
            200,
            json!({"data": [{"vin": FAKE_VIN_ELECTRIC}, {"vin": FAKE_VIN_PETROL}]}),
        ),
        ("GET", [api, version, "vehicles", vin, rest @ ..]) if is_known(vin) => {
            read_vehicle(state, &format!("{api}/{version}"), vin, rest)
        }
        ("POST", ["connected-vehicle", "v2", "vehicles", vin, "commands", name])
            if is_known(vin) =>
        {
            command(request, state, vin, name)
        }
        _ => refusal(404, "Not found"),
    }
}

fn is_known(vin: &str) -> bool {
    matches!(vin, FAKE_VIN_ELECTRIC | FAKE_VIN_PETROL)
}

fn token(request: &ReceivedRequest, state: &mut FakeState, issuer: &str) -> Reply {
    let oauth_error = |status, error: &str| reply(status, json!({"error": error}));
    let basic = STANDARD.encode(format!("{FAKE_CLIENT_ID}:{FAKE_CLIENT_SECRET}"));
    if request.header("authorization") != Some(format!("Basic {basic}").as_str()) {
        return oauth_error(401, "invalid_client");
    }
    let form = parse_form(&request.body);
    let field = |name: &str| form_value(&form, name).unwrap_or_default();
    let scope = match field("grant_type") {
        "authorization_code" => {
            // A code is spent by the first try, good or bad.
            let Some(pending) = state.sign_in.take() else {
                return oauth_error(400, "invalid_grant");
            };
            if pending.code != field("code")
                || pending.redirect_uri != field("redirect_uri")
                || pending.challenge != pkce_challenge_s256(field("code_verifier"))
            {
                return oauth_error(400, "invalid_grant");
            }
            pending.scope
        }
        "refresh_token" => {
            if state.refresh_token.as_deref() != Some(field("refresh_token")) {
                return oauth_error(400, "invalid_grant");
            }
            requested_scope(true)
        }
        _ => return oauth_error(400, "unsupported_grant_type"),
    };

    state.issued += 1;
    let access_token = format!("fake-access-{}", state.issued);
    state.access_token = Some(access_token.clone());
    let keeps_old = state.omit_rotated_token && field("grant_type") == "refresh_token";
    if !keeps_old {
        state.refresh_token = Some(format!("fake-refresh-{}", state.issued));
    }
    let issuer = state.id_token_issuer.as_deref().unwrap_or(issuer);
    let mut body = json!({
        "access_token": access_token,
        "expires_in": 1800,
        "token_type": "Bearer",
        "id_token": fake_id_token(issuer),
        "scope": scope,
    });
    if !keeps_old {
        body["refresh_token"] = json!(state.refresh_token);
    }
    reply(200, body)
}

fn fake_id_token(issuer: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let part = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
    format!(
        "{}.{}.{}",
        part(json!({"alg": "RS256", "typ": "JWT"})),
        part(json!({
            "iss": issuer,
            "aud": FAKE_CLIENT_ID,
            "azp": FAKE_CLIENT_ID,
            "sub": FAKE_SUBJECT,
            "email": "driver@example.test",
            "preferred_username": "driver@example.test",
            "exp": now + 300,
        })),
        URL_SAFE_NO_PAD.encode("not-a-signature")
    )
}

fn read_vehicle(state: &FakeState, api: &str, vin: &str, rest: &[&str]) -> Reply {
    let electric = vin == FAKE_VIN_ELECTRIC;
    let at = "2026-12-30T14:18:56.849Z";
    let word = |value: &str| json!({"value": value, "timestamp": at});
    let number = |value: Value, unit: &str| json!({"value": value, "unit": unit, "timestamp": at});
    let ok = |value: Value, unit: &str| json!({"status": "OK", "value": value, "unit": unit, "updatedAt": "2026-12-30T14:30:32Z"});
    let ok_word =
        |value: &str| json!({"status": "OK", "value": value, "updatedAt": "2026-12-30T14:30:32Z"});
    let missing = json!({
        "status": "ERROR", "code": "NOT_SUPPORTED",
        "message": "Resource is not supported for this vehicle",
    });

    let data = match (api, rest) {
        ("connected-vehicle/v2", []) => json!({
            "vin": vin,
            "modelYear": if electric { 2024 } else { 2019 },
            "gearbox": "AUTOMATIC",
            "fuelType": if electric { "NONE" } else { "PETROL" },
            "externalColour": "Crystal White Pearl",
            "batteryCapacityKWH": if electric { json!(66.0) } else { json!(null) },
            "images": {
                "exteriorImageUrl": format!("https://img.example.test/{vin}/exterior.png"),
                "internalImageUrl": format!("https://img.example.test/{vin}/interior.png"),
            },
            "descriptions": {
                "model": if electric { "EX30" } else { "XC90" },
                "upholstery": "null",
                "steering": "LEFT",
            },
        }),
        ("connected-vehicle/v2", ["odometer"]) => {
            json!({"odometer": number(json!(30_000), "km")})
        }
        ("connected-vehicle/v2", ["engine-status"]) => json!({"engineStatus": word("STOPPED")}),
        ("connected-vehicle/v2", ["fuel"]) if electric => {
            json!({"batteryChargeLevel": number(json!("87.3"), "%")})
        }
        ("connected-vehicle/v2", ["fuel"]) => json!({"fuelAmount": number(json!("47.3"), "l")}),
        ("connected-vehicle/v2", ["statistics"]) => json!({
            "averageSpeed": number(json!(53), "km/h"),
            "tripMeterManual": number(json!(3822.9), "km"),
            "distanceToEmptyBattery": number(json!(250), "km"),
        }),
        ("connected-vehicle/v2", ["doors"]) => json!({
            "centralLock": word("LOCKED"),
            "frontLeftDoor": word("CLOSED"),
            "frontRightDoor": word("CLOSED"),
            "rearLeftDoor": word("CLOSED"),
            "rearRightDoor": word("CLOSED"),
            "hood": word("CLOSED"),
            "tailgate": word("AJAR"),
            "tankLid": word("CLOSED"),
        }),
        ("connected-vehicle/v2", ["windows"]) => json!({
            "frontLeftWindow": word("CLOSED"),
            "frontRightWindow": word("OPEN"),
            "rearLeftWindow": word("CLOSED"),
            "rearRightWindow": word("CLOSED"),
            "sunroof": word("UNSPECIFIED"),
        }),
        ("connected-vehicle/v2", ["tyres"]) => json!({
            "frontLeft": word("NO_WARNING"),
            "frontRight": word("LOW_PRESSURE"),
            "rearLeft": word("NO_WARNING"),
            "rearRight": word("UNSPECIFIED"),
        }),
        ("connected-vehicle/v2", ["commands"]) => Value::Array(
            offered_commands(vin)
                .iter()
                .map(|(name, path)| {
                    // As Volvo writes them: without the API's own prefix.
                    json!({"command": name, "href": format!("/v2/vehicles/{vin}/commands/{path}")})
                })
                .collect(),
        ),
        ("energy/v2", ["state"]) if electric => json!({
            "batteryChargeLevel": ok(json!(90.0), "percentage"),
            "electricRange": ok(json!(200), "miles"),
            "chargerConnectionStatus": ok_word("CONNECTED"),
            "chargingStatus": ok_word("CHARGING"),
            "chargingType": ok_word("AC"),
            "chargerPowerStatus": ok_word("PROVIDING_POWER"),
            "estimatedChargingTimeToTargetBatteryChargeLevel": ok(json!(42), "minutes"),
            "chargingCurrentLimit": missing,
            "targetBatteryChargeLevel": ok(json!(90), "percentage"),
            "chargingPower": ok(json!(7400), "watts"),
        }),
        ("energy/v2", ["capabilities"]) => {
            let on = json!({"isSupported": electric});
            json!({
                "isSupported": electric,
                "batteryChargeLevel": on,
                "electricRange": on,
                "chargingSystemStatus": on,
                "chargingPower": on,
                "chargingCurrentLimit": {"isSupported": false},
            })
        }
        ("location/v1", ["location"]) if state.location_forbidden => {
            return refusal(403, "Forbidden");
        }
        ("location/v1", ["location"]) => json!({
            "type": "Feature",
            "properties": {"timestamp": "2026-12-30T15:00:00.000Z", "heading": "90"},
            "geometry": {"type": "Point", "coordinates": [11.974_56, 57.708_87, 0.0]},
        }),
        _ => return refusal(404, "Not found"),
    };
    // Energy v2 answers without an envelope.
    if api == "energy/v2" {
        reply(200, data)
    } else {
        reply(200, json!({ "data": data }))
    }
}

fn offered_commands(vin: &str) -> Vec<(&'static str, &'static str)> {
    let mut all = vec![
        ("LOCK_REDUCED_GUARD", "lock-reduced-guard"),
        ("LOCK", "lock"),
        ("UNLOCK", "unlock"),
        ("HONK", "honk"),
        ("HONK_AND_FLASH", "honk-flash"),
        ("FLASH", "flash"),
        ("CLIMATIZATION_START", "climatization-start"),
        ("CLIMATIZATION_STOP", "climatization-stop"),
    ];
    if vin == FAKE_VIN_PETROL {
        all.extend([
            ("ENGINE_START", "engine-start"),
            ("ENGINE_STOP", "engine-stop"),
        ]);
    }
    all
}

fn command(request: &ReceivedRequest, state: &FakeState, vin: &str, name: &str) -> Reply {
    if !offered_commands(vin).iter().any(|(_, path)| *path == name) {
        return refusal(404, "Not found");
    }
    if request.header("content-type") != Some("application/json") || request.body.is_empty() {
        return refusal(415, "Unsupported media type");
    }
    match state.command {
        CommandBehaviour::Status(status) => reply(
            200,
            json!({"data": {"vin": vin, "invokeStatus": status, "message": ""}}),
        ),
        CommandBehaviour::Http(status) => refusal(status, "fake failure"),
        CommandBehaviour::DropConnection => Reply::Drop,
        CommandBehaviour::Stall => Reply::Stall,
    }
}

// ---------------------------------------------------------------------------------------------
// Self-test

/// One thing that the self-test checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfTestCheck {
    pub name: &'static str,
    pub passed: bool,
    pub detail: &'static str,
}

/// What [`self_test`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelfTestReport {
    pub checks: Vec<SelfTestCheck>,
}

impl SelfTestReport {
    #[must_use]
    pub fn passed(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|check| check.passed)
    }

    fn add(&mut self, name: &'static str, passed: bool, detail: &'static str) {
        self.checks.push(SelfTestCheck {
            name,
            passed,
            detail,
        });
    }
}

/// Run the whole client against [`FakeVolvoServer`]. This only uses loopback connections.
///
/// A check that fails is in the report. An error means that a step which had to work did not.
pub async fn self_test() -> Result<SelfTestReport> {
    let server = FakeVolvoServer::start().await?;
    let client = server.client()?;
    let mut report = SelfTestReport::default();
    sign_in_checks(&server, &client, &mut report).await?;
    let token = server.sign_in(&client).await?.access_token;
    read_checks(&server, &client, &token, &mut report).await?;
    limit_checks(&server, &client, &token, &mut report).await?;
    command_checks(&server, &client, &token, &mut report).await?;
    Ok(report)
}

async fn sign_in_checks(
    server: &FakeVolvoServer,
    client: &VolvoClient,
    report: &mut SelfTestReport,
) -> Result<()> {
    let tokens = server.sign_in(client).await?;
    let all_scopes = READ_SCOPES
        .iter()
        .chain(CONTROL_SCOPES)
        .all(|scope| tokens.has_scope(scope) == Some(true));
    report.add(
        "oauth_pkce_code_exchange",
        all_scopes && tokens.refresh_token.is_some(),
        "authorize URL, S256 challenge, and single-use code",
    );

    let claims = client.validate_id_token(&tokens);
    server.state().id_token_issuer = Some("https://issuer.example.test".into());
    let foreign = server.sign_in(client).await?;
    server.state().id_token_issuer = None;
    report.add(
        "id_token_validation",
        claims.is_ok_and(|claims| claims.sub == FAKE_SUBJECT)
            && client.validate_id_token(&foreign).is_err(),
        "issuer, audience, expiry, and subject; foreign issuer refused",
    );

    let tokens = server.sign_in(client).await?;
    let old = tokens.refresh_token.unwrap_or_default();
    let rotated = client.refresh_token(&old).await?;
    let replay = client.refresh_token(&old).await;
    report.add(
        "refresh_token_rotation",
        rotated.refresh_token.is_some_and(|new| new != old)
            && replay == Err(ProtocolError::InvalidGrant),
        "a new token each time; the old one gives InvalidGrant",
    );
    Ok(())
}

async fn read_checks(
    server: &FakeVolvoServer,
    client: &VolvoClient,
    token: &str,
    report: &mut SelfTestReport,
) -> Result<()> {
    let vin = FAKE_VIN_ELECTRIC;
    let cars = client.list_vehicles(token).await?;
    let electric = client.vehicle_details(token, vin).await?;
    let petrol = client.vehicle_details(token, FAKE_VIN_PETROL).await?;
    report.add(
        "vehicle_list_and_details",
        cars.len() == 2
            && electric.powertrain() == Powertrain::Electric
            && petrol.powertrain() == Powertrain::Ice,
        "two vehicles, powertrain from fuel type and battery",
    );

    let odometer = client.odometer(token, vin).await?;
    let engine = client.engine_status(token, vin).await?;
    let fuel = client.fuel(token, FAKE_VIN_PETROL).await?;
    let statistics = client.statistics(token, vin).await?;
    let doors = client.doors(token, vin).await?;
    let windows = client.windows(token, vin).await?;
    let tyres = client.tyres(token, vin).await?;
    report.add(
        "connected_vehicle_v2_reads",
        odometer.odometer.km() == Some(30_000.0)
            && engine.is_running() == Some(false)
            && fuel.fuel_amount.ok_value() == Some(&47.3)
            && statistics.distance_to_empty_battery.km() == Some(250.0)
            && doors.is_locked() == Some(true)
            && doors.open() == ["tailgate"]
            && windows.open() == ["frontRightWindow"]
            && tyres.front_right.ok_value() == Some(&TyreWarning::LowPressure),
        "odometer, engine, fuel, statistics, doors, windows, tyre warnings",
    );

    let energy = client.energy_state(token, vin).await?;
    let capabilities = client.energy_capabilities(token, vin).await?;
    let none = client.energy_state(token, FAKE_VIN_PETROL).await;
    report.add(
        "energy_v2_reads",
        energy.battery_charge_level.ok_value() == Some(&90.0)
            && energy.charging_power.kw() == Some(7.4)
            && energy
                .electric_range
                .km()
                .is_some_and(|km| (km - 321.868_8).abs() < 1e-6)
            && energy.charging_current_limit.ok_value().is_none()
            && capabilities.is_supported("chargingStatus")
            && !capabilities.is_supported("chargingCurrentLimit")
            && none == Err(ProtocolError::NotSupported),
        "units converted, ERROR fields empty, unsupported vehicle told apart",
    );

    let place = client.location(token, vin).await?;
    server.state().location_forbidden = true;
    let elsewhere = client.location(token, vin).await;
    server.state().location_forbidden = false;
    report.add(
        "location_and_region_limit",
        place.is_some_and(|p| p.latitude > 57.0 && p.longitude < 12.0)
            && elsewhere == Err(ProtocolError::NotSupported),
        "longitude-first GeoJSON; 403 outside EMEA gives NotSupported",
    );
    Ok(())
}

async fn limit_checks(
    server: &FakeVolvoServer,
    client: &VolvoClient,
    token: &str,
    report: &mut SelfTestReport,
) -> Result<()> {
    server.state().next_failures.push_back((429, Some("120")));
    let before = server.count("GET", "/odometer");
    let limited = client.odometer(token, FAKE_VIN_ELECTRIC).await;
    report.add(
        "rate_limit_with_retry_after",
        limited
            == Err(ProtocolError::RateLimited {
                retry_after_secs: Some(120),
            })
            && server.count("GET", "/odometer") == before + 1,
        "429 gives RateLimited with its wait, without a retry",
    );

    server.state().primary_key_revoked = true;
    let moved = client.odometer(token, FAKE_VIN_ELECTRIC).await.is_ok();
    let bad_token = client.odometer("expired", FAKE_VIN_ELECTRIC).await;
    server.state().primary_key_revoked = false;
    report.add(
        "api_key_fallback_for_reads",
        moved && bad_token == Err(ProtocolError::Unauthorized),
        "a refused key moves reads to the secondary key; a refused token does not",
    );
    Ok(())
}

async fn command_checks(
    server: &FakeVolvoServer,
    client: &VolvoClient,
    token: &str,
    report: &mut SelfTestReport,
) -> Result<()> {
    let vin = FAKE_VIN_PETROL;
    let offered = client.commands(token, vin).await?;
    let start = VolvoCommand::EngineStart {
        runtime_minutes: 10,
    };
    let href = start.resolve_href(&offered)?;
    let done = client
        .invoke_command(token, vin, &href, Some(&start.request_body()?))
        .await;
    let sent = server.state().requests.last().cloned();
    let electric = client.commands(token, FAKE_VIN_ELECTRIC).await?;
    report.add(
        "command_discovery_and_dispatch",
        done.is_ok()
            && sent.is_some_and(|request| request.body == r#"{"runtimeMinutes":10}"#)
            && start.resolve_href(&electric) == Err(ProtocolError::NotSupported),
        "sent as offered by the vehicle; a command it lacks is refused",
    );

    let impatient = VolvoClient::with_timeouts(
        server.config(),
        Timeouts {
            command: Duration::from_millis(200),
            ..Timeouts::default()
        },
    )?;
    let mut single = true;
    for (behaviour, expected) in [
        (
            CommandBehaviour::Status("REJECTED"),
            ProtocolError::rejected("REJECTED"),
        ),
        (CommandBehaviour::Http(415), ProtocolError::HttpStatus(415)),
        (CommandBehaviour::Http(401), ProtocolError::Unauthorized),
        (CommandBehaviour::Http(500), ProtocolError::OutcomeUnknown),
        (
            CommandBehaviour::DropConnection,
            ProtocolError::OutcomeUnknown,
        ),
        (CommandBehaviour::Stall, ProtocolError::OutcomeUnknown),
    ] {
        server.state().command = behaviour;
        let before = server.count("POST", "/commands/");
        let outcome = impatient.invoke_command(token, vin, "lock", None).await;
        single &= outcome == Err(expected) && server.count("POST", "/commands/") == before + 1;
    }
    server.state().command = CommandBehaviour::Status("COMPLETED");
    report.add(
        "commands_are_single_shot",
        single,
        "one POST for a rejection, 415, 401, 500, lost connection, and timeout",
    );
    Ok(())
}
