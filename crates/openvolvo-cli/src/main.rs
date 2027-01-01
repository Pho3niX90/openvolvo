//! Command line for `openvolvo`: offline self-test, Volvo ID sign-in, read-only telemetry, a
//! redacted pilot report, and gated commands.

#![forbid(unsafe_code)]

mod files;
mod report;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::{Args, Parser, Subcommand, ValueEnum};
use openvolvo_client::VolvoClient;
use openvolvo_client::testing::self_test;
use openvolvo_protocol::{
    AuthorizeParams, InvokeStatus, ProtocolError, TokenResponse, VehicleRef, VolvoCommand,
    build_authorize_url, pkce_challenge_s256, requested_scope, shorten_vin,
};
use serde_json::{Value, json};

use crate::files::{Keys, Pkce, Session, SessionLock};
use crate::report::Sections;

#[derive(Parser)]
#[command(
    name = "openvolvo",
    version,
    about = "Unofficial command line for the official Volvo Cars APIs"
)]
struct Cli {
    /// Required by every command that contacts Volvo.
    #[arg(long, global = true)]
    allow_live: bool,

    #[command(subcommand)]
    action: Action,
}

#[derive(Args)]
struct Auth {
    /// File with the application's credentials (see the README).
    #[arg(long)]
    keys: PathBuf,
    /// File with the tokens of the sign-in.
    #[arg(long)]
    session: PathBuf,
}

#[derive(Args)]
struct Target {
    #[command(flatten)]
    auth: Auth,
    /// Full VIN, its last 4 or more characters, or the vehicle's number in `vehicles`. Not
    /// needed when the account has one vehicle.
    #[arg(long)]
    vin: Option<String>,
}

#[derive(Subcommand)]
enum Action {
    /// Test the client against a fake server on this machine. Makes no outside connection.
    SelfTest,

    /// Make the address to sign in at, offline.
    AuthorizeUrl {
        #[arg(long)]
        keys: PathBuf,
        /// As registered for the application in the developer portal.
        #[arg(long)]
        redirect_uri: String,
        /// Ask for the scopes of remote commands too.
        #[arg(long)]
        include_controls: bool,
        /// Keep the PKCE verifier and state in this file (0600) and do not print them.
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Exchange the code from the redirect for tokens. Requires `--allow-live`.
    ExchangeCode {
        #[command(flatten)]
        auth: Auth,
        /// `code` of the address that the browser was sent to.
        #[arg(long)]
        code: String,
        /// The verifier that `authorize-url` printed.
        #[arg(long, required_unless_present = "pkce", conflicts_with = "pkce")]
        verifier: Option<String>,
        /// The same as for `authorize-url`.
        #[arg(long, required_unless_present = "pkce")]
        redirect_uri: Option<String>,
        /// The file from `authorize-url --out`, in place of the verifier and redirect URI.
        #[arg(long, requires = "state")]
        pkce: Option<PathBuf>,
        /// `state` of the address that the browser was sent to, to check against the file.
        #[arg(long, requires = "pkce")]
        state: Option<String>,
    },

    /// Get new tokens and store them. Requires `--allow-live`.
    Refresh {
        #[command(flatten)]
        auth: Auth,
    },

    /// List the account's vehicles. Requires `--allow-live`.
    Vehicles {
        #[command(flatten)]
        auth: Auth,
        /// Print full VINs.
        #[arg(long)]
        show_vin: bool,
    },

    /// Model, year, and powertrain of a vehicle. Requires `--allow-live`.
    Details {
        #[command(flatten)]
        target: Target,
        /// Print the full VIN and the image addresses.
        #[arg(long)]
        show_vin: bool,
    },

    /// Odometer, engine, fuel, statistics, doors, windows, and tyres. Requires `--allow-live`.
    Status {
        #[command(flatten)]
        target: Target,
    },

    /// Battery and charging. Requires `--allow-live`.
    Energy {
        #[command(flatten)]
        target: Target,
    },

    /// Last known position, as exact coordinates. Requires `--allow-live`.
    Location {
        #[command(flatten)]
        target: Target,
    },

    /// The remote commands that a vehicle offers. Requires `--allow-live`.
    Commands {
        #[command(flatten)]
        target: Target,
    },

    /// Write a read-only report without VINs, tokens, positions, or image addresses. Requires
    /// `--allow-live`.
    Pilot {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        out: PathBuf,
    },

    /// Send one remote command, once. Requires `--allow-live`, and `--confirm-open` to unlock or
    /// to start the engine.
    SendCommand {
        #[command(flatten)]
        target: Target,
        #[arg(long, value_enum)]
        command: CommandKind,
        /// For `engine-start`: 1 to 15, and 15 when left out.
        #[arg(long)]
        runtime_minutes: Option<u8>,
        /// Confirm that the vehicle may be unlocked or its engine started.
        #[arg(long)]
        confirm_open: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CommandKind {
    Lock,
    Unlock,
    ClimatizationStart,
    ClimatizationStop,
    EngineStart,
    EngineStop,
    HonkAndFlash,
    Flash,
    Honk,
}

impl CommandKind {
    fn with_runtime(self, minutes: Option<u8>) -> Result<VolvoCommand, String> {
        if minutes.is_some() && !matches!(self, Self::EngineStart) {
            return Err("--runtime-minutes is for engine-start only".into());
        }
        Ok(match self {
            Self::Lock => VolvoCommand::Lock,
            Self::Unlock => VolvoCommand::Unlock,
            Self::ClimatizationStart => VolvoCommand::ClimatizationStart,
            Self::ClimatizationStop => VolvoCommand::ClimatizationStop,
            Self::EngineStart => VolvoCommand::EngineStart {
                runtime_minutes: minutes.unwrap_or(15),
            },
            Self::EngineStop => VolvoCommand::EngineStop,
            Self::HonkAndFlash => VolvoCommand::HonkAndFlash,
            Self::Flash => VolvoCommand::Flash,
            Self::Honk => VolvoCommand::Honk,
        })
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    let offline = matches!(cli.action, Action::SelfTest | Action::AuthorizeUrl { .. });
    if !offline && !cli.allow_live {
        return Err("refusing to contact Volvo without --allow-live".into());
    }
    match cli.action {
        Action::SelfTest => run_self_test().await,
        Action::AuthorizeUrl {
            keys,
            redirect_uri,
            include_controls,
            out,
        } => authorize_url(&keys, redirect_uri, include_controls, out.as_deref()),
        Action::ExchangeCode {
            auth,
            code,
            verifier,
            redirect_uri,
            pkce,
            state,
        } => {
            let pkce = match (pkce, verifier, redirect_uri) {
                (Some(path), _, redirect_uri) => {
                    let mut pkce: Pkce = files::read_json(&path)?;
                    if state.as_deref() != Some(pkce.state.as_str()) {
                        return Err("the state is not the one of this sign-in; start again".into());
                    }
                    if let Some(redirect_uri) = redirect_uri {
                        pkce.redirect_uri = redirect_uri;
                    }
                    pkce
                }
                (None, Some(verifier), Some(redirect_uri)) => Pkce {
                    verifier,
                    redirect_uri,
                    state: String::new(),
                },
                _ => return Err("--verifier and --redirect-uri, or --pkce, are needed".into()),
            };
            exchange_code(&auth, &code, &pkce).await
        }
        Action::Refresh { auth } => refresh(&auth).await,
        Action::Vehicles { auth, show_vin } => vehicles(&auth, show_vin).await,
        Action::Details { target, show_vin } => details(&target, show_vin).await,
        Action::Status { target } => {
            let live = Live::open(&target).await?;
            let mut all = Sections::default();
            report::add_status(&mut all, &live.client, live.token(), &live.vin).await;
            print_sections(all)
        }
        Action::Energy { target } => {
            let live = Live::open(&target).await?;
            let mut all = Sections::default();
            report::add_energy(&mut all, &live.client, live.token(), &live.vin).await;
            print_sections(all)
        }
        Action::Location { target } => {
            let live = Live::open(&target).await?;
            let place = live
                .client
                .location(live.token(), &live.vin)
                .await
                .map_err(|e| explain(&e))?;
            print_json(&json!({ "location": place }))
        }
        Action::Commands { target } => commands(&target).await,
        Action::Pilot { target, out } => pilot(&target, &out).await,
        Action::SendCommand {
            target,
            command,
            runtime_minutes,
            confirm_open,
        } => {
            let command = command.with_runtime(runtime_minutes)?;
            send_command(&target, command, confirm_open).await
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Offline

async fn run_self_test() -> Result<(), String> {
    let report = self_test().await.map_err(|e| e.to_string())?;
    for check in &report.checks {
        let mark = if check.passed { "PASS" } else { "FAIL" };
        println!("[{mark}] {} - {}", check.name, check.detail);
    }
    if !report.passed() {
        return Err("self-test failed".into());
    }
    println!("all {} checks passed", report.checks.len());
    Ok(())
}

/// 256 random bits as 43 characters, which also is a valid PKCE verifier.
fn random_token() -> Result<String, String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| format!("no randomness: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn authorize_url(
    keys_path: &Path,
    redirect_uri: String,
    include_controls: bool,
    out: Option<&Path>,
) -> Result<(), String> {
    if let Some(out) = out {
        files::check_distinct(&[keys_path, out])?;
    }
    let keys = Keys::load(keys_path)?;
    let pkce = Pkce {
        verifier: random_token()?,
        state: random_token()?,
        redirect_uri,
    };
    let url = build_authorize_url(&AuthorizeParams {
        auth_base_url: keys.auth_base_url(),
        client_id: &keys.client_id,
        redirect_uri: &pkce.redirect_uri,
        scope: &requested_scope(include_controls),
        state: &pkce.state,
        code_challenge: &pkce_challenge_s256(&pkce.verifier),
    })
    .map_err(|e| e.to_string())?;
    if let Some(out) = out {
        files::write_json(out, &pkce)?;
        println!("{url}");
        eprintln!("verifier and state are in {}", out.display());
    } else {
        println!("{url}");
        println!("verifier: {}", pkce.verifier);
        println!("state: {}", pkce.state);
    }
    eprintln!(
        "Tick \"Remember me\" on Volvo's sign-in page: without it, the refresh token ends with \
         the browser's sign-in, and with it, it can last up to 180 days.\n\
         Afterwards, check that the `state` in the address you are sent to is the one above."
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Sign-in

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn client_for(keys: &Path) -> Result<VolvoClient, String> {
    VolvoClient::new(Keys::load(keys)?.into_config()).map_err(|error| match error {
        ProtocolError::NotConfigured => {
            "keys.json needs vcc_api_key, client_id, and client_secret".into()
        }
        other => other.to_string(),
    })
}

/// The session for an answer. `previous` is the refresh token to keep when there is no new one.
fn session_from(tokens: TokenResponse, previous: Option<&Session>) -> Result<Session, String> {
    Ok(Session {
        access_token: tokens.access_token,
        refresh_token: tokens
            .refresh_token
            .or_else(|| previous.map(|session| session.refresh_token.clone()))
            .ok_or("Volvo gave no refresh token; check the application's settings")?,
        expires_at: tokens
            .expires_in
            .map(|lifetime| now_unix().saturating_add(lifetime)),
        scope: tokens
            .scope
            .or_else(|| previous.and_then(|session| session.scope.clone())),
    })
}

async fn exchange_code(auth: &Auth, code: &str, pkce: &Pkce) -> Result<(), String> {
    files::check_distinct(&[&auth.keys, &auth.session])?;
    let client = client_for(&auth.keys)?;
    let _lock = SessionLock::acquire(&auth.session)?;
    files::check_writable(&auth.session)?;
    let tokens = client
        .exchange_code(code, &pkce.verifier, &pkce.redirect_uri)
        .await
        .map_err(|error| match error {
            ProtocolError::InvalidGrant => {
                "Volvo refused the code: it works once and for a short time. Start again with \
                 authorize-url"
                    .into()
            }
            other => explain(&other),
        })?;
    client.validate_id_token(&tokens).map_err(|e| explain(&e))?;
    session_from(tokens, None)?.save(&auth.session)?;
    println!("signed in; tokens are in {}", auth.session.display());
    Ok(())
}

async fn refresh(auth: &Auth) -> Result<(), String> {
    files::check_distinct(&[&auth.keys, &auth.session])?;
    let client = client_for(&auth.keys)?;
    // Before reading: another process may be about to replace the refresh token.
    let _lock = SessionLock::acquire(&auth.session)?;
    let old = Session::load(&auth.session)?;
    files::check_writable(&auth.session)?;
    let tokens = client
        .refresh_token(&old.refresh_token)
        .await
        .map_err(|error| match error {
            ProtocolError::OutcomeUnknown => {
                "no answer came back. Try again; if Volvo then refuses the refresh token, it was \
                 replaced and you have to sign in again"
                    .into()
            }
            other => explain(&other),
        })?;
    session_from(tokens, Some(&old))?
        .save(&auth.session)
        .map_err(|e| format!("{e}; the old refresh token has ended, so sign in again"))?;
    println!("tokens renewed");
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Reads

/// What an error means for the person at the terminal.
fn explain(error: &ProtocolError) -> String {
    let hint = match error {
        ProtocolError::Unauthorized => "; run `refresh`",
        ProtocolError::NotConfigured => "; check keys.json",
        _ => "",
    };
    format!("{error}{hint}")
}

fn print_json(value: &Value) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn print_sections(all: Sections) -> Result<(), String> {
    let stopped = all.stopped.clone();
    print_json(&all.into_value())?;
    stopped.map_or(Ok(()), |error| Err(explain(&error)))
}

fn open_session(auth: &Auth) -> Result<(VolvoClient, Session), String> {
    let client = client_for(&auth.keys)?;
    let session = Session::load(&auth.session)?;
    if session.expires_at.is_some_and(|at| at <= now_unix()) {
        return Err("the access token has expired; run `refresh`".into());
    }
    Ok((client, session))
}

/// A session with one of its vehicles.
struct Live {
    client: VolvoClient,
    session: Session,
    vehicles: Vec<VehicleRef>,
    vin: String,
}

impl Live {
    async fn open(target: &Target) -> Result<Self, String> {
        let (client, session) = open_session(&target.auth)?;
        let vehicles = client
            .list_vehicles(&session.access_token)
            .await
            .map_err(|e| explain(&e))?;
        let vin = select_vehicle(&vehicles, target.vin.as_deref())?;
        Ok(Self {
            client,
            session,
            vehicles,
            vin,
        })
    }

    fn token(&self) -> &str {
        &self.session.access_token
    }
}

/// Find the one vehicle that is meant. A selector that fits none or several is an error.
fn select_vehicle(vehicles: &[VehicleRef], selector: Option<&str>) -> Result<String, String> {
    let Some(selector) = selector.map(str::trim) else {
        return match vehicles {
            [] => Err("the account has no vehicles".into()),
            [only] => Ok(only.vin.clone()),
            _ => Err("the account has several vehicles; choose one with --vin".into()),
        };
    };
    if selector.len() < 4 {
        return selector
            .parse::<usize>()
            .ok()
            .and_then(|number| vehicles.get(number.checked_sub(1)?))
            .map(|car| car.vin.clone())
            .ok_or_else(|| "--vin is not a number from the vehicle list".into());
    }
    let wanted = selector.to_ascii_uppercase();
    let mut matching = vehicles
        .iter()
        .filter(|car| car.vin.to_ascii_uppercase().ends_with(&wanted));
    match (matching.next(), matching.next()) {
        (Some(one), None) => Ok(one.vin.clone()),
        (None, _) => Err("no vehicle on the account has that VIN".into()),
        _ => Err("several vehicles have a VIN with that ending; give more of it".into()),
    }
}

async fn vehicles(auth: &Auth, show_vin: bool) -> Result<(), String> {
    let (client, session) = open_session(auth)?;
    let list = client
        .list_vehicles(&session.access_token)
        .await
        .map_err(|e| explain(&e))?;
    for (index, car) in list.iter().enumerate() {
        let vin = if show_vin {
            car.vin.clone()
        } else {
            shorten_vin(&car.vin)
        };
        println!("{}. {vin}", index + 1);
    }
    if list.is_empty() {
        println!("the account has no vehicles");
    }
    Ok(())
}

async fn details(target: &Target, show_vin: bool) -> Result<(), String> {
    let live = Live::open(target).await?;
    let mut car = live
        .client
        .vehicle_details(live.token(), &live.vin)
        .await
        .map_err(|e| explain(&e))?;
    let powertrain = car.powertrain();
    if !show_vin {
        car.vin = shorten_vin(&car.vin);
        car.images = Default::default();
    }
    print_json(&json!({"details": car, "powertrain": powertrain}))
}

async fn commands(target: &Target) -> Result<(), String> {
    let live = Live::open(target).await?;
    let offered = live
        .client
        .commands(live.token(), &live.vin)
        .await
        .map_err(|e| explain(&e))?;
    let names: Vec<_> = offered.iter().map(|entry| entry.command.as_str()).collect();
    print_json(&json!({ "commands": names }))
}

async fn pilot(target: &Target, out: &Path) -> Result<(), String> {
    files::check_distinct(&[&target.auth.keys, &target.auth.session, out])?;
    files::check_writable(out)?;
    let live = Live::open(target).await?;
    let (report, stopped) = report::pilot(
        &live.client,
        live.token(),
        &live.vehicles,
        &live.vin,
        live.session.scope.as_deref(),
    )
    .await;
    let config = live.client.config();
    let secrets = live
        .vehicles
        .iter()
        .map(|car| car.vin.as_str())
        .chain([
            live.session.access_token.as_str(),
            &live.session.refresh_token,
            &config.vcc_api_key,
            &config.client_id,
            &config.client_secret,
        ])
        .chain(config.vcc_api_key_secondary.as_deref());
    if report::find_leak(&report, secrets) {
        return Err("the report would hold a VIN or credential; nothing was written".into());
    }
    files::write_json(out, &report)?;
    println!("report is in {}", out.display());
    stopped.map_or(Ok(()), |error| {
        Err(format!("the report is incomplete: {}", explain(&error)))
    })
}

// ---------------------------------------------------------------------------------------------
// Commands

async fn send_command(
    target: &Target,
    command: VolvoCommand,
    confirm_open: bool,
) -> Result<(), String> {
    let name = command.api_command_name();
    if command.is_sensitive() && !confirm_open {
        return Err(format!("refusing {name} without --confirm-open"));
    }
    let body = command.request_body().map_err(|e| e.to_string())?;
    let live = Live::open(target).await?;
    let granted = live.session.scope.as_deref();
    if granted.is_some_and(|all| {
        !all.split_whitespace()
            .any(|scope| scope == command.required_scope())
    }) {
        return Err(format!(
            "the sign-in does not allow {}; sign in again with authorize-url --include-controls",
            command.required_scope()
        ));
    }
    let offered = live
        .client
        .commands(live.token(), &live.vin)
        .await
        .map_err(|e| explain(&e))?;
    let href = command.resolve_href(&offered).map_err(|e| e.to_string())?;
    let answer = live
        .client
        .invoke_command(live.token(), &live.vin, &href, Some(&body))
        .await
        .map_err(|error| match error {
            ProtocolError::OutcomeUnknown => format!(
                "{name} was sent, but its outcome is unknown. Check the vehicle before sending \
                 anything again"
            ),
            other => format!("{name} was not carried out: {}", explain(&other)),
        })?;
    let outcome = match answer.status() {
        InvokeStatus::Completed => "carried out",
        _ => "accepted, and not confirmed yet",
    };
    println!("{name} on {}: {outcome}", shorten_vin(&live.vin));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_is_consistent() {
        use clap::CommandFactory as _;
        Cli::command().debug_assert();
    }

    #[test]
    fn a_vehicle_is_chosen_only_when_it_is_clear() {
        let cars: Vec<VehicleRef> = ["YV1FAKE0000000001", "YV1FAKE0000010001"]
            .map(|vin| VehicleRef { vin: vin.into() })
            .into();
        let of = |selector| select_vehicle(&cars, selector);
        assert_eq!(of(Some("2")).unwrap(), cars[1].vin);
        assert_eq!(of(Some("yv1fake0000000001")).unwrap(), cars[0].vin);
        assert_eq!(of(Some("10001")).unwrap(), cars[1].vin);
        for unclear in [
            None,
            Some("0001"),
            Some("0"),
            Some("3"),
            Some(""),
            Some("FAKE"),
        ] {
            assert!(of(unclear).is_err(), "{unclear:?}");
        }
        assert_eq!(select_vehicle(&cars[..1], None).unwrap(), cars[0].vin);
        assert!(select_vehicle(&[], None).is_err());
    }

    #[test]
    fn random_tokens_are_valid_verifiers_and_differ() {
        let (a, b) = (random_token().unwrap(), random_token().unwrap());
        assert_eq!(a.len(), 43);
        assert_ne!(a, b);
    }
}
