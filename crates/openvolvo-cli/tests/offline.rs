//! The binary, without a network: on its own, and against a loopback server.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicU32, Ordering};

use openvolvo_client::testing::{
    CommandBehaviour, FAKE_API_KEY, FAKE_CLIENT_ID, FAKE_CLIENT_SECRET, FAKE_REDIRECT_URI,
    FAKE_VIN_ELECTRIC, FAKE_VIN_PETROL, FakeVolvoServer,
};
use serde_json::{Value, json};
use tokio::process::Command;

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

/// A directory of its own for one test, removed at its end.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "openvolvo-cli-test-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }

    fn json(&self, name: &str) -> Value {
        serde_json::from_str(&fs::read_to_string(self.0.join(name)).unwrap()).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_openvolvo"))
        .args(args)
        .output()
        .await
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn write_private(path: &Path, value: &Value) {
    fs::write(path, value.to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// A fake server, and files for a sign-in on it.
struct Setup {
    server: FakeVolvoServer,
    dir: Dir,
    keys: String,
    session: String,
}

impl Setup {
    async fn new() -> Self {
        let server = FakeVolvoServer::start().await.unwrap();
        let dir = Dir::new();
        let (keys, session) = (dir.path("keys.json"), dir.path("session.json"));
        write_private(
            Path::new(&keys),
            &json!({
                "vcc_api_key": FAKE_API_KEY,
                "client_id": FAKE_CLIENT_ID,
                "client_secret": FAKE_CLIENT_SECRET,
                "auth_base_url": server.auth_base_url(),
                "api_base_url": server.api_base_url(),
            }),
        );
        Self {
            server,
            dir,
            keys,
            session,
        }
    }

    async fn signed_in() -> Self {
        let setup = Self::new().await;
        let client = setup.server.client().unwrap();
        let tokens = setup.server.sign_in(&client).await.unwrap();
        write_private(
            Path::new(&setup.session),
            &json!({
                "access_token": tokens.access_token,
                "refresh_token": tokens.refresh_token,
                "scope": tokens.scope,
            }),
        );
        setup
    }

    async fn live(&self, command: &str, more: &[&str]) -> Output {
        let mut args = vec![
            "--allow-live",
            command,
            "--keys",
            &self.keys,
            "--session",
            &self.session,
        ];
        args.extend(more);
        run(&args).await
    }
}

#[cfg(unix)]
fn mode(path: &str) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[tokio::test]
async fn self_test_needs_no_flag() {
    let out = run(&["self-test"]).await;
    let printed = text(&out.stdout);
    assert!(out.status.success(), "{printed}{}", text(&out.stderr));
    assert!(printed.contains("[PASS] commands_are_single_shot"));
    assert!(!printed.contains("[FAIL]"));
}

#[tokio::test]
async fn every_live_command_needs_allow_live() {
    let setup = Setup::signed_in().await;
    let before = setup.server.state().requests.len();
    let out = setup.dir.path("report.json");
    for (command, more) in [
        (
            "exchange-code",
            &["--code", "c", "--verifier", "v", "--redirect-uri", "x://y"][..],
        ),
        ("refresh", &[]),
        ("vehicles", &[]),
        ("details", &[]),
        ("status", &[]),
        ("energy", &[]),
        ("location", &[]),
        ("commands", &[]),
        ("pilot", &["--out", &out]),
        (
            "send-command",
            &["--command", "unlock", "--confirm-open", "--vin", "1"],
        ),
    ] {
        let mut args = vec![command, "--keys", &setup.keys, "--session", &setup.session];
        args.extend(more);
        let out = run(&args).await;
        assert!(!out.status.success(), "{command}");
        assert!(text(&out.stderr).contains("--allow-live"), "{command}");
    }
    assert_eq!(setup.server.state().requests.len(), before);
}

#[tokio::test]
async fn opening_and_engine_start_need_confirmation() {
    let setup = Setup::signed_in().await;
    let before = setup.server.state().requests.len();
    for command in ["unlock", "engine-start"] {
        let out = setup
            .live("send-command", &["--command", command, "--vin", "2"])
            .await;
        assert!(!out.status.success());
        assert!(text(&out.stderr).contains("--confirm-open"), "{command}");
    }
    for bad in [
        &[
            "--command",
            "engine-start",
            "--runtime-minutes",
            "16",
            "--confirm-open",
        ][..],
        &["--command", "lock", "--runtime-minutes", "5"],
    ] {
        assert!(!setup.live("send-command", bad).await.status.success());
    }
    assert_eq!(setup.server.state().requests.len(), before, "all offline");
}

#[tokio::test]
async fn sign_in_and_refresh_keep_the_rotated_token() {
    let setup = Setup::new().await;
    let pkce = setup.dir.path("pkce.json");
    let out = run(&[
        "authorize-url",
        "--keys",
        &setup.keys,
        "--redirect-uri",
        FAKE_REDIRECT_URI,
        "--out",
        &pkce,
    ])
    .await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("Remember me"));
    let url = text(&out.stdout).trim().to_owned();
    assert!(!url.contains("unlock"), "controls are opt-in");
    let saved = setup.dir.json("pkce.json");
    assert!(!url.contains(saved["verifier"].as_str().unwrap()));

    let code = setup.server.approve_sign_in(&url).unwrap();
    let wrong = setup
        .live(
            "exchange-code",
            &["--code", &code, "--pkce", &pkce, "--state", "other"],
        )
        .await;
    assert!(!wrong.status.success(), "a foreign state is refused");
    assert_eq!(setup.server.count("POST", "/token"), 0);

    let state = saved["state"].as_str().unwrap();
    let out = setup
        .live(
            "exchange-code",
            &["--code", &code, "--pkce", &pkce, "--state", state],
        )
        .await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let first = setup.dir.json("session.json");
    #[cfg(unix)]
    for file in [&pkce, &setup.session] {
        assert_eq!(mode(file), 0o600, "{file}");
    }

    for _ in 0..2 {
        let out = setup.live("refresh", &[]).await;
        assert!(out.status.success(), "{}", text(&out.stderr));
    }
    let last = setup.dir.json("session.json");
    assert_ne!(first["refresh_token"], last["refresh_token"]);
    assert_ne!(first["access_token"], last["access_token"]);
    assert!(last["expires_at"].as_u64().is_some());

    setup.server.state().omit_rotated_token = true;
    assert!(setup.live("refresh", &[]).await.status.success());
    assert_eq!(
        setup.dir.json("session.json")["refresh_token"],
        last["refresh_token"]
    );
    let leftovers = fs::read_dir(&setup.dir.0)
        .unwrap()
        .filter(|entry| {
            let name = entry.as_ref().unwrap().file_name();
            name.to_str().unwrap().contains(".tmp.")
        })
        .count();
    assert_eq!(leftovers, 0);
}

#[tokio::test]
async fn authorize_url_prints_what_exchange_code_needs() {
    let setup = Setup::new().await;
    let out = run(&[
        "authorize-url",
        "--keys",
        &setup.keys,
        "--redirect-uri",
        FAKE_REDIRECT_URI,
        "--include-controls",
    ])
    .await;
    let printed = text(&out.stdout);
    let url = printed.lines().next().unwrap();
    assert!(url.contains("conve%3Aunlock"));
    let verifier = printed
        .lines()
        .find_map(|line| line.strip_prefix("verifier: "))
        .unwrap();
    let code = setup.server.approve_sign_in(url).unwrap();
    let out = setup
        .live(
            "exchange-code",
            &[
                "--code",
                &code,
                "--verifier",
                verifier,
                "--redirect-uri",
                FAKE_REDIRECT_URI,
            ],
        )
        .await;
    assert!(out.status.success(), "{}", text(&out.stderr));
}

#[tokio::test]
async fn a_foreign_id_token_is_not_stored() {
    let setup = Setup::new().await;
    setup.server.state().id_token_issuer = Some("https://issuer.example.test".into());
    let out = run(&[
        "authorize-url",
        "--keys",
        &setup.keys,
        "--redirect-uri",
        FAKE_REDIRECT_URI,
    ])
    .await;
    let printed = text(&out.stdout);
    let mut lines = printed.lines();
    let code = setup.server.approve_sign_in(lines.next().unwrap()).unwrap();
    let verifier = lines.next().unwrap().trim_start_matches("verifier: ");
    let out = setup
        .live(
            "exchange-code",
            &[
                "--code",
                &code,
                "--verifier",
                verifier,
                "--redirect-uri",
                FAKE_REDIRECT_URI,
            ],
        )
        .await;
    assert!(!out.status.success());
    assert!(!Path::new(&setup.session).exists());
}

#[tokio::test]
async fn reads_print_json_and_hide_the_vin() {
    let setup = Setup::signed_in().await;
    let several = setup.live("status", &[]).await;
    assert!(text(&several.stderr).contains("--vin"));

    for (command, expected) in [
        ("vehicles", "1. ***0001"),
        ("details", "\"powertrain\": \"electric\""),
        ("status", "\"LOW_PRESSURE\""),
        ("energy", "\"PROVIDING_POWER\""),
        ("location", "57.70887"),
        ("commands", "\"HONK_AND_FLASH\""),
    ] {
        let vin: &[&str] = if command == "vehicles" {
            &[]
        } else {
            &["--vin", "0001"]
        };
        let out = setup.live(command, vin).await;
        let printed = text(&out.stdout);
        assert!(out.status.success(), "{command}: {}", text(&out.stderr));
        assert!(printed.contains(expected), "{command}: {printed}");
        assert!(!printed.contains(FAKE_VIN_ELECTRIC), "{command}");
    }
    let full = setup.live("vehicles", &["--show-vin"]).await;
    assert!(text(&full.stdout).contains(FAKE_VIN_ELECTRIC));
    assert_eq!(setup.server.count("POST", "/commands/"), 0);
}

#[tokio::test]
async fn pilot_report_holds_nothing_private() {
    let setup = Setup::signed_in().await;
    let path = setup.dir.path("pilot-report.json");
    let out = setup.live("pilot", &["--vin", "1", "--out", &path]).await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let report = setup.dir.json("pilot-report.json");
    let raw = report.to_string();
    for private in [
        FAKE_VIN_ELECTRIC,
        FAKE_VIN_PETROL,
        "fake-access",
        "fake-refresh",
        FAKE_API_KEY,
        FAKE_CLIENT_ID,
        FAKE_CLIENT_SECRET,
        "57.70",
        "11.97",
        "https://",
        "example.test",
    ] {
        assert!(!raw.contains(private), "{private} in {raw}");
    }
    assert_eq!(report["complete"], true);
    let results = &report["results"];
    assert_eq!(results["details"]["model"], "EX30");
    assert_eq!(results["odometer"]["odometer"]["value"], 30_000.0);
    assert_eq!(
        results["energy_state"]["chargingCurrentLimit"]["errorCode"],
        "NOT_SUPPORTED"
    );
    assert_eq!(results["location"]["has_position"], true);
    assert_eq!(setup.server.count("POST", "/commands/"), 0);
    #[cfg(unix)]
    assert_eq!(mode(&path), 0o600);

    let clash = setup
        .live("pilot", &["--vin", "1", "--out", &setup.session])
        .await;
    assert!(!clash.status.success(), "the session is not overwritten");
    assert!(setup.dir.json("session.json")["refresh_token"].is_string());
}

#[tokio::test]
async fn a_rate_limit_ends_the_report_early() {
    let setup = Setup::signed_in().await;
    let path = setup.dir.path("pilot-report.json");
    setup.server.state().limited_path = Some("/fuel");
    let out = setup.live("pilot", &["--vin", "1", "--out", &path]).await;
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("retry after 60s"));

    let report = setup.dir.json("pilot-report.json");
    assert_eq!(report["complete"], false);
    let results = &report["results"];
    assert_eq!(results["odometer"]["odometer"]["unit"], "km");
    assert_eq!(results["fuel"]["error"], "rate_limited");
    assert_eq!(results["doors"]["skipped"], true);
    assert_eq!(setup.server.count("GET", "/doors"), 0, "no further calls");
}

#[tokio::test]
async fn one_missing_reading_does_not_end_the_report() {
    let setup = Setup::signed_in().await;
    let path = setup.dir.path("pilot-report.json");
    setup.server.state().location_forbidden = true;
    let out = setup.live("pilot", &["--vin", "2", "--out", &path]).await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    let report = setup.dir.json("pilot-report.json");
    for section in ["energy_state", "location"] {
        assert_eq!(report["results"][section]["error"], "not_supported");
    }
    assert_eq!(report["results"]["details"]["powertrain"], "ice");
}

#[tokio::test]
async fn commands_are_sent_once_and_reported_plainly() {
    let setup = Setup::signed_in().await;
    let start = [
        "--vin",
        "2",
        "--command",
        "engine-start",
        "--runtime-minutes",
        "5",
        "--confirm-open",
    ];
    let out = setup.live("send-command", &start).await;
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("carried out"));
    assert_eq!(
        setup.server.state().requests.last().unwrap().body,
        r#"{"runtimeMinutes":5}"#
    );

    setup.server.state().command = CommandBehaviour::Status("DELIVERED");
    let out = setup
        .live("send-command", &["--vin", "1", "--command", "lock"])
        .await;
    assert!(text(&out.stdout).contains("not confirmed yet"));

    setup.server.state().command = CommandBehaviour::DropConnection;
    let before = setup.server.count("POST", "/commands/");
    let out = setup
        .live("send-command", &["--vin", "1", "--command", "lock"])
        .await;
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("Check the vehicle"));
    assert_eq!(setup.server.count("POST", "/commands/"), before + 1);

    let out = setup.live("send-command", &start[2..]).await;
    assert!(!out.status.success(), "several vehicles and none chosen");
}

#[tokio::test]
async fn a_command_needs_its_scope() {
    let setup = Setup::signed_in().await;
    let mut session = setup.dir.json("session.json");
    session["scope"] = json!("openid conve:lock");
    write_private(Path::new(&setup.session), &session);
    let out = setup
        .live("send-command", &["--vin", "1", "--command", "honk"])
        .await;
    assert!(text(&out.stderr).contains("--include-controls"));
    assert_eq!(setup.server.count("POST", "/commands/"), 0);
}

#[tokio::test]
async fn an_expired_session_says_to_refresh() {
    let setup = Setup::signed_in().await;
    let mut session = setup.dir.json("session.json");
    session["expires_at"] = json!(1);
    write_private(Path::new(&setup.session), &session);
    let out = setup.live("vehicles", &[]).await;
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("refresh"));
}

#[tokio::test]
async fn a_broken_keys_file_is_not_repeated() {
    let dir = Dir::new();
    let keys = dir.path("keys.json");
    fs::write(&keys, r#"{"client_id": "x", "client_secrte": "hunter2"}"#).unwrap();
    let out = run(&[
        "authorize-url",
        "--keys",
        &keys,
        "--redirect-uri",
        "https://a.test",
    ])
    .await;
    assert!(!out.status.success());
    let errors = text(&out.stderr);
    assert!(
        !errors.contains("hunter2") && !errors.contains("secrte"),
        "{errors}"
    );
}
