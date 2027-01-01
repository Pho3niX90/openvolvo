//! `keys.json`, `session.json`, and the PKCE file: written atomically, readable by their owner
//! only.

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use openvolvo_client::VolvoClientConfig;
use openvolvo_protocol::{DEFAULT_API_BASE_URL, DEFAULT_AUTH_BASE_URL};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// The operator's credentials. The base URLs are for tests.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Keys {
    #[serde(default)]
    vcc_api_key: String,
    vcc_api_key_secondary: Option<String>,
    pub client_id: String,
    #[serde(default)]
    client_secret: String,
    auth_base_url: Option<String>,
    api_base_url: Option<String>,
}

impl Keys {
    pub fn load(path: &Path) -> Result<Self, String> {
        warn_if_shared(path);
        read_json(path)
    }

    pub fn auth_base_url(&self) -> &str {
        self.auth_base_url
            .as_deref()
            .unwrap_or(DEFAULT_AUTH_BASE_URL)
    }

    pub fn into_config(self) -> VolvoClientConfig {
        VolvoClientConfig {
            auth_base_url: self.auth_base_url().to_owned(),
            api_base_url: self
                .api_base_url
                .unwrap_or_else(|| DEFAULT_API_BASE_URL.to_owned()),
            vcc_api_key: self.vcc_api_key,
            vcc_api_key_secondary: self.vcc_api_key_secondary,
            client_id: self.client_id,
            client_secret: self.client_secret,
        }
    }
}

/// The tokens of one sign-in.
#[derive(Serialize, Deserialize)]
pub struct Session {
    pub access_token: String,
    pub refresh_token: String,
    /// Unix seconds.
    pub expires_at: Option<u64>,
    /// The granted scopes, separated by spaces.
    pub scope: Option<String>,
}

impl Session {
    pub fn load(path: &Path) -> Result<Self, String> {
        warn_if_shared(path);
        read_json(path)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        write_json(path, self)
    }
}

/// What `authorize-url` keeps for `exchange-code`.
#[derive(Serialize, Deserialize)]
pub struct Pkce {
    pub verifier: String,
    pub state: String,
    pub redirect_uri: String,
}

/// Parse errors name the place, and never repeat what the file holds.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| {
        format!(
            "{} is not in the expected format (line {}, column {})",
            path.display(),
            e.line(),
            e.column()
        )
    })
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let mut text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    text.push('\n');
    let temp = write_temp(path, text.as_bytes())?;
    fs::rename(&temp, path).map_err(|e| {
        let _ = fs::remove_file(&temp);
        format!("write {}: {e}", path.display())
    })?;
    #[cfg(unix)]
    if let Ok(dir) = File::open(parent_of(path)) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Make sure that `path` can be written, before a token is used that works only once.
pub fn check_writable(path: &Path) -> Result<(), String> {
    if path.is_dir() {
        return Err(format!("{} is a directory", path.display()));
    }
    let temp = write_temp(path, b"{}")?;
    fs::remove_file(&temp).map_err(|e| format!("remove {}: {e}", temp.display()))
}

/// Refuse to let one file take the place of another.
pub fn check_distinct(paths: &[&Path]) -> Result<(), String> {
    let full = |path: &Path| {
        let dir = fs::canonicalize(parent_of(path)).unwrap_or_else(|_| parent_of(path).into());
        fs::canonicalize(path).unwrap_or_else(|_| dir.join(path.file_name().unwrap_or_default()))
    };
    for (index, path) in paths.iter().enumerate() {
        if paths[..index].iter().any(|other| full(other) == full(path)) {
            return Err(format!("{} is given for two purposes", path.display()));
        }
    }
    Ok(())
}

fn parent_of(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options
}

fn write_temp(path: &Path, bytes: &[u8]) -> Result<PathBuf, String> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("{} is not a file name", path.display()))?;
    let temp = path.with_file_name(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let fail = |e| format!("write next to {}: {e}", path.display());
    let mut file = private_options()
        .write(true)
        .create_new(true)
        .open(&temp)
        .map_err(fail)?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&temp);
        return Err(fail(e));
    }
    Ok(temp)
}

/// Keeps two processes from using the same refresh token, which would end the session.
pub struct SessionLock {
    _file: File,
}

impl SessionLock {
    pub fn acquire(session: &Path) -> Result<Self, String> {
        let name = session
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| format!("{} is not a file name", session.display()))?;
        let path = session.with_file_name(format!("{name}.lock"));
        let fail = |e| format!("lock {}: {e}", path.display());
        let file = private_options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(fail)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => {
                eprintln!("waiting for another openvolvo process that uses this session...");
                file.lock().map_err(fail)?;
            }
            Err(fs::TryLockError::Error(e)) => return Err(fail(e)),
        }
        Ok(Self { _file: file })
    }
}

fn warn_if_shared(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if fs::metadata(path).is_ok_and(|meta| meta.permissions().mode() & 0o077 != 0) {
            eprintln!(
                "warning: others can access {}; run chmod 600 on it",
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}
