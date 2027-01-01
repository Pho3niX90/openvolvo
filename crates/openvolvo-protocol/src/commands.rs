//! Remote commands of the Connected Vehicle API v2.

use serde_json::{Value, json};

use crate::error::{ProtocolError, Result};
use crate::models::VehicleCommandEntry;

/// Shortest and longest engine run that can be asked for, in minutes.
pub const ENGINE_RUNTIME_MINUTES: std::ops::RangeInclusive<u8> = 1..=15;

/// A remote command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolvoCommand {
    Lock,
    Unlock,
    ClimatizationStart,
    ClimatizationStop,
    EngineStart { runtime_minutes: u8 },
    EngineStop,
    HonkAndFlash,
    Flash,
    Honk,
}

/// Every command path the API has, with the name it has in `/commands`.
const KNOWN_PATHS: &[(&str, &str)] = &[
    ("LOCK", "lock"),
    ("LOCK_REDUCED_GUARD", "lock-reduced-guard"),
    ("UNLOCK", "unlock"),
    ("CLIMATIZATION_START", "climatization-start"),
    ("CLIMATIZATION_STOP", "climatization-stop"),
    ("ENGINE_START", "engine-start"),
    ("ENGINE_STOP", "engine-stop"),
    ("HONK_AND_FLASH", "honk-flash"),
    ("FLASH", "flash"),
    ("HONK", "honk"),
];

impl VolvoCommand {
    /// The command's name in the answer of `GET .../commands`.
    #[must_use]
    pub const fn api_command_name(self) -> &'static str {
        match self {
            Self::Lock => "LOCK",
            Self::Unlock => "UNLOCK",
            Self::ClimatizationStart => "CLIMATIZATION_START",
            Self::ClimatizationStop => "CLIMATIZATION_STOP",
            Self::EngineStart { .. } => "ENGINE_START",
            Self::EngineStop => "ENGINE_STOP",
            Self::HonkAndFlash => "HONK_AND_FLASH",
            Self::Flash => "FLASH",
            Self::Honk => "HONK",
        }
    }

    /// The documented last part of the command's path, below `.../commands/`.
    #[must_use]
    pub const fn default_href(self) -> &'static str {
        match self {
            Self::Lock => "lock",
            Self::Unlock => "unlock",
            Self::ClimatizationStart => "climatization-start",
            Self::ClimatizationStop => "climatization-stop",
            Self::EngineStart { .. } => "engine-start",
            Self::EngineStop => "engine-stop",
            Self::HonkAndFlash => "honk-flash",
            Self::Flash => "flash",
            Self::Honk => "honk",
        }
    }

    /// The OAuth scope the vehicle owner has to grant for it.
    #[must_use]
    pub const fn required_scope(self) -> &'static str {
        match self {
            Self::Lock => "conve:lock",
            Self::Unlock => "conve:unlock",
            Self::ClimatizationStart | Self::ClimatizationStop => "conve:climatization_start_stop",
            Self::EngineStart { .. } | Self::EngineStop => "conve:engine_start_stop",
            Self::HonkAndFlash | Self::Flash | Self::Honk => "conve:honk_flash",
        }
    }

    /// Whether it opens the vehicle or runs its engine, and so needs an extra confirmation.
    #[must_use]
    pub const fn is_sensitive(self) -> bool {
        matches!(self, Self::Unlock | Self::EngineStart { .. })
    }

    /// The JSON body to send.
    ///
    /// Commands without parameters send an empty object: the API has been seen to refuse a
    /// missing body with HTTP 415, and a command must not be sent a second time to find out.
    pub fn request_body(self) -> Result<Value> {
        match self {
            Self::EngineStart { runtime_minutes } => {
                if !ENGINE_RUNTIME_MINUTES.contains(&runtime_minutes) {
                    return Err(ProtocolError::input(format!(
                        "engine runtime must be {} to {} minutes",
                        ENGINE_RUNTIME_MINUTES.start(),
                        ENGINE_RUNTIME_MINUTES.end()
                    )));
                }
                Ok(json!({ "runtimeMinutes": runtime_minutes }))
            }
            _ => Ok(json!({})),
        }
    }

    /// Find the command among those the vehicle offers, and give its path below `.../commands/`.
    ///
    /// [`ProtocolError::NotSupported`] when the vehicle does not list it. An entry whose link
    /// leads to *another* command (say `LOCK` to `unlock`) is refused, so that a wrong answer
    /// cannot get around the confirmation of a sensitive command.
    pub fn resolve_href(self, offered: &[VehicleCommandEntry]) -> Result<String> {
        let name = self.api_command_name();
        let entry = offered
            .iter()
            .find(|entry| entry.command.eq_ignore_ascii_case(name))
            .ok_or(ProtocolError::NotSupported)?;
        let Some(href) = entry.href.as_deref() else {
            return Ok(self.default_href().to_owned());
        };
        let slug = command_slug(href)?;
        if KNOWN_PATHS
            .iter()
            .any(|(other, path)| *path == slug && *other != name)
        {
            return Err(ProtocolError::Decode(
                "the vehicle's command list links to a different command".into(),
            ));
        }
        Ok(slug.to_owned())
    }
}

/// The last part of a command link, which Volvo writes as
/// `/v2/vehicles/{vin}/commands/{command}`, without the API's own prefix.
///
/// Only this part is ever used, so a link cannot send a token to another host or path.
pub(crate) fn command_slug(href: &str) -> Result<&str> {
    let slug = match href.rsplit_once("/commands/") {
        Some((_, slug)) => slug,
        None => href,
    };
    let sound = !slug.is_empty()
        && slug.len() <= 64
        && slug.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
    sound
        .then_some(slug)
        .ok_or_else(|| ProtocolError::Decode("malformed command link".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::CONTROL_SCOPES;

    const ALL: [VolvoCommand; 9] = [
        VolvoCommand::Lock,
        VolvoCommand::Unlock,
        VolvoCommand::ClimatizationStart,
        VolvoCommand::ClimatizationStop,
        VolvoCommand::EngineStart {
            runtime_minutes: 15,
        },
        VolvoCommand::EngineStop,
        VolvoCommand::HonkAndFlash,
        VolvoCommand::Flash,
        VolvoCommand::Honk,
    ];

    fn entry(command: &str, href: Option<&str>) -> VehicleCommandEntry {
        VehicleCommandEntry {
            command: command.into(),
            href: href.map(str::to_owned),
        }
    }

    #[test]
    fn names_paths_and_scopes_are_consistent() {
        for command in ALL {
            assert!(
                KNOWN_PATHS.contains(&(command.api_command_name(), command.default_href())),
                "{command:?}"
            );
            assert!(CONTROL_SCOPES.contains(&command.required_scope()));
            assert_eq!(
                command_slug(command.default_href()),
                Ok(command.default_href())
            );
        }
    }

    #[test]
    fn only_unlock_and_engine_start_are_sensitive() {
        let sensitive: Vec<_> = ALL.into_iter().filter(|c| c.is_sensitive()).collect();
        assert_eq!(
            sensitive,
            [
                VolvoCommand::Unlock,
                VolvoCommand::EngineStart {
                    runtime_minutes: 15
                }
            ]
        );
    }

    #[test]
    fn engine_runtime_is_bounded() {
        let body = |runtime_minutes| VolvoCommand::EngineStart { runtime_minutes }.request_body();
        assert_eq!(body(1).unwrap(), json!({"runtimeMinutes": 1}));
        assert_eq!(body(15).unwrap(), json!({"runtimeMinutes": 15}));
        for bad in [0, 16, 255] {
            assert!(matches!(body(bad), Err(ProtocolError::InvalidInput(_))));
        }
        assert_eq!(VolvoCommand::Lock.request_body().unwrap(), json!({}));
    }

    #[test]
    fn href_is_resolved_from_discovery() {
        let offered = [
            entry("UNLOCK", Some("/v2/vehicles/YV1TEST/commands/unlock")),
            entry(
                "HONK_AND_FLASH",
                Some("https://elsewhere.test/v2/vehicles/YV1TEST/commands/honk-and-flash"),
            ),
            entry("FLASH", None),
        ];
        let of = |command: VolvoCommand| command.resolve_href(&offered);
        assert_eq!(of(VolvoCommand::Unlock).unwrap(), "unlock");
        assert_eq!(of(VolvoCommand::HonkAndFlash).unwrap(), "honk-and-flash");
        assert_eq!(of(VolvoCommand::Flash).unwrap(), "flash");
        assert_eq!(of(VolvoCommand::Lock), Err(ProtocolError::NotSupported));
    }

    #[test]
    fn misleading_and_malformed_links_are_refused() {
        for href in [
            "/v2/vehicles/YV1TEST/commands/unlock",
            "/v2/vehicles/YV1TEST/commands/lock-reduced-guard",
            "/v2/vehicles/YV1TEST/commands/",
            "/v2/vehicles/YV1TEST/commands/lock/../unlock",
            "/v2/vehicles/YV1TEST/commands/lock?x=1",
            "/v2/vehicles/YV1TEST/lock",
        ] {
            assert!(
                matches!(
                    VolvoCommand::Lock.resolve_href(&[entry("LOCK", Some(href))]),
                    Err(ProtocolError::Decode(_))
                ),
                "{href}"
            );
        }
    }
}
