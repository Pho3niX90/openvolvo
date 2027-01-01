//! Request paths, and what the APIs' answers mean.

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::commands::command_slug;
use crate::error::{ProtocolError, Result};
use crate::models::{CommandInvokeResponse, InvokeStatus};

/// Path of the vehicle list.
pub const VEHICLES_PATH: &str = "/connected-vehicle/v2/vehicles";
const ENERGY_PATH: &str = "/energy/v2/vehicles";
const LOCATION_PATH: &str = "/location/v1/vehicles";

/// Something to read about one vehicle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VehicleResource {
    Details,
    Odometer,
    EngineStatus,
    Fuel,
    Statistics,
    Doors,
    Windows,
    Tyres,
    Commands,
    EnergyState,
    EnergyCapabilities,
    Location,
}

/// A VIN that is safe to put in a path: letters and digits only, so it cannot lead elsewhere.
fn checked_vin(vin: &str) -> Result<&str> {
    let vin = vin.trim();
    if (1..=32).contains(&vin.len()) && vin.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Ok(vin)
    } else {
        Err(ProtocolError::input("VIN must be letters and digits"))
    }
}

/// Path (below the API base URL) of a resource of a vehicle.
pub fn vehicle_path(vin: &str, resource: VehicleResource) -> Result<String> {
    let vin = checked_vin(vin)?;
    let (api, suffix) = match resource {
        VehicleResource::Details => (VEHICLES_PATH, ""),
        VehicleResource::Odometer => (VEHICLES_PATH, "/odometer"),
        VehicleResource::EngineStatus => (VEHICLES_PATH, "/engine-status"),
        VehicleResource::Fuel => (VEHICLES_PATH, "/fuel"),
        VehicleResource::Statistics => (VEHICLES_PATH, "/statistics"),
        VehicleResource::Doors => (VEHICLES_PATH, "/doors"),
        VehicleResource::Windows => (VEHICLES_PATH, "/windows"),
        VehicleResource::Tyres => (VEHICLES_PATH, "/tyres"),
        VehicleResource::Commands => (VEHICLES_PATH, "/commands"),
        VehicleResource::EnergyState => (ENERGY_PATH, "/state"),
        VehicleResource::EnergyCapabilities => (ENERGY_PATH, "/capabilities"),
        VehicleResource::Location => (LOCATION_PATH, "/location"),
    };
    Ok(format!("{api}/{vin}{suffix}"))
}

/// Path (below the API base URL) to send a command to.
///
/// `href` is a command's own name (`lock`) or a link from `GET .../commands`. Of a link, only
/// the last part is used, and a link for another vehicle is refused.
pub fn command_path(vin: &str, href: &str) -> Result<String> {
    let vin = checked_vin(vin)?;
    let slug = command_slug(href)?;
    if let Some((_, after)) = href.split_once("/vehicles/") {
        let linked = after.split('/').next().unwrap_or_default();
        if !linked.eq_ignore_ascii_case(vin) {
            return Err(ProtocolError::input(
                "command link is for a different vehicle",
            ));
        }
    }
    Ok(format!("{VEHICLES_PATH}/{vin}/commands/{slug}"))
}

/// Read the body of a successful answer: its `data`, or all of it when it has none.
pub fn decode_data<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    let bad = |_| ProtocolError::Decode("response does not have the documented shape".into());
    let mut value: Value = serde_json::from_slice(body).map_err(bad)?;
    if let Some(data) = value.get_mut("data") {
        value = data.take();
    }
    if value.is_null() {
        return Err(ProtocolError::Decode("response is empty".into()));
    }
    serde_json::from_value(value).map_err(bad)
}

/// The letters of a body in lower case, so that `VCC-API-KEY`, `api_key`, and `Api key` all
/// read `apikey`.
fn letters(body: &[u8]) -> String {
    body.iter()
        .filter(|byte| byte.is_ascii_alphabetic())
        .map(|byte| char::from(byte.to_ascii_lowercase()))
        .collect()
}

/// Whether a 401 is about the `vcc-api-key` and not the access token.
#[must_use]
pub fn blames_api_key(body: &[u8]) -> bool {
    let said = letters(body);
    said.contains("apikey") || said.contains("subscriptionkey")
}

/// What an unsuccessful answer to a read means.
///
/// A 403 is [`ProtocolError::NotSupported`]: a scope the owner did not grant, or the Location
/// API outside Europe, the Middle East, and Africa.
#[must_use]
pub fn classify_read_error(status: u16, body: &[u8], retry_after: Option<u64>) -> ProtocolError {
    let limited = ProtocolError::RateLimited {
        retry_after_secs: retry_after,
    };
    match status {
        401 if blames_api_key(body) => ProtocolError::NotConfigured,
        401 => ProtocolError::Unauthorized,
        429 => limited,
        403 if letters(body).contains("quota") => limited,
        403 | 404 | 501 => ProtocolError::NotSupported,
        other => ProtocolError::HttpStatus(other),
    }
}

/// What the answer to a command means. `Ok` only when the command was carried out or is on its
/// way; anything that leaves room for doubt is [`ProtocolError::OutcomeUnknown`].
pub fn classify_command_response(
    status: u16,
    body: &[u8],
    retry_after: Option<u64>,
) -> Result<CommandInvokeResponse> {
    match status {
        // Refused before the vehicle came into it.
        401 | 429 | 501 => return Err(classify_read_error(status, body, retry_after)),
        _ => {}
    }
    let answer = decode_data::<CommandInvokeResponse>(body)
        .ok()
        .filter(|answer| answer.invoke_status.is_some());
    if let Some(answer) = answer {
        if (200..300).contains(&status) || matches!(answer.status(), InvokeStatus::Rejected(_)) {
            return answer.into_accepted();
        }
        // An error that says the command went through is a contradiction.
        return Err(ProtocolError::OutcomeUnknown);
    }
    Err(match status {
        403 | 404 => classify_read_error(status, body, retry_after),
        400 | 402 | 405..=407 | 409..=421 | 423..=499 => ProtocolError::HttpStatus(status),
        // Accepted without a word on how it went, a redirect, a timeout (408), a 422 (which does
        // not say whether the vehicle got the command), or a failing server.
        _ => ProtocolError::OutcomeUnknown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const VIN: &str = "YV1ABCDEFG1234567";

    #[test]
    fn paths_follow_the_three_apis() {
        for (resource, path) in [
            (
                VehicleResource::Details,
                "/connected-vehicle/v2/vehicles/YV1ABCDEFG1234567",
            ),
            (
                VehicleResource::EngineStatus,
                "/connected-vehicle/v2/vehicles/YV1ABCDEFG1234567/engine-status",
            ),
            (
                VehicleResource::EnergyState,
                "/energy/v2/vehicles/YV1ABCDEFG1234567/state",
            ),
            (
                VehicleResource::Location,
                "/location/v1/vehicles/YV1ABCDEFG1234567/location",
            ),
        ] {
            assert_eq!(vehicle_path(VIN, resource).unwrap(), path);
        }
        for bad in [" ", "../x", "YV1#", "YV1\n2", "ÿV1", &"Y".repeat(33)] {
            assert!(
                vehicle_path(bad, VehicleResource::Doors).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_command_link_gets_the_missing_api_prefix() {
        let expected = format!("/connected-vehicle/v2/vehicles/{VIN}/commands/lock");
        for href in [
            "lock".to_owned(),
            format!("/v2/vehicles/{VIN}/commands/lock"),
            format!("https://api.example.test/connected-vehicle/v2/vehicles/{VIN}/commands/lock"),
        ] {
            assert_eq!(command_path(VIN, &href).unwrap(), expected);
        }
        assert!(command_path(VIN, "/v2/vehicles/YV1OTHER/commands/lock").is_err());
        assert!(command_path(VIN, "../../lock").is_err());
    }

    #[test]
    fn data_is_read_with_and_without_its_envelope() {
        assert_eq!(decode_data::<Vec<u8>>(br#"{"data":[1,2]}"#), Ok(vec![1, 2]));
        assert_eq!(decode_data::<Vec<u8>>(b"[3]"), Ok(vec![3]));
        for bad in [&b"{\"data\":null}"[..], b"", b"<html>", b"{\"data\":\"x\"}"] {
            assert!(decode_data::<Vec<u8>>(bad).is_err());
        }
    }

    #[test]
    fn read_refusals_are_told_apart() {
        let of = |status, body: &str| classify_read_error(status, body.as_bytes(), Some(30));
        let limited = ProtocolError::RateLimited {
            retry_after_secs: Some(30),
        };
        assert_eq!(of(401, "{}"), ProtocolError::Unauthorized);
        assert_eq!(
            of(401, r#"{"message":"Invalid subscription key"}"#),
            ProtocolError::NotConfigured
        );
        for blamed in ["VCC-API-KEY missing", "bad api_key", "Api Key unknown"] {
            assert_eq!(of(401, blamed), ProtocolError::NotConfigured);
        }
        assert_eq!(of(429, ""), limited);
        assert_eq!(of(403, "Out of call volume quota."), limited);
        for absent in [403, 404, 501] {
            assert_eq!(of(absent, "{}"), ProtocolError::NotSupported);
        }
        assert_eq!(of(302, ""), ProtocolError::HttpStatus(302));
        assert_eq!(of(500, ""), ProtocolError::HttpStatus(500));
    }

    #[test]
    fn command_answers_err_on_the_side_of_doubt() {
        let of = |status, body: &str| classify_command_response(status, body.as_bytes(), Some(5));
        let says = |word: &str| format!(r#"{{"data":{{"invokeStatus":"{word}"}}}}"#);

        assert!(of(200, &says("COMPLETED")).is_ok());
        assert!(of(202, &says("WAITING")).is_ok());
        assert_eq!(
            of(200, &says("REJECTED")),
            Err(ProtocolError::rejected("REJECTED"))
        );
        assert_eq!(
            of(422, &says("VEHICLE_IN_SLEEP")),
            Err(ProtocolError::rejected("VEHICLE_IN_SLEEP"))
        );
        for (status, body) in [
            (200, says("TIMEOUT")),
            (200, String::new()),
            (204, String::new()),
            (302, String::new()),
            (408, String::new()),
            (422, "{}".into()),
            (500, says("COMPLETED")),
            (504, String::new()),
        ] {
            assert_eq!(
                of(status, &body),
                Err(ProtocolError::OutcomeUnknown),
                "{status}"
            );
        }
        assert_eq!(of(401, ""), Err(ProtocolError::Unauthorized));
        assert_eq!(of(403, ""), Err(ProtocolError::NotSupported));
        assert_eq!(of(415, ""), Err(ProtocolError::HttpStatus(415)));
        assert_eq!(
            of(429, ""),
            Err(ProtocolError::RateLimited {
                retry_after_secs: Some(5)
            })
        );
    }
}
