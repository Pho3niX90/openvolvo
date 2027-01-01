//! Gathering several reads into one JSON document, and the redacted pilot report.

use std::future::Future;

use openvolvo_client::VolvoClient;
use openvolvo_protocol::{ProtocolError, VehicleRef, redact_json};
use serde::Serialize;
use serde_json::{Map, Value, json};

/// Collects answers by name. One that fails is noted, and the rest goes on, until an error that
/// every further call would get as well.
#[derive(Default)]
pub struct Sections {
    values: Map<String, Value>,
    pub stopped: Option<ProtocolError>,
}

impl Sections {
    pub async fn add<T: Serialize>(
        &mut self,
        name: &str,
        call: impl Future<Output = Result<T, ProtocolError>>,
    ) {
        let value = if self.stopped.is_some() {
            json!({"skipped": true})
        } else {
            match call.await {
                Ok(data) => serde_json::to_value(data).unwrap_or(Value::Null),
                Err(error) => {
                    let noted = json!({"error": error.code(), "message": error.to_string()});
                    if matches!(
                        error,
                        ProtocolError::Unauthorized
                            | ProtocolError::NotConfigured
                            | ProtocolError::RateLimited { .. }
                    ) {
                        self.stopped = Some(error);
                    }
                    noted
                }
            }
        };
        self.values.insert(name.to_owned(), value);
    }

    pub fn into_value(self) -> Value {
        Value::Object(self.values)
    }
}

pub async fn add_status(all: &mut Sections, client: &VolvoClient, token: &str, vin: &str) {
    all.add("odometer", client.odometer(token, vin)).await;
    all.add("engine_status", client.engine_status(token, vin))
        .await;
    all.add("fuel", client.fuel(token, vin)).await;
    all.add("statistics", client.statistics(token, vin)).await;
    all.add("doors", client.doors(token, vin)).await;
    all.add("windows", client.windows(token, vin)).await;
    all.add("tyres", client.tyres(token, vin)).await;
}

pub async fn add_energy(all: &mut Sections, client: &VolvoClient, token: &str, vin: &str) {
    all.add(
        "energy_capabilities",
        client.energy_capabilities(token, vin),
    )
    .await;
    all.add("energy_state", client.energy_state(token, vin))
        .await;
}

/// Every read there is for one vehicle, without anything that tells whose it is or where.
pub async fn pilot(
    client: &VolvoClient,
    token: &str,
    vehicles: &[VehicleRef],
    vin: &str,
    scope: Option<&str>,
) -> (Value, Option<ProtocolError>) {
    let mut all = Sections::default();
    all.add("details", async {
        let car = client.vehicle_details(token, vin).await?;
        Ok(json!({
            "model": car.descriptions.model,
            "model_year": car.model_year,
            "fuel_type": car.fuel_type,
            "gearbox": car.gearbox,
            "battery_capacity_kwh": car.battery_capacity_kwh,
            "powertrain": car.powertrain(),
            "has_images": car.images.exterior_image_url.is_some(),
        }))
    })
    .await;
    add_status(&mut all, client, token, vin).await;
    add_energy(&mut all, client, token, vin).await;
    all.add("commands", async {
        let offered = client.commands(token, vin).await?;
        Ok(offered
            .into_iter()
            .map(|entry| entry.command)
            .collect::<Vec<_>>())
    })
    .await;
    all.add("location", async {
        let place = client.location(token, vin).await?;
        Ok(json!({
            "has_position": place.is_some(),
            "has_heading": place.as_ref().is_some_and(|p| p.heading.is_some()),
            "timestamp": place.and_then(|p| p.timestamp),
        }))
    })
    .await;
    let stopped = all.stopped.clone();
    let report = json!({
        "tool": "openvolvo",
        "version": env!("CARGO_PKG_VERSION"),
        "vehicles_on_account": vehicles.len(),
        "granted_scopes": scope.map(|all| all.split_whitespace().collect::<Vec<_>>()),
        "complete": stopped.is_none(),
        "results": all.into_value(),
    });
    (redact_json(&report), stopped)
}

/// A last look for anything secret that we know of. This is a second line of defence: the
/// report is made of chosen fields and has been redacted before.
pub fn find_leak<'a>(report: &Value, secrets: impl IntoIterator<Item = &'a str>) -> bool {
    let text = report.to_string().to_ascii_lowercase();
    secrets
        .into_iter()
        .filter(|secret| secret.len() >= 4)
        .any(|secret| text.contains(&secret.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_leak_is_found_whatever_its_case() {
        let report = json!({"a": ["x YV1fake0000000001 y"]});
        assert!(find_leak(&report, ["YV1FAKE0000000001"]));
        assert!(!find_leak(&report, ["YV1FAKE0000000002", ""]));
    }
}
