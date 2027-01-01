//! What the Volvo Cars APIs answer.
//!
//! Connected Vehicle v2 gives each reading as `{value, unit, timestamp}`, with some numbers
//! written as text. Energy v2 gives `{status, value, unit, updatedAt}`, or
//! `{status: "ERROR", code, message}` for a reading it does not have. [`MeasuredValue`] reads
//! both and never fails: one odd reading must not cost the others.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::error::{ProtocolError, Result};
use crate::redact::shorten_vin;

/// A type that a reading's `value` can have.
pub trait WireValue: Sized {
    fn from_wire(value: &Value) -> Option<Self>;
}

impl WireValue for f64 {
    /// A finite number, written as a number or as text.
    fn from_wire(value: &Value) -> Option<Self> {
        match value {
            Value::Number(number) => number.as_f64(),
            Value::String(text) => text.trim().parse().ok(),
            _ => None,
        }
        .filter(|number: &f64| number.is_finite())
    }
}

impl WireValue for String {
    /// Trimmed, non-empty text. The literal string `"null"` (seen in `upholstery`) is absent.
    fn from_wire(value: &Value) -> Option<Self> {
        value
            .as_str()
            .map(str::trim)
            .filter(|text| !text.is_empty() && !text.eq_ignore_ascii_case("null"))
            .map(str::to_owned)
    }
}

/// One reading, with its unit and the time it was made.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MeasuredValue<T> {
    /// The value as it was sent. Prefer [`ok_value`](Self::ok_value), which respects `status`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Connected Vehicle v2.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    /// Energy v2.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    /// Energy v2: `OK` or `ERROR`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Energy v2: why there is no value, such as `NOT_SUPPORTED`.
    #[serde(rename = "errorCode", skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// A reading that is a word, such as `LOCKED`.
pub type TextField = MeasuredValue<String>;
/// A reading that is a number.
pub type NumberField = MeasuredValue<f64>;
/// A reading of one tyre.
pub type TyreField = MeasuredValue<TyreWarning>;

impl<T> Default for MeasuredValue<T> {
    fn default() -> Self {
        Self {
            value: None,
            unit: None,
            timestamp: None,
            updated_at: None,
            status: None,
            code: None,
        }
    }
}

impl<T> MeasuredValue<T> {
    /// The value, unless the reading is absent or has a `status` other than `OK`.
    #[must_use]
    pub fn ok_value(&self) -> Option<&T> {
        let failed = self
            .status
            .as_deref()
            .is_some_and(|status| !status.eq_ignore_ascii_case("OK"));
        self.value.as_ref().filter(|_| !failed)
    }

    /// When the reading was made (ISO 8601, as sent), whichever API it came from.
    #[must_use]
    pub fn at(&self) -> Option<&str> {
        self.timestamp.as_deref().or(self.updated_at.as_deref())
    }

    #[must_use]
    pub fn unit(&self) -> Option<&str> {
        self.unit.as_deref()
    }

    /// Whether the answer had nothing at all for this reading.
    #[must_use]
    pub fn is_absent(&self) -> bool {
        self.value.is_none() && self.status.is_none() && self.code.is_none() && self.at().is_none()
    }
}

impl NumberField {
    /// The value in kilometres. `None` when its unit is missing or not a distance.
    #[must_use]
    pub fn km(&self) -> Option<f64> {
        to_km(*self.ok_value()?, self.unit()?)
    }

    /// The value in kilowatts. `None` when its unit is missing or not a power.
    #[must_use]
    pub fn kw(&self) -> Option<f64> {
        to_kw(*self.ok_value()?, self.unit()?)
    }

    /// The value in minutes. `None` when its unit is missing or not a duration.
    #[must_use]
    pub fn minutes(&self) -> Option<f64> {
        to_minutes(*self.ok_value()?, self.unit()?)
    }
}

impl TextField {
    /// The word, unless it is one that says nothing (`UNSPECIFIED`, `UNKNOWN`).
    #[must_use]
    pub fn known(&self) -> Option<&str> {
        self.ok_value()
            .map(String::as_str)
            .filter(|word| !matches!(*word, "UNSPECIFIED" | "UNKNOWN"))
    }
}

impl<'de, T: WireValue> Deserialize<'de> for MeasuredValue<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = Value::deserialize(deserializer)?;
        let Value::Object(fields) = &raw else {
            // A bare value, without a unit or time.
            return Ok(Self {
                value: T::from_wire(&raw),
                ..Self::default()
            });
        };
        let text = |key: &str| fields.get(key).and_then(String::from_wire);
        Ok(Self {
            value: fields.get("value").and_then(T::from_wire),
            unit: text("unit"),
            timestamp: text("timestamp"),
            updated_at: text("updatedAt"),
            status: text("status"),
            code: text("code").or_else(|| text("errorCode")),
        })
    }
}

fn lenient<'de, D: Deserializer<'de>, T: WireValue>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    Ok(T::from_wire(&Value::deserialize(deserializer)?))
}

fn null_is_default<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(
    deserializer: D,
) -> std::result::Result<T, D::Error> {
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

// ---------------------------------------------------------------------------------------------
// Units

const KM_PER_MILE: f64 = 1.609_344;

/// A distance in kilometres. `None` for an unknown unit, which is never guessed.
#[must_use]
pub fn to_km(value: f64, unit: &str) -> Option<f64> {
    Some(match unit.trim().to_ascii_lowercase().as_str() {
        "km" | "kilometer" | "kilometers" | "kilometre" | "kilometres" => value,
        "mi" | "mile" | "miles" => value * KM_PER_MILE,
        "m" | "meter" | "meters" | "metre" | "metres" => value / 1000.0,
        _ => return None,
    })
}

/// A power in kilowatts. `None` for an unknown unit.
#[must_use]
pub fn to_kw(value: f64, unit: &str) -> Option<f64> {
    Some(match unit.trim().to_ascii_lowercase().as_str() {
        "kw" | "kilowatt" | "kilowatts" => value,
        "w" | "watt" | "watts" => value / 1000.0,
        _ => return None,
    })
}

/// A duration in minutes. `None` for an unknown unit.
#[must_use]
pub fn to_minutes(value: f64, unit: &str) -> Option<f64> {
    Some(match unit.trim().to_ascii_lowercase().as_str() {
        "min" | "minute" | "minutes" => value,
        "h" | "hour" | "hours" => value * 60.0,
        "s" | "second" | "seconds" => value / 60.0,
        _ => return None,
    })
}

// ---------------------------------------------------------------------------------------------
// Vehicles

/// What drives a vehicle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Powertrain {
    Electric,
    PlugInHybrid,
    MildHybrid,
    Ice,
    Unknown,
}

impl Powertrain {
    /// Read `fuelType` and `batteryCapacityKWH`.
    ///
    /// The EX30 says `NONE` for its fuel, so that counts as electric when there is a traction
    /// battery. A vehicle that burns fuel is a plug-in only with a battery of more than a few
    /// kWh; `PETROL/ELECTRIC` without a capacity could be either hybrid, and is `Unknown`.
    #[must_use]
    pub fn classify(fuel_type: Option<&str>, battery_capacity_kwh: Option<f64>) -> Self {
        const SMALLEST_PLUG_IN_KWH: f64 = 5.0;
        let battery = battery_capacity_kwh.filter(|kwh| *kwh > 0.0);
        let fuel = fuel_type.unwrap_or_default().trim().to_ascii_uppercase();
        let burns = fuel.contains("PETROL") || fuel.contains("DIESEL");
        let electric = fuel.contains("ELECTRIC");
        match (burns, electric, battery) {
            (true, _, Some(kwh)) if kwh >= SMALLEST_PLUG_IN_KWH => Self::PlugInHybrid,
            (true, _, Some(_)) => Self::MildHybrid,
            (true, true, None) => Self::Unknown,
            (true, false, None) => Self::Ice,
            (false, true, _) => Self::Electric,
            (false, false, Some(_)) if matches!(fuel.as_str(), "" | "NONE") => Self::Electric,
            _ => Self::Unknown,
        }
    }

    /// Whether it can be charged from a cable.
    #[must_use]
    pub const fn is_chargeable(self) -> bool {
        matches!(self, Self::Electric | Self::PlugInHybrid)
    }
}

/// An entry of `GET /connected-vehicle/v2/vehicles`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VehicleRef {
    pub vin: String,
}

impl fmt::Debug for VehicleRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VehicleRef({})", shorten_vin(&self.vin))
    }
}

/// `GET /connected-vehicle/v2/vehicles`
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VehicleListResponse {
    #[serde(default, deserialize_with = "null_is_default")]
    pub data: Vec<VehicleRef>,
}

/// `GET /connected-vehicle/v2/vehicles/{vin}`
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct VehicleDetails {
    #[serde(deserialize_with = "null_is_default")]
    pub vin: String,
    #[serde(deserialize_with = "lenient")]
    pub model_year: Option<f64>,
    #[serde(deserialize_with = "lenient")]
    pub gearbox: Option<String>,
    /// `ELECTRIC`, `PETROL`, `DIESEL`, `PETROL/ELECTRIC`, or `NONE`. See [`Powertrain`].
    #[serde(deserialize_with = "lenient")]
    pub fuel_type: Option<String>,
    #[serde(deserialize_with = "lenient")]
    pub external_colour: Option<String>,
    #[serde(rename = "batteryCapacityKWH", deserialize_with = "lenient")]
    pub battery_capacity_kwh: Option<f64>,
    #[serde(deserialize_with = "null_is_default")]
    pub descriptions: VehicleDescriptions,
    #[serde(deserialize_with = "null_is_default")]
    pub images: VehicleImages,
}

impl VehicleDetails {
    #[must_use]
    pub fn powertrain(&self) -> Powertrain {
        Powertrain::classify(self.fuel_type.as_deref(), self.battery_capacity_kwh)
    }
}

impl fmt::Debug for VehicleDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VehicleDetails")
            .field("vin", &shorten_vin(&self.vin))
            .field("model", &self.descriptions.model)
            .field("model_year", &self.model_year)
            .field("fuel_type", &self.fuel_type)
            .field("battery_capacity_kwh", &self.battery_capacity_kwh)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct VehicleDescriptions {
    #[serde(deserialize_with = "lenient")]
    pub model: Option<String>,
    #[serde(deserialize_with = "lenient")]
    pub upholstery: Option<String>,
    /// `LEFT` or `RIGHT`.
    #[serde(deserialize_with = "lenient")]
    pub steering: Option<String>,
}

/// Addresses of pictures of the vehicle.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct VehicleImages {
    #[serde(deserialize_with = "lenient")]
    pub exterior_image_url: Option<String>,
    /// Of the interior; `internal` is Volvo's word.
    #[serde(deserialize_with = "lenient")]
    pub internal_image_url: Option<String>,
}

impl fmt::Debug for VehicleImages {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VehicleImages(***)")
    }
}

// ---------------------------------------------------------------------------------------------
// Connected Vehicle v2 readings

/// `GET .../odometer`
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct OdometerData {
    pub odometer: NumberField,
}

/// `GET .../engine-status`
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct EngineStatusData {
    /// `RUNNING` or `STOPPED`.
    pub engine_status: TextField,
}

impl EngineStatusData {
    #[must_use]
    pub fn is_running(&self) -> Option<bool> {
        match self.engine_status.known()? {
            "RUNNING" => Some(true),
            "STOPPED" => Some(false),
            _ => None,
        }
    }
}

/// `GET .../fuel`
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct FuelData {
    /// In litres.
    pub fuel_amount: NumberField,
    /// In percent, for the vehicles that give it.
    pub fuel_amount_level: NumberField,
    /// In percent. For electric vehicles, the Energy API has more.
    pub battery_charge_level: NumberField,
}

/// `GET .../statistics`
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct StatisticsData {
    pub average_fuel_consumption: NumberField,
    pub average_fuel_consumption_automatic: NumberField,
    pub average_energy_consumption: NumberField,
    pub average_energy_consumption_automatic: NumberField,
    pub average_energy_consumption_since_charge: NumberField,
    pub average_speed: NumberField,
    pub average_speed_automatic: NumberField,
    pub trip_meter_manual: NumberField,
    pub trip_meter_automatic: NumberField,
    pub distance_to_empty_tank: NumberField,
    pub distance_to_empty_battery: NumberField,
}

/// The names of the openings that are `OPEN` or `AJAR`.
fn opened<const N: usize>(openings: [(&'static str, &TextField); N]) -> Vec<&'static str> {
    openings
        .into_iter()
        .filter(|(_, field)| matches!(field.known(), Some("OPEN" | "AJAR")))
        .map(|(name, _)| name)
        .collect()
}

/// `GET .../doors`: the central lock, and `OPEN`, `CLOSED`, or `AJAR` for each opening.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DoorsData {
    /// `LOCKED` or `UNLOCKED`.
    pub central_lock: TextField,
    pub front_left_door: TextField,
    pub front_right_door: TextField,
    pub rear_left_door: TextField,
    pub rear_right_door: TextField,
    pub hood: TextField,
    pub tailgate: TextField,
    pub tank_lid: TextField,
}

impl DoorsData {
    /// `None` when the vehicle does not say, or says something else.
    #[must_use]
    pub fn is_locked(&self) -> Option<bool> {
        match self.central_lock.known()? {
            "LOCKED" => Some(true),
            "UNLOCKED" => Some(false),
            _ => None,
        }
    }

    /// What is reported open. An empty list does not prove that the rest is closed.
    #[must_use]
    pub fn open(&self) -> Vec<&'static str> {
        opened([
            ("frontLeftDoor", &self.front_left_door),
            ("frontRightDoor", &self.front_right_door),
            ("rearLeftDoor", &self.rear_left_door),
            ("rearRightDoor", &self.rear_right_door),
            ("hood", &self.hood),
            ("tailgate", &self.tailgate),
            ("tankLid", &self.tank_lid),
        ])
    }
}

/// `GET .../windows`
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WindowsData {
    pub front_left_window: TextField,
    pub front_right_window: TextField,
    pub rear_left_window: TextField,
    pub rear_right_window: TextField,
    /// `UNSPECIFIED` on vehicles without one.
    pub sunroof: TextField,
}

impl WindowsData {
    /// What is reported open. An empty list does not prove that the rest is closed.
    #[must_use]
    pub fn open(&self) -> Vec<&'static str> {
        opened([
            ("frontLeftWindow", &self.front_left_window),
            ("frontRightWindow", &self.front_right_window),
            ("rearLeftWindow", &self.rear_left_window),
            ("rearRightWindow", &self.rear_right_window),
            ("sunroof", &self.sunroof),
        ])
    }
}

/// What the vehicle says about a tyre. The API has no measured pressures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TyreWarning {
    NoWarning,
    VeryLowPressure,
    LowPressure,
    HighPressure,
    /// The vehicle does not say, or says something this library does not know.
    Unspecified,
}

impl TyreWarning {
    #[must_use]
    pub const fn is_warning(self) -> bool {
        matches!(
            self,
            Self::VeryLowPressure | Self::LowPressure | Self::HighPressure
        )
    }
}

impl WireValue for TyreWarning {
    /// Only words: a number here would not be a documented answer, and is left out.
    fn from_wire(value: &Value) -> Option<Self> {
        Some(match value.as_str()? {
            "NO_WARNING" => Self::NoWarning,
            "VERY_LOW_PRESSURE" => Self::VeryLowPressure,
            "LOW_PRESSURE" => Self::LowPressure,
            "HIGH_PRESSURE" => Self::HighPressure,
            _ => Self::Unspecified,
        })
    }
}

/// `GET .../tyres`
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct TyresData {
    pub front_left: TyreField,
    pub front_right: TyreField,
    pub rear_left: TyreField,
    pub rear_right: TyreField,
}

// ---------------------------------------------------------------------------------------------
// Energy v2

/// `GET /energy/v2/vehicles/{vin}/state`
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct EnergyStateData {
    /// In percent.
    pub battery_charge_level: NumberField,
    /// In `km` or `miles`, by the vehicle's setting. See [`NumberField::km`].
    pub electric_range: NumberField,
    /// Such as `CONNECTED`, `DISCONNECTED`, `FAULT`.
    pub charger_connection_status: TextField,
    /// Such as `IDLE`, `CHARGING`, `DONE`, `SCHEDULED`, `ERROR`.
    pub charging_status: TextField,
    /// `AC`, `DC`, or `NONE`.
    pub charging_type: TextField,
    /// Such as `NO_POWER_AVAILABLE`, `PROVIDING_POWER`, `FAULT`.
    pub charger_power_status: TextField,
    pub estimated_charging_time_to_target_battery_charge_level: NumberField,
    pub charging_current_limit: NumberField,
    pub target_battery_charge_level: NumberField,
    /// In watts. See [`NumberField::kw`].
    pub charging_power: NumberField,
}

/// `GET /energy/v2/vehicles/{vin}/capabilities`: which energy readings the vehicle gives.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnergyCapabilitiesData {
    /// Whether the vehicle gives any.
    pub supported: bool,
    /// By the name of the reading, such as `batteryChargeLevel`.
    pub features: BTreeMap<String, bool>,
}

impl EnergyCapabilitiesData {
    /// Whether the vehicle gives a reading, by its name in [`EnergyStateData`]. A reading that
    /// is not listed is not supported.
    #[must_use]
    pub fn is_supported(&self, feature: &str) -> bool {
        // The two answers have different names for this one.
        let listed = match feature {
            "chargingStatus" if !self.features.contains_key(feature) => "chargingSystemStatus",
            other => other,
        };
        self.supported && self.features.get(listed).copied().unwrap_or(false)
    }
}

impl<'de> Deserialize<'de> for EnergyCapabilitiesData {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = Value::deserialize(deserializer)?;
        let mut capabilities = Self::default();
        let mut overall = None;
        // Older answers nest everything one level deeper.
        if let Some(entries) = raw.get("getEnergyState").unwrap_or(&raw).as_object() {
            for (name, entry) in entries {
                if name == "isSupported" {
                    overall = entry.as_bool();
                } else if let Some(Value::Bool(on)) = entry.get("isSupported") {
                    capabilities.features.insert(name.clone(), *on);
                }
            }
        }
        capabilities.supported =
            overall.unwrap_or_else(|| capabilities.features.values().any(|on| *on));
        Ok(capabilities)
    }
}

// ---------------------------------------------------------------------------------------------
// Location v1

/// `GET /location/v1/vehicles/{vin}/location`: the last known position.
#[derive(Clone, PartialEq, Serialize)]
pub struct LocationData {
    pub latitude: f64,
    pub longitude: f64,
    /// In metres. Often 0, which says nothing.
    pub altitude: Option<f64>,
    /// In degrees, 0 to 360.
    pub heading: Option<f64>,
    pub timestamp: Option<String>,
}

impl LocationData {
    /// Read a GeoJSON feature. GeoJSON positions are **longitude first**.
    ///
    /// `Ok(None)` when the vehicle has no position: no geometry, or exactly 0/0, which is a
    /// receiver without a fix.
    pub fn from_geojson(feature: &Value) -> Result<Option<Self>> {
        let bad = || ProtocolError::Decode("location has malformed coordinates".into());
        let Some(coordinates) = feature
            .pointer("/geometry/coordinates")
            .filter(|c| !c.is_null())
        else {
            return Ok(None);
        };
        let axes = coordinates.as_array().ok_or_else(bad)?;
        if axes.is_empty() {
            return Ok(None);
        }
        let axis = |index: usize| axes.get(index).and_then(f64::from_wire);
        let longitude = axis(0).ok_or_else(bad)?;
        let latitude = axis(1).ok_or_else(bad)?;
        if !(-180.0..=180.0).contains(&longitude) || !(-90.0..=90.0).contains(&latitude) {
            return Err(bad());
        }
        if longitude == 0.0 && latitude == 0.0 {
            return Ok(None);
        }
        Ok(Some(Self {
            latitude,
            longitude,
            altitude: axis(2),
            heading: feature
                .pointer("/properties/heading")
                .and_then(f64::from_wire)
                .filter(|degrees| (0.0..=360.0).contains(degrees)),
            timestamp: feature
                .pointer("/properties/timestamp")
                .and_then(String::from_wire),
        }))
    }
}

impl fmt::Debug for LocationData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocationData")
            .field("position", &"***")
            .field("timestamp", &self.timestamp)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------------------
// Commands

/// An entry of `GET .../commands`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VehicleCommandEntry {
    /// Such as `LOCK` or `HONK_AND_FLASH`.
    pub command: String,
    /// Holds the VIN. See [`VolvoCommand::resolve_href`](crate::VolvoCommand::resolve_href).
    #[serde(default, deserialize_with = "lenient")]
    pub href: Option<String>,
}

impl fmt::Debug for VehicleCommandEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VehicleCommandEntry({})", self.command)
    }
}

/// What an `invokeStatus` means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvokeStatus<'a> {
    /// Carried out.
    Completed,
    /// On its way to the vehicle, or being carried out.
    InProgress,
    /// Not carried out, with Volvo's reason.
    Rejected(&'a str),
    /// It may have been carried out. Also for every status that is not known.
    Unknown,
}

impl<'a> InvokeStatus<'a> {
    #[must_use]
    pub fn classify(status: &'a str) -> Self {
        match status {
            "COMPLETED" | "SUCCESS" => Self::Completed,
            "WAITING" | "RUNNING" | "SENT" | "DELIVERED" => Self::InProgress,
            "REJECTED"
            | "NOT_SUPPORTED"
            | "NOT_ALLOWED_PRIVACY_ENABLED"
            | "NOT_ALLOWED_WRONG_USAGE_MODE"
            | "UNABLE_TO_LOCK_DOOR_OPEN"
            | "VEHICLE_IN_SLEEP"
            | "CAR_IN_SLEEP_MODE"
            | "CONNECTION_FAILURE" => Self::Rejected(status),
            // TIMEOUT, DELIVERY_TIMEOUT, CAR_TIMEOUT, CAR_ERROR, EXPIRED, UNKNOWN,
            // UNLOCK_TIME_FRAME_PASSED, INVOCATION_SPECIFIC_ERROR, and whatever may be added.
            _ => Self::Unknown,
        }
    }
}

/// Answer to a command.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CommandInvokeResponse {
    #[serde(deserialize_with = "lenient", skip_serializing)]
    pub vin: Option<String>,
    #[serde(deserialize_with = "lenient")]
    pub invoke_status: Option<String>,
    /// Volvo's own words. Not meant for logs.
    #[serde(deserialize_with = "lenient", skip_serializing)]
    pub message: Option<String>,
}

impl CommandInvokeResponse {
    #[must_use]
    pub fn status(&self) -> InvokeStatus<'_> {
        InvokeStatus::classify(self.invoke_status.as_deref().unwrap_or_default())
    }

    /// Turn a refusal or an unknown outcome into its error, so that `Ok` always means the
    /// command was carried out or is on its way.
    pub fn into_accepted(self) -> Result<Self> {
        match self.status() {
            InvokeStatus::Completed | InvokeStatus::InProgress => Ok(self),
            InvokeStatus::Rejected("CONNECTION_FAILURE") => Err(ProtocolError::VehicleUnreachable),
            InvokeStatus::Rejected(reason) => Err(ProtocolError::rejected(reason)),
            InvokeStatus::Unknown => Err(ProtocolError::OutcomeUnknown),
        }
    }
}

impl fmt::Debug for CommandInvokeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CommandInvokeResponse({:?})", self.status())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn read<T: for<'de> Deserialize<'de>>(value: Value) -> T {
        serde_json::from_value(value).unwrap()
    }

    fn near(actual: Option<f64>, expected: f64) -> bool {
        actual.is_some_and(|a| (a - expected).abs() < 1e-9)
    }

    #[test]
    fn readings_of_both_apis_are_read_alike() {
        let v2: NumberField = read(json!({
            "value": "87.3", "unit": "%", "timestamp": "2024-12-30T14:18:56.849Z",
        }));
        let energy: NumberField = read(json!({
            "status": "OK", "value": 87.3, "unit": "percentage", "updatedAt": "2025-08-07T14:30:32Z",
        }));
        assert_eq!(v2.ok_value(), Some(&87.3));
        assert_eq!(energy.ok_value(), Some(&87.3));
        assert_eq!(v2.at(), Some("2024-12-30T14:18:56.849Z"));
        assert_eq!(energy.at(), Some("2025-08-07T14:30:32Z"));
        assert_eq!(
            read::<NumberField>(serde_json::to_value(&energy).unwrap()),
            energy
        );
    }

    #[test]
    fn energy_error_fields_have_no_value() {
        let state: EnergyStateData = read(json!({
            "batteryChargeLevel": {"status": "OK", "value": 90.0, "unit": "percentage"},
            "electricRange": {"status": "OK", "value": 26, "unit": "miles"},
            "chargingPower": {"status": "ERROR", "code": "PROPERTY_NOT_FOUND", "message": "words"},
            "targetBatteryChargeLevel": {"status": "ERROR", "code": "NOT_SUPPORTED", "value": 0},
            "chargingCurrentLimit": null,
            "chargingStatus": {"status": "ERROR", "value": "CHARGING"},
        }));
        assert_eq!(state.battery_charge_level.ok_value(), Some(&90.0));
        assert!(near(state.electric_range.km(), 41.842_944));
        assert_eq!(state.charging_power.ok_value(), None);
        assert_eq!(
            state.charging_power.code.as_deref(),
            Some("PROPERTY_NOT_FOUND")
        );
        assert_eq!(state.target_battery_charge_level.ok_value(), None);
        assert_eq!(state.charging_status.known(), None);
        assert!(state.charging_current_limit.is_absent());
        assert!(state.charging_type.is_absent());
        assert!(!serde_json::to_string(&state).unwrap().contains("words"));
    }

    #[test]
    fn odd_values_do_not_cost_the_other_readings() {
        let fuel: FuelData = read(json!({
            "fuelAmount": {"value": [1], "unit": "l"},
            "fuelAmountLevel": "NaN",
            "batteryChargeLevel": 55,
            "somethingNew": {"value": 1},
        }));
        assert_eq!(fuel.fuel_amount.ok_value(), None);
        assert_eq!(fuel.fuel_amount_level.ok_value(), None);
        assert_eq!(fuel.battery_charge_level.ok_value(), Some(&55.0));
    }

    #[test]
    fn units_are_converted_and_never_guessed() {
        assert!(near(to_km(10.0, "miles"), 16.093_44));
        assert!(near(to_km(10.0, " KM "), 10.0));
        assert!(near(to_km(1500.0, "m"), 1.5));
        assert!(near(to_km(5.0, "kilometers"), 5.0));
        assert!(near(to_kw(7400.0, "watts"), 7.4));
        assert!(near(to_kw(11.0, "kW"), 11.0));
        assert!(near(to_minutes(2.0, "h"), 120.0));
        assert!(near(to_minutes(780.0, "minutes"), 780.0));
        assert!(near(to_minutes(90.0, "seconds"), 1.5));
        assert_eq!(to_km(1.0, "furlong"), None);
        assert_eq!(to_kw(1.0, "kWh"), None);
        assert_eq!(to_minutes(1.0, "months"), None);
        assert_eq!(
            read::<NumberField>(json!({"value": 5})).km(),
            None,
            "no unit"
        );
    }

    #[test]
    fn vehicle_details_are_read_and_classified() {
        let car: VehicleDetails = read(json!({
            "vin": "YV1ABCDEFG1234567", "modelYear": 2024, "gearbox": "AUTOMATIC",
            "fuelType": "NONE", "externalColour": "Crystal White Pearl",
            "batteryCapacityKWH": 66.0,
            "images": {"exteriorImageUrl": "https://img.example.test/e.png"},
            "descriptions": {"model": "EX30", "upholstery": "null", "steering": "LEFT"},
        }));
        assert_eq!(car.powertrain(), Powertrain::Electric);
        assert_eq!(car.model_year, Some(2024.0));
        assert_eq!(car.descriptions.model.as_deref(), Some("EX30"));
        assert_eq!(car.descriptions.upholstery, None);
        let debug = format!("{car:?} {:?}", car.images);
        assert!(!debug.contains("YV1") && !debug.contains("https"));
        let bare: VehicleDetails =
            read(json!({"vin": "YV1TEST", "images": null, "descriptions": null}));
        assert_eq!(bare.powertrain(), Powertrain::Unknown);
    }

    #[test]
    fn powertrain_uses_fuel_and_battery_together() {
        for (fuel, battery, expected) in [
            (Some("ELECTRIC"), None, Powertrain::Electric),
            (Some("NONE"), Some(66.0), Powertrain::Electric),
            (Some("NONE"), None, Powertrain::Unknown),
            (
                Some("PETROL/ELECTRIC"),
                Some(18.819),
                Powertrain::PlugInHybrid,
            ),
            (Some("PETROL/ELECTRIC"), Some(0.5), Powertrain::MildHybrid),
            (Some("PETROL/ELECTRIC"), None, Powertrain::Unknown),
            (Some("PETROL"), None, Powertrain::Ice),
            (Some("DIESEL"), Some(0.0), Powertrain::Ice),
            (Some("HYDROGEN"), None, Powertrain::Unknown),
            (None, None, Powertrain::Unknown),
        ] {
            assert_eq!(Powertrain::classify(fuel, battery), expected, "{fuel:?}");
        }
        assert!(Powertrain::PlugInHybrid.is_chargeable());
        assert!(!Powertrain::MildHybrid.is_chargeable());
    }

    #[test]
    fn doors_and_windows_report_only_what_is_known() {
        let doors: DoorsData = read(json!({
            "centralLock": {"value": "LOCKED"},
            "frontLeftDoor": {"value": "CLOSED"},
            "tailgate": {"value": "AJAR"},
            "hood": {"value": "UNSPECIFIED"},
        }));
        assert_eq!(doors.is_locked(), Some(true));
        assert_eq!(doors.open(), ["tailgate"]);
        assert_eq!(DoorsData::default().is_locked(), None);
        let windows: WindowsData = read(json!({
            "sunroof": {"value": "UNSPECIFIED"}, "rearLeftWindow": {"value": "OPEN"},
        }));
        assert_eq!(windows.open(), ["rearLeftWindow"]);
        let engine: EngineStatusData = read(json!({"engineStatus": {"value": "RUNNING"}}));
        assert_eq!(engine.is_running(), Some(true));
    }

    #[test]
    fn tyres_are_warnings_and_never_pressures() {
        let tyres: TyresData = read(json!({
            "frontLeft": {"value": "NO_WARNING"},
            "frontRight": {"value": "VERY_LOW_PRESSURE"},
            "rearLeft": {"value": "SOMETHING_NEW"},
            "rearRight": {"value": 2.4, "unit": "bar"},
        }));
        assert_eq!(tyres.front_left.ok_value(), Some(&TyreWarning::NoWarning));
        assert!(tyres.front_right.ok_value().unwrap().is_warning());
        assert_eq!(tyres.rear_left.ok_value(), Some(&TyreWarning::Unspecified));
        assert_eq!(tyres.rear_right.ok_value(), None, "a number is not read");
    }

    #[test]
    fn energy_capabilities_are_read_in_both_shapes() {
        let inner = json!({
            "isSupported": true,
            "batteryChargeLevel": {"isSupported": true},
            "chargingSystemStatus": {"isSupported": true},
            "chargingPower": {"isSupported": false},
        });
        for body in [inner.clone(), json!({ "getEnergyState": inner })] {
            let caps: EnergyCapabilitiesData = read(body);
            assert!(caps.is_supported("batteryChargeLevel"));
            assert!(caps.is_supported("chargingStatus"), "by its other name");
            assert!(!caps.is_supported("chargingPower"));
            assert!(!caps.is_supported("notListed"));
        }
        let off: EnergyCapabilitiesData = read(json!({
            "isSupported": false, "batteryChargeLevel": {"isSupported": true},
        }));
        assert!(!off.is_supported("batteryChargeLevel"));
    }

    #[test]
    fn geojson_is_longitude_first() {
        let place = LocationData::from_geojson(&json!({
            "type": "Feature",
            "properties": {"timestamp": "2024-12-30T15:00:00.000Z", "heading": "90"},
            "geometry": {"type": "Point", "coordinates": [11.84, 57.72, 3.5]},
        }))
        .unwrap()
        .unwrap();
        assert_eq!((place.latitude, place.longitude), (57.72, 11.84));
        assert_eq!((place.altitude, place.heading), (Some(3.5), Some(90.0)));
        assert_eq!(place.timestamp.as_deref(), Some("2024-12-30T15:00:00.000Z"));
        assert!(!format!("{place:?}").contains("57.72"));
    }

    #[test]
    fn a_missing_position_is_none_and_a_broken_one_an_error() {
        let of = |coordinates: Value| {
            LocationData::from_geojson(&json!({"geometry": {"coordinates": coordinates}}))
        };
        for none in [json!(null), json!([]), json!([0.0, 0.0, 0.0])] {
            assert_eq!(of(none), Ok(None));
        }
        assert_eq!(LocationData::from_geojson(&json!({})), Ok(None));
        for bad in [
            json!([11.8]),
            json!([11.8, 95.0]),
            json!([181.0, 5.0]),
            json!("x"),
            json!([null, 1.0]),
        ] {
            assert!(of(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn invoke_statuses_are_classified_cautiously() {
        let of = |status: &str| {
            CommandInvokeResponse {
                invoke_status: Some(status.into()),
                ..Default::default()
            }
            .into_accepted()
        };
        assert!(of("COMPLETED").is_ok());
        assert!(of("DELIVERED").is_ok());
        assert_eq!(
            of("UNABLE_TO_LOCK_DOOR_OPEN"),
            Err(ProtocolError::rejected("UNABLE_TO_LOCK_DOOR_OPEN"))
        );
        assert_eq!(
            of("CONNECTION_FAILURE"),
            Err(ProtocolError::VehicleUnreachable)
        );
        for unsure in ["TIMEOUT", "CAR_ERROR", "UNKNOWN", "", "BRAND_NEW"] {
            assert_eq!(of(unsure), Err(ProtocolError::OutcomeUnknown), "{unsure}");
        }
        assert_eq!(
            CommandInvokeResponse::default().status(),
            InvokeStatus::Unknown
        );
    }
}
