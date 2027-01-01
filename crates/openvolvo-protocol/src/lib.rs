//! Pure protocol types for the official Volvo Cars Developer Portal APIs: Volvo ID OAuth
//! helpers, Connected Vehicle v2 / Energy v2 / Location v1 models, command guards, and
//! response classification.
//!
//! No networking, clock, randomness, or hardcoded credentials live in this crate: times are
//! passed in as Unix seconds, and request paths are returned as strings.

#![forbid(unsafe_code)]

pub mod commands;
pub mod error;
pub mod models;
pub mod oauth;
pub mod redact;
pub mod rest;

pub use commands::VolvoCommand;
pub use error::{ProtocolError, Result};
pub use models::{
    CommandInvokeResponse, DoorsData, EnergyCapabilitiesData, EnergyStateData, EngineStatusData,
    FuelData, InvokeStatus, LocationData, MeasuredValue, NumberField, OdometerData, Powertrain,
    StatisticsData, TextField, TyreField, TyreWarning, TyresData, VehicleCommandEntry,
    VehicleDescriptions, VehicleDetails, VehicleImages, VehicleListResponse, VehicleRef,
    WindowsData, to_km, to_kw, to_minutes,
};
pub use oauth::{
    AuthorizeParams, CONTROL_SCOPES, DEFAULT_API_BASE_URL, DEFAULT_AUTH_BASE_URL, IdTokenClaims,
    READ_SCOPES, TokenResponse, build_authorize_url, classify_token_error, normalize_base_url,
    pkce_challenge_s256, requested_scope, sha256_hex, validate_id_token_claims,
};
pub use redact::{REDACTED, redact_json, shorten_vin};
pub use rest::{
    VehicleResource, classify_command_response, classify_read_error, command_path, decode_data,
    vehicle_path,
};
