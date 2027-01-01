//! Keeping tokens, VINs, positions, and image addresses out of logs and diagnostic reports.

use serde_json::Value;

/// Replacement string for removed values.
pub const REDACTED: &str = "***redacted***";

/// Shorten a VIN for display, keeping only its last 4 characters.
#[must_use]
pub fn shorten_vin(vin: &str) -> String {
    let chars: Vec<char> = vin.trim().chars().collect();
    if chars.len() <= 4 {
        return "***".to_owned();
    }
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("***{tail}")
}

/// Keys whose whole value is removed, compared without case, `-`, or `_`.
const SENSITIVE_KEYS: &[&str] = &[
    "vin",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "token",
    "authorization",
    "vccapikey",
    "vccapikeysecondary",
    "clientid",
    "clientsecret",
    "code",
    "codeverifier",
    "verifier",
    "state",
    "sub",
    "subject",
    "email",
    "preferredusername",
    "username",
    "images",
    "exteriorimageurl",
    "internalimageurl",
    "interiorimageurl",
    "geometry",
    "coordinates",
    "latitude",
    "longitude",
    "altitude",
    "lat",
    "lon",
    "lng",
    "heading",
];

fn normalized(key: &str) -> String {
    key.chars()
        .filter(|c| !matches!(c, '-' | '_'))
        .flat_map(char::to_lowercase)
        .collect()
}

/// Whether free text holds something that must not leave the machine: a URL, an email address,
/// a VIN, or a long token.
fn is_sensitive_text(text: &str) -> bool {
    text.contains("://")
        || text.contains('@')
        || text
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|run| is_vin_like(run) || run.len() >= 32)
}

fn is_vin_like(run: &str) -> bool {
    run.len() == 17
        && run.bytes().any(|b| b.is_ascii_digit())
        && run.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Return a copy of `value` that is safe to share: sensitive keys are emptied, and any other
/// text (or object key) that holds a URL, email address, VIN, or long token is replaced.
#[must_use]
pub fn redact_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| {
                    let item = if SENSITIVE_KEYS.contains(&normalized(key).as_str()) {
                        Value::String(REDACTED.to_owned())
                    } else {
                        redact_json(item)
                    };
                    let key = if is_sensitive_text(key) {
                        REDACTED.to_owned()
                    } else {
                        key.clone()
                    };
                    (key, item)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(redact_json).collect()),
        Value::String(text) if is_sensitive_text(text) => Value::String(REDACTED.to_owned()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn shorten_vin_keeps_four_characters_and_never_panics() {
        assert_eq!(shorten_vin("YV1ABCDEFG1234567"), "***4567");
        assert_eq!(shorten_vin("éàü"), "***");
        assert_eq!(shorten_vin("ab🚗⚡cd"), "***🚗⚡cd");
    }

    #[test]
    fn redact_removes_by_key_and_by_content() {
        let clean = redact_json(&json!({
            "vin": "YV1ABCDEFG1234567",
            "access_token": "short",
            "vcc-api-key": "k",
            "images": {"exteriorImageUrl": "https://example.test/a.png"},
            "geometry": {"coordinates": [11.8, 57.7]},
            "YV1ABCDEFG1234567": 1,
            "href": "/v2/vehicles/YV1ABCDEFG1234567/commands/lock",
            "note": ["see https://example.test", "driver@example.test", "fine"],
            "odometer": {"value": 30000, "unit": "km", "timestamp": "2024-12-30T14:18:56.849Z"},
        }));
        let text = clean.to_string();
        for leak in [
            "YV1ABCDEFG",
            "short",
            "https",
            "11.8",
            "57.7",
            "driver",
            "\"k\"",
        ] {
            assert!(!text.contains(leak), "{leak} in {text}");
        }
        assert_eq!(clean["note"][2], "fine");
        assert_eq!(clean["odometer"]["value"], 30000);
        assert_eq!(clean["odometer"]["timestamp"], "2024-12-30T14:18:56.849Z");
    }
}
