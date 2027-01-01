# openvolvo

> **Status: Pre-release (`0.1.0-alpha.1`)** — Implemented and tested offline against a loopback server only. It has **not yet been verified against a live Volvo vehicle**. Expect breaking API changes during alpha. Start with the read-only `pilot` report before trying supervised remote commands.

A pure-Rust client for the official [Volvo Cars Developer Portal](https://developer.volvocars.com/) APIs: Volvo ID sign-in, Connected Vehicle v2, Energy v2, and Location v1. Part of the [`opencars`](https://github.com/Pho3niX90/opencars) family of unofficial connected-vehicle libraries.

`openvolvo` is unofficial and not affiliated with, endorsed by, or supported by Volvo Car Corporation. You need your own application in the developer portal, and your use of the APIs is subject to Volvo's terms.

## Crates

| Crate | Purpose |
| --- | --- |
| `openvolvo-protocol` | OAuth / PKCE helpers, ID-token claim validation, wire models, unit conversion, request paths, command guards, response classification, and redaction. No network, clock, or RNG. |
| `openvolvo-client` | Async HTTPS client (`rustls`, no OpenSSL, no redirects): token exchange and refresh, every read, and single-shot commands. The `testing` feature adds the loopback `FakeVolvoServer` and `self_test()`. |
| `openvolvo-cli` | The `openvolvo` binary: offline `self-test` and `authorize-url`, and gated live commands (`--allow-live`), including the redacted `pilot` report. |

### Design boundaries

- **No keys in source.** You supply `vcc_api_key`, `client_id`, and `client_secret` at runtime. The library stores no tokens and logs nothing; `Debug` output of credentials, tokens, VINs, and positions is redacted.
- **Official APIs only.** No app emulation, and no undocumented endpoints.
- **Regions.** Europe, the Middle East and Africa (EMEA), and the Americas. The Location API is EMEA-only: elsewhere, `location` gives `NotSupported`. Asia-Pacific is not supported.
- **Refresh tokens rotate.** Each refresh replaces the refresh token and ends the previous one. Store the new one first, and never refresh a session from two places at once. The CLI locks the session file and replaces it atomically (`0600`, `fsync`, `rename`).
- **"Remember me".** The owner has to tick it on Volvo's sign-in page. Without it, the refresh token ends with the browser's sign-in; with it, a session can last up to 180 days. After that, the owner has to sign in again.
- **Commands are sent at most once.** There is no retry after a timeout, a refused token, a refused API key, or an HTTP 415. When nothing confirms what happened, the result is `OutcomeUnknown`: check the vehicle before sending anything again.
- **Confirmation for risky commands.** `unlock` and `engine-start` need `--confirm-open` on top of `--allow-live`. A command is sent only when the vehicle lists it, and a list entry that links to a different command is refused.
- **Reads** are not retried either, with one exception: when Volvo refuses the API key, a read is made once more with `vcc_api_key_secondary`.
- **Tyres are warnings.** The API gives `NO_WARNING`, `LOW_PRESSURE`, and so on, never measured pressures.
- **ID-token signatures are not verified.** Issuer, audience, expiry, and subject are. That is sound only for a token that came directly from the token endpoint over TLS, so never pass in one that came from a browser.

### What the wire models are based on

Volvo's portal could not be read by automated tools when this was written, so the models are based on payloads and endpoints published by the open-source [Home Assistant](https://github.com/home-assistant/core) integration and [`volvo-cars-api`](https://github.com/thomasddn/volvo-cars-api). Until a live pilot, treat the less common status words (`invokeStatus`, charging, and tyre values) as unconfirmed. Unknown words never fail a read, and an unknown `invokeStatus` counts as `OutcomeUnknown`.

## Offline verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo run -p openvolvo-cli -- self-test
```

## Runtime `keys.json` format

Keep this file outside version control, readable by you only (`chmod 600 keys.json`):

```json
{
  "vcc_api_key": "<primary VCC API key>",
  "vcc_api_key_secondary": "<secondary VCC API key, optional>",
  "client_id": "<OAuth client id>",
  "client_secret": "<OAuth client secret>"
}
```

`auth_base_url` and `api_base_url` can be added to point the CLI at a test server. They must use `https`, or `http` on a loopback address.

## Live use (gated)

Every command that contacts Volvo refuses to run without `--allow-live`.

```sh
# 1. Make the sign-in address (offline). --include-controls also asks for the command scopes.
openvolvo authorize-url --keys keys.json --redirect-uri https://your.app/callback --out pkce.json

# 2. Open it, tick "Remember me", sign in, and copy `code` and `state` from the address you are sent to.
openvolvo --allow-live exchange-code --keys keys.json --session session.json --pkce pkce.json --code "<code>" --state "<state>"
# Without --out above, pass the printed verifier, and compare the state yourself:
openvolvo --allow-live exchange-code --keys keys.json --session session.json --code "<code>" --verifier "<verifier>" --redirect-uri https://your.app/callback

# 3. Renew the tokens when the access token has expired.
openvolvo --allow-live refresh --keys keys.json --session session.json

# 4. Write a read-only report to share: no VINs, tokens, positions, or image addresses. Look through it first.
openvolvo --allow-live pilot --keys keys.json --session session.json --out pilot-report.json

# 5. Single reads. --vin takes a full VIN, its last 4 or more characters, or the number in `vehicles`.
openvolvo --allow-live vehicles --keys keys.json --session session.json
openvolvo --allow-live details --keys keys.json --session session.json --vin 1
openvolvo --allow-live status --keys keys.json --session session.json --vin 1
openvolvo --allow-live energy --keys keys.json --session session.json --vin 1
openvolvo --allow-live location --keys keys.json --session session.json --vin 1
openvolvo --allow-live commands --keys keys.json --session session.json --vin 1

# 6. Remote commands, with the vehicle in sight.
openvolvo --allow-live send-command --keys keys.json --session session.json --vin 1 --command lock
openvolvo --allow-live send-command --keys keys.json --session session.json --vin 1 --command unlock --confirm-open
openvolvo --allow-live send-command --keys keys.json --session session.json --vin 1 --command engine-start --runtime-minutes 10 --confirm-open
```

Commands: `lock`, `unlock`, `climatization-start`, `climatization-stop`, `engine-start` (1 to 15 minutes), `engine-stop`, `honk-and-flash`, `flash`, `honk`.

## Library use

```rust
use openvolvo_client::{VolvoClient, VolvoClientConfig};

async fn battery(access_token: &str, vin: &str) -> openvolvo_protocol::Result<Option<f64>> {
    let client = VolvoClient::new(VolvoClientConfig::new("<vcc-api-key>", "<client-id>", "<client-secret>"))?;
    let energy = client.energy_state(access_token, vin).await?;
    Ok(energy.battery_charge_level.ok_value().copied())
}
```

## License

[MIT](LICENSE)
