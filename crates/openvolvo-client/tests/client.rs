//! The client against the loopback server.

use std::time::Duration;

use openvolvo_client::protocol::{
    ProtocolError, VolvoCommand, pkce_challenge_s256, requested_scope,
};
use openvolvo_client::testing::{
    CommandBehaviour, FAKE_API_KEY, FAKE_API_KEY_SECONDARY, FAKE_REDIRECT_URI, FAKE_SUBJECT,
    FAKE_VIN_ELECTRIC, FAKE_VIN_PETROL, FakeVolvoServer, self_test,
};
use openvolvo_client::{Timeouts, VolvoClient, VolvoClientConfig};
use serde_json::json;
use tokio::net::TcpListener;

async fn signed_in() -> (FakeVolvoServer, VolvoClient, String) {
    let server = FakeVolvoServer::start().await.unwrap();
    let client = server.client().unwrap();
    let token = server.sign_in(&client).await.unwrap().access_token;
    (server, client, token)
}

#[tokio::test]
async fn self_test_passes() {
    let report = self_test().await.unwrap();
    assert!(report.passed(), "{report:#?}");
    assert_eq!(report.checks.len(), 11);
}

#[tokio::test]
async fn a_code_needs_its_verifier_and_works_once() {
    let server = FakeVolvoServer::start().await.unwrap();
    let client = server.client().unwrap();
    let url = |verifier: &str| {
        openvolvo_client::protocol::build_authorize_url(
            &openvolvo_client::protocol::AuthorizeParams {
                auth_base_url: &server.auth_base_url(),
                client_id: "fake-client-id",
                redirect_uri: FAKE_REDIRECT_URI,
                scope: &requested_scope(false),
                state: "s",
                code_challenge: &pkce_challenge_s256(verifier),
            },
        )
        .unwrap()
    };
    let code = server.approve_sign_in(&url("right")).unwrap();
    assert_eq!(
        client
            .exchange_code(&code, "wrong", FAKE_REDIRECT_URI)
            .await,
        Err(ProtocolError::InvalidGrant)
    );
    let code = server.approve_sign_in(&url("right")).unwrap();
    let tokens = client
        .exchange_code(&code, "right", FAKE_REDIRECT_URI)
        .await
        .unwrap();
    assert_eq!(client.validate_id_token(&tokens).unwrap().sub, FAKE_SUBJECT);
    assert_eq!(tokens.has_scope("conve:unlock"), Some(false));
    assert_eq!(
        client
            .exchange_code(&code, "right", FAKE_REDIRECT_URI)
            .await,
        Err(ProtocolError::InvalidGrant)
    );
    assert!(matches!(
        client.exchange_code("", "right", FAKE_REDIRECT_URI).await,
        Err(ProtocolError::InvalidInput(_))
    ));
}

#[tokio::test]
async fn client_secret_travels_in_the_header_only() {
    let (server, ..) = signed_in().await;
    let request = server.state().requests[0].clone();
    assert!(
        request
            .header("authorization")
            .unwrap()
            .starts_with("Basic ")
    );
    assert!(!request.body.contains("secret"));
    assert!(request.header("vcc-api-key").is_none());
}

#[tokio::test]
async fn wrong_client_credentials_do_not_end_a_sign_in() {
    let server = FakeVolvoServer::start().await.unwrap();
    let client = VolvoClient::new(VolvoClientConfig {
        client_secret: "wrong".into(),
        ..server.config()
    })
    .unwrap();
    assert_eq!(
        client.refresh_token("any").await,
        Err(ProtocolError::NotConfigured)
    );
}

#[tokio::test]
async fn a_refresh_without_a_new_token_says_so() {
    let server = FakeVolvoServer::start().await.unwrap();
    let client = server.client().unwrap();
    let old = server
        .sign_in(&client)
        .await
        .unwrap()
        .refresh_token
        .unwrap();
    server.state().omit_rotated_token = true;
    assert_eq!(
        client.refresh_token(&old).await.unwrap().refresh_token,
        None
    );
    assert!(client.refresh_token(&old).await.is_ok(), "still in use");
}

#[tokio::test]
async fn a_new_access_token_replaces_the_old_one() {
    let (server, client, old) = signed_in().await;
    let new = server.sign_in(&client).await.unwrap().access_token;
    assert_eq!(
        client.list_vehicles(&old).await,
        Err(ProtocolError::Unauthorized)
    );
    assert_eq!(client.list_vehicles(&new).await.unwrap().len(), 2);
    assert!(matches!(
        client.list_vehicles(" ").await,
        Err(ProtocolError::InvalidInput(_))
    ));
}

#[tokio::test]
async fn reads_move_to_the_secondary_key_and_stay_there() {
    let (server, client, token) = signed_in().await;
    server.state().primary_key_revoked = true;
    client.odometer(&token, FAKE_VIN_ELECTRIC).await.unwrap();
    client.doors(&token, FAKE_VIN_ELECTRIC).await.unwrap();
    client
        .invoke_command(&token, FAKE_VIN_ELECTRIC, "lock", None)
        .await
        .unwrap();
    let keys: Vec<_> = server
        .state()
        .requests
        .iter()
        .filter_map(|r| r.header("vcc-api-key").map(str::to_owned))
        .collect();
    assert_eq!(
        keys,
        [
            FAKE_API_KEY,
            FAKE_API_KEY_SECONDARY,
            FAKE_API_KEY_SECONDARY,
            FAKE_API_KEY_SECONDARY
        ]
    );
}

#[tokio::test]
async fn a_revoked_only_key_is_the_operators_problem() {
    let (server, _, token) = signed_in().await;
    server.state().primary_key_revoked = true;
    let client = VolvoClient::new(VolvoClientConfig {
        vcc_api_key_secondary: None,
        ..server.config()
    })
    .unwrap();
    assert_eq!(
        client.list_vehicles(&token).await,
        Err(ProtocolError::NotConfigured)
    );
}

#[tokio::test]
async fn a_command_does_not_fall_back_to_the_other_key() {
    let (server, client, token) = signed_in().await;
    server.state().primary_key_revoked = true;
    assert_eq!(
        client
            .invoke_command(&token, FAKE_VIN_ELECTRIC, "lock", None)
            .await,
        Err(ProtocolError::NotConfigured)
    );
    assert_eq!(server.count("POST", "/commands/"), 1);
}

#[tokio::test]
async fn failing_reads_are_not_repeated() {
    let (server, client, token) = signed_in().await;
    for (status, wait, expected) in [
        (
            429,
            Some("7"),
            ProtocolError::RateLimited {
                retry_after_secs: Some(7),
            },
        ),
        (
            429,
            None,
            ProtocolError::RateLimited {
                retry_after_secs: None,
            },
        ),
        (503, Some("7"), ProtocolError::HttpStatus(503)),
        (302, None, ProtocolError::HttpStatus(302)),
    ] {
        server.state().next_failures.push_back((status, wait));
        let before = server.count("GET", "/fuel");
        assert_eq!(
            client.fuel(&token, FAKE_VIN_PETROL).await,
            Err(expected),
            "{status}"
        );
        assert_eq!(server.count("GET", "/fuel"), before + 1);
    }
}

#[tokio::test]
async fn a_command_sends_json_even_without_parameters() {
    let (server, client, token) = signed_in().await;
    let command = VolvoCommand::HonkAndFlash;
    let offered = client.commands(&token, FAKE_VIN_ELECTRIC).await.unwrap();
    client
        .invoke_command(
            &token,
            FAKE_VIN_ELECTRIC,
            &command.resolve_href(&offered).unwrap(),
            Some(&command.request_body().unwrap()),
        )
        .await
        .unwrap();
    let sent = server.state().requests.last().unwrap().clone();
    assert_eq!(
        sent.path,
        format!("/connected-vehicle/v2/vehicles/{FAKE_VIN_ELECTRIC}/commands/honk-flash")
    );
    assert_eq!((sent.method.as_str(), sent.body.as_str()), ("POST", "{}"));
}

#[tokio::test]
async fn a_rate_limited_command_is_not_repeated() {
    let (server, client, token) = signed_in().await;
    server.state().next_failures.push_back((429, Some("60")));
    assert_eq!(
        client
            .invoke_command(&token, FAKE_VIN_ELECTRIC, "lock", Some(&json!({})))
            .await,
        Err(ProtocolError::RateLimited {
            retry_after_secs: Some(60)
        })
    );
    assert_eq!(server.count("POST", "/commands/"), 1);
}

#[tokio::test]
async fn a_lost_command_answer_is_an_unknown_outcome() {
    let (server, _, token) = signed_in().await;
    let client = VolvoClient::with_timeouts(
        server.config(),
        Timeouts {
            command: Duration::from_millis(150),
            ..Timeouts::default()
        },
    )
    .unwrap();
    for (sent, behaviour) in [CommandBehaviour::DropConnection, CommandBehaviour::Stall]
        .into_iter()
        .enumerate()
    {
        server.state().command = behaviour;
        assert_eq!(
            client
                .invoke_command(&token, FAKE_VIN_ELECTRIC, "unlock", None)
                .await,
            Err(ProtocolError::OutcomeUnknown)
        );
        assert_eq!(server.count("POST", "/commands/"), sent + 1);
    }
}

#[tokio::test]
async fn a_command_that_never_left_is_a_transport_error() {
    let port = {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let base = format!("http://127.0.0.1:{port}");
    let client = VolvoClient::new(VolvoClientConfig {
        auth_base_url: base.clone(),
        api_base_url: base,
        ..VolvoClientConfig::new("k", "i", "s")
    })
    .unwrap();
    let error = client
        .invoke_command("token", FAKE_VIN_ELECTRIC, "lock", None)
        .await
        .unwrap_err();
    assert_eq!(error, ProtocolError::Transport("could not connect".into()));
    assert!(matches!(
        client.refresh_token("r").await,
        Err(ProtocolError::Transport(_))
    ));
}

#[tokio::test]
async fn bad_targets_are_refused_before_a_request() {
    let (server, client, token) = signed_in().await;
    let before = server.state().requests.len();
    assert!(client.odometer(&token, "../admin").await.is_err());
    for href in [
        "../lock".to_owned(),
        format!("/v2/vehicles/{FAKE_VIN_PETROL}/commands/lock"),
    ] {
        assert!(
            client
                .invoke_command(&token, FAKE_VIN_ELECTRIC, &href, None)
                .await
                .is_err()
        );
    }
    assert_eq!(server.state().requests.len(), before);
}
