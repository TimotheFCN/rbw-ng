use std::{collections::VecDeque, sync::Mutex};

use axum::{
    extract::Query,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use pkcs8::{DecodePublicKey as _, EncodePrivateKey as _};
use serde_json::{json, Value};

use crate::error::code;

use super::*;

#[test]
fn bitwarden_sdk_fingerprint_vector() {
    // sdk-internal/crates/bitwarden-crypto/src/fingerprint.rs
    let public_key = crate::base64::decode(concat!(
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuyYs8W7NWf0Zv35Ueco93730",
        "dtRKi4Jhc6Snar+86drE+ruSfaCWMcbgsAoAj2Pm6KAzaJrTIVCqBERQ23OncpzjfcGA",
        "eyf+v3w/gSw/EjihMJ4AG5ICY4hLFYcGdgwa+7is+TVO0i6PEWjKQa3l2+mQo2XY7pg",
        "2ngHDMssV4gxSqq+qoBX3+FBhewCYdOV+3cebwsAzz7HwoFTxKViwNW8crbHonhZPhZg",
        "fIAzEkzo5MvzQg5azhLKW6vuPfaOQFC5HqPykVnh8OPzO0uzUi3+97CguAu4N2CgwVY",
        "XltZuw2fGamdVw3kjbxQPbOE1tL0j7gyTwYKkfUl2m8gMh1QIDAQAB",
    )).unwrap();
    assert_eq!(
        fingerprint("A09726A0-9590-49D1-A5F5-AFE300B6A515", &public_key)
            .unwrap(),
        "turban-deftly-anime-chatroom-unselfish",
    );
}

fn keys(bytes: [u8; 64]) -> locked::Keys {
    let mut key = locked::Vec::new();
    key.extend(bytes.into_iter());
    locked::Keys::new(key)
}

#[test]
fn approved_keys_unlock_personal_and_organization_data() {
    use rsa::traits::PublicKeyParts as _;

    let request = Request::new().unwrap();
    assert_eq!(request.access_code.len(), 24);
    let public_key = request.public_key().unwrap();
    let public_key =
        rsa::RsaPublicKey::from_public_key_der(public_key.as_bytes())
            .unwrap();
    assert_eq!(public_key.size(), 256);
    let encrypt = |kind, padding, bytes: &[u8]| {
        let encrypted = public_key
            .encrypt(&mut rand_8::rngs::OsRng, padding, bytes)
            .unwrap();
        format!("{kind}.{}", crate::base64::encode(&encrypted))
    };
    let share =
        |bytes: &[u8]| encrypt(4, rsa::Oaep::new::<sha1::Sha1>(), bytes);
    let vault_key = keys([42; 64]);
    let mut master_key = locked::Vec::new();
    master_key.extend([3; 32].into_iter().chain([0; 32]));
    crate::identity::stretch_master_key(&mut master_key).unwrap();
    let wrapper = CipherString::encrypt_symmetric(
        &locked::Keys::new(master_key),
        vault_key.secret(),
    )
    .unwrap();
    let private_key = request.private_key.to_pkcs8_der().unwrap();
    let protected_private_key =
        CipherString::encrypt_symmetric(&vault_key, private_key.as_bytes())
            .unwrap();
    let org_keys = std::collections::HashMap::from([(
        "org".to_string(),
        share(&[17; 64]),
    )]);
    let mut response = Response {
        id: String::new(),
        request_approved: Some(true),
        response_date: Some("now".to_string()),
        key: None,
        master_password_hash: None,
    };
    for (key, hash) in [
        (share(vault_key.secret()), None),
        (
            encrypt(3, rsa::Oaep::new::<sha2::Sha256>(), vault_key.secret()),
            None,
        ),
        (share(&[3; 32]), Some(share(b"encrypted login hash"))),
    ] {
        response.key = Some(key);
        response.master_password_hash = hash;
        let key = request
            .recover_user_key(&response, &wrapper.to_string())
            .unwrap();
        let unlocked = crate::actions::unlock_with_key(
            key,
            &protected_private_key.to_string(),
            &org_keys,
            None,
            None,
        )
        .unwrap();
        assert_eq!(unlocked.keys.secret(), &[42; 64]);
        assert_eq!(unlocked.org_keys["org"].secret(), &[17; 64]);
        assert_eq!(unlocked.security_version, 1);
    }
    response.master_password_hash = None;
    for key in [share(&[3; 32]), "9.ciphertext".into(), "4.bad!".into()] {
        response.key = Some(key);
        assert!(request.recover_user_key(&response, "").is_err());
    }
    response.key = Some(share(&[6; 64]));
    let wrong_key = request.recover_user_key(&response, "").unwrap();
    assert!(crate::actions::unlock_with_key(
        wrong_key,
        &protected_private_key.to_string(),
        &org_keys,
        None,
        None,
    )
    .is_err());
}

#[test]
fn approved_keys_unlock_v2_accounts() {
    let request = Request::new().unwrap();
    let public_key = rsa::RsaPublicKey::from_public_key_der(
        request.public_key().unwrap().as_bytes(),
    )
    .unwrap();
    let share = |bytes: &[u8]| {
        let encrypted = public_key
            .encrypt(
                &mut rand_8::rngs::OsRng,
                rsa::Oaep::new::<sha1::Sha1>(),
                bytes,
            )
            .unwrap();
        format!("4.{}", crate::base64::encode(&encrypted))
    };
    let vault_key = locked::Keys::generate(locked::KeyKind::XAes256Gcm);
    let mut master_key = locked::Vec::new();
    master_key.extend([3; 32].into_iter().chain([0; 32]));
    crate::identity::stretch_master_key(&mut master_key).unwrap();
    let wrapper = CipherString::encrypt_symmetric(
        &locked::Keys::new(master_key),
        vault_key.to_encoded().data(),
    )
    .unwrap();
    let private_key = request.private_key.to_pkcs8_der().unwrap();
    let protected_private_key = crate::actions::tests::v2_private_key(
        &vault_key,
        private_key.as_bytes(),
    );
    let account_keys = crate::actions::tests::v2_account_keys(
        &vault_key,
        private_key.as_bytes(),
        [1; 32],
        2,
    );
    let org_keys = std::collections::HashMap::from([(
        "org".to_string(),
        share(&[17; 64]),
    )]);
    let mut response = Response {
        id: String::new(),
        request_approved: Some(true),
        response_date: Some("now".to_string()),
        key: None,
        master_password_hash: None,
    };
    // the user key as approvers encode it, or the master key of older ones
    for (key, hash) in [
        (share(vault_key.to_encoded().data()), None),
        (share(&[3; 32]), Some(share(b"encrypted login hash"))),
    ] {
        response.key = Some(key);
        response.master_password_hash = hash;
        let key = request
            .recover_user_key(&response, &wrapper.to_string())
            .unwrap();
        assert!(key.same_as(&vault_key));
        let unlocked = crate::actions::unlock_with_key(
            key,
            &protected_private_key,
            &org_keys,
            Some(&account_keys),
            None,
        )
        .unwrap();
        assert_eq!(unlocked.org_keys["org"].secret(), &[17; 64]);
        assert_eq!(unlocked.security_version, 2);
    }
}

#[tokio::test]
async fn wire_format_and_poll_outcomes() {
    let id = uuid::Uuid::new_v4();
    let request = Request {
        private_key: rsa::RsaPrivateKey::new(&mut rand_8::rngs::OsRng, 1024)
            .unwrap(),
        access_code: zeroize::Zeroizing::new("test-code".into()),
    };
    let public_key = request.public_key().unwrap();
    let expected_public_key = crate::base64::encode(public_key.as_bytes());
    let replies = Mutex::new(VecDeque::from([
        (
            StatusCode::OK,
            json!({"id": id.to_string(), "requestApproved": false}),
        ),
        (
            StatusCode::OK,
            json!({"id": id.to_string(), "requestApproved": null}),
        ),
        (
            StatusCode::OK,
            json!({"id": id.to_string(), "requestApproved": true, "responseDate": "now", "key": "encrypted"}),
        ),
        (
            StatusCode::OK,
            json!({"id": id.to_string(), "requestApproved": false, "responseDate": "now"}),
        ),
        (StatusCode::BAD_REQUEST, json!({"error": "test-code"})),
        (StatusCode::NOT_FOUND, json!({})),
        (StatusCode::GONE, json!({})),
        (StatusCode::TOO_MANY_REQUESTS, json!({"error": "test-code"})),
        (
            StatusCode::OK,
            json!({"id": uuid::Uuid::nil().to_string(), "requestApproved": true}),
        ),
        (
            StatusCode::OK,
            json!({"id": id.to_string(), "requestApproved": true}),
        ),
    ]));
    let replies = std::sync::Arc::new(replies);
    let router = Router::new()
        .route("/api/accounts/profile", get(|headers: HeaderMap| async move {
            if headers["authorization"] == "Bearer cached-access" {
                (StatusCode::OK, Json(json!({"id": "user-id", "email": "Me@example.com"})))
            } else {
                (StatusCode::UNAUTHORIZED, Json(json!({})))
            }
        }))
        .route("/api/auth-requests", post(move |headers: HeaderMap, Json(body): Json<Value>| {
            assert_eq!(headers["device-type"], "8");
            assert_eq!(headers["device-identifier"], "rbw-device");
            assert!(!headers.contains_key("authorization"));
            assert_eq!(body, json!({
                "email": "me@example.com", "deviceIdentifier": "rbw-device",
                "publicKey": expected_public_key, "type": 0, "accessCode": "test-code",
            }));
            async move { Json(json!({"id": id.to_string()})) }
        }))
        .route(&format!("/api/auth-requests/{id}/response"), get(move |
            headers: HeaderMap, Query(query): Query<std::collections::HashMap<String, String>>
        | async move {
            assert_eq!(headers["device-type"], "8");
            assert_eq!(headers["device-identifier"], "rbw-device");
            assert_eq!(headers["cache-control"], "no-store, no-cache");
            assert!(!headers.contains_key("authorization"));
            assert_eq!(query["code"], "test-code");
            let (status, body) = replies.lock().unwrap().pop_front().unwrap();
            (status, Json(body))
        }));
    let listener =
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/api", listener.local_addr().unwrap());
    let server =
        tokio::spawn(
            async move { axum::serve(listener, router).await.unwrap() },
        );
    let client = crate::api::Client::new(
        &url,
        "",
        "",
        crate::tls::Tls::default(),
        HeaderMap::new(),
    )
    .device_approval_client("rbw-device")
    .unwrap();
    client
        .check_session("cached-access", "user-id", "me@example.com")
        .await
        .unwrap();
    assert!(client
        .check_session("cached-access", "wrong-user", "me@example.com")
        .await
        .is_err());
    let error = client
        .check_session("expired-access", "user-id", "me@example.com")
        .await
        .unwrap_err();
    assert_eq!(code(&error), ErrorCode::DeviceApprovalSessionInvalid);
    assert_eq!(
        client
            .start(&request, "me@example.com", public_key.as_bytes())
            .await
            .unwrap(),
        id,
    );
    assert!(client.poll(&request, id).await.unwrap().is_none());
    assert!(client.poll(&request, id).await.unwrap().is_none());
    assert!(client.poll(&request, id).await.unwrap().is_some());
    for (message, expected_code) in [
        ("denied", ErrorCode::DeviceApprovalDenied),
        ("no longer available", ErrorCode::DeviceApprovalDenied),
        ("no longer available", ErrorCode::DeviceApprovalDenied),
        ("expired", ErrorCode::DeviceApprovalExpired),
        ("rate limited", ErrorCode::Server { status: Some(429) }),
        ("does not match", ErrorCode::Other),
        ("incomplete", ErrorCode::Other),
    ] {
        let Err(error) = client.poll(&request, id).await else {
            panic!("unexpected approval")
        };
        assert_eq!(code(&error), expected_code);
        let error = format!("{error:#}");
        assert!(error.contains(message), "{error}");
        assert!(!error.contains("test-code"));
    }
    server.abort();
}
