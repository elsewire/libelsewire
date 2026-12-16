use super::*;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use elsewire_client::execute_key;
use prost::Message;
use ring::{
    rand::SystemRandom,
    signature::{self, ECDSA_P256_SHA256_ASN1_SIGNING as ALG, EcdsaKeyPair, KeyPair},
};
use wire::{auth_request::Action, auth_result::Step};

const INSTANCE: &str = "example.test";
const FUTURE: i64 = 4102444800000;

fn signer() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let private = EcdsaKeyPair::generate_pkcs8(&ALG, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(&ALG, private.as_ref(), &rng).unwrap()
}

fn step(step: Step) -> Reply {
    Reply::Auth(wire::AuthResult { step: Some(step) })
}

fn caps(origin: &str) -> Reply {
    step(Step::Capabilities(wire::AuthCapabilities {
        origin: origin.into(),
        instance: INSTANCE.into(),
        rp_id: "chat.example.test".into(),
    }))
}

fn session(id: u64) -> Reply {
    Reply::Session(wire::Session {
        profile: Some(profile(id)),
        token: vec![8; 32],
        expires_at_ms: FUTURE,
        device: Some(wire::Device {
            id: vec![1; 16],
            trusted_at_ms: FUTURE,
        }),
    })
}

fn challenge(options: &str) -> Reply {
    step(Step::Challenge(wire::AuthChallenge {
        nonce: vec![4; 32],
        expires_at_ms: FUTURE,
        options_json: options.into(),
    }))
}

fn finish(signer: &EcdsaKeyPair, request: &Value) -> Value {
    assert_eq!(request["error"], "");
    assert_eq!(request["step"], "device_proof");
    assert!(request.get("state").is_none());
    let signature = signer
        .sign(
            &SystemRandom::new(),
            &B64.decode(request["transcript"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
    json!({"op":"auth_continue","handle":request["handle"],"device_signature":B64.encode(signature)})
}

fn action(req: &wire::Request) -> &Action {
    let Some(Op::Auth(auth)) = &req.op else {
        panic!("expected auth")
    };
    auth.action.as_ref().unwrap()
}

fn password(f: &Fixture, signer: &EcdsaKeyPair) -> Value {
    f.respond(caps(ORIGIN));
    f.respond(challenge(""));
    let request = execute(
        f,
        &f.state,
        json!({"op":"password_login","device_key":B64.encode(signer.public_key()),"instance":INSTANCE,"email":"a@example.test"}),
    );
    let mut result = finish(signer, &request);
    result["password"] = json!("Synthetic-only");
    result
}

#[test]
fn legacy_binding_preserves_outbox_only_after_second_factor() {
    let mut f = Fixture::default();
    f.login(1);
    let id = f.queue();
    let mut saved: Value = serde_json::from_str(&f.state).unwrap();
    saved.as_object_mut().unwrap().remove("security");
    f.state = saved.to_string();
    f.requests.borrow_mut().clear();
    let signer = signer();
    let command = password(&f, &signer);
    f.respond(step(Step::TotpRequired(wire::TotpRequired {
        ticket: vec![3; 32],
        expires_at_ms: FUTURE,
    })));
    let challenge = execute(&f, &f.state, command);
    assert_eq!(challenge["step"], "totp_required");
    assert!(challenge.get("state").is_none() && challenge.get("ticket").is_none());
    let answer = json!({"op":"verify_totp","code":"012345","handle":challenge["handle"]});
    f.respond(session(1));
    let result = execute(&f, &f.state, answer.clone());
    assert_eq!(result["step"], "authenticated");
    assert_eq!(result["messages"][0]["request_id"], id);
    assert!(!result["state"].as_str().unwrap().contains("Synthetic-only"));
    assert_eq!(execute(&f, &f.state, answer)["error"], "invalid_request");
    let requests = f.requests.borrow();
    assert!(requests.iter().all(|req| req.token.is_empty()));
    assert!(matches!(action(&requests[3]),Action::VerifyTotp(v) if v.ticket==vec![3;32]));
}

#[test]
fn discard_callbacks_on_cancellation_wrong_signature_or_changed_session() {
    let mut f = Fixture::default();
    f.login(1);
    let signer = signer();
    let command = password(&f, &signer);
    execute(&f, &f.state, json!({"op":"auth_cancel"}));
    assert_eq!(execute(&f, &f.state, command)["error"], "invalid_request");
    let mut command = password(&f, &signer);
    command["device_signature"] = json!("AAAA");
    assert_eq!(execute(&f, &f.state, command)["error"], "invalid_request");
    let command = password(&f, &signer);
    assert_eq!(execute(&f, "", command)["error"], "invalid_request");
    let command = password(&f, &signer);
    f.respond(session(2));
    let swapped = execute(&f, &f.state, command);
    assert_eq!(swapped["error"], "conflict");
    assert!(swapped.get("state").is_none());
}

#[test]
fn reject_mismatched_origin_rp_and_unexpected_session() {
    let f = Fixture::default();
    let signer = signer();
    let cmd = json!({"op":"passkey_login","instance":INSTANCE,"device_key":B64.encode(signer.public_key())});
    f.respond(caps("https://elsewhere.test"));
    assert_eq!(execute(&f, "", cmd.clone())["error"], "invalid_server");
    f.respond(caps(ORIGIN));
    f.respond(challenge(r#"{"challenge":"test","rpId":"example.test"}"#));
    assert_eq!(execute(&f, "", cmd.clone())["error"], "invalid_response");
    f.respond(caps(ORIGIN));
    f.respond(session(1));
    assert!(execute(&f, "", cmd.clone()).get("state").is_none());
    f.respond(caps(ORIGIN));
    f.respond(challenge(
        r#"{"challenge":"test","rpId":"chat.example.test"}"#,
    ));
    let mut answer = finish(&signer, &execute(&f, "", cmd));
    answer["credential_json"] = json!("{}");
    f.respond(session(1));
    assert_eq!(execute(&f, "", answer)["step"], "authenticated");
}

#[test]
fn key_signup_verifies_export_before_network_and_signs_the_local_transcript() {
    let f = Fixture::default();
    let signer = signer();
    let secret = b"local password test 123";
    let export = execute_key(
        &f,
        "",
        json!({"op":"key_generate","instance":INSTANCE}),
        secret,
        &[],
    );
    let file = B64
        .decode(export["encrypted_file"].as_str().unwrap())
        .unwrap();
    let mut cmd = json!({"op":"key_signup","instance":INSTANCE,"device_key":B64.encode(signer.public_key()),
        "public_key":B64.encode([0;32]),"username":"synthetic","display_name":"Synthetic"});
    assert_eq!(
        execute_key(&f, "", cmd.clone(), secret, &file)["error"],
        "invalid_credentials"
    );
    cmd["public_key"] = export["public_key"].clone();
    assert_eq!(
        execute_key(&f, "", cmd.clone(), b"incorrect", &file)["error"],
        "invalid_credentials"
    );
    f.respond(caps(ORIGIN));
    f.respond(challenge(""));
    let request = execute_key(&f, "", cmd, secret, &file);
    f.respond(session(1));
    let result = execute(&f, "", finish(&signer, &request));
    assert_eq!(result["step"], "authenticated");
    let calls = f.requests.borrow();
    let Action::Begin(begin) = action(&calls[1]) else {
        panic!()
    };
    let Action::Finish(finish) = action(&calls[2]) else {
        panic!()
    };
    let proof = wire::auth_transcript(
        INSTANCE,
        ORIGIN,
        begin,
        &wire::AuthChallenge {
            nonce: vec![4; 32],
            expires_at_ms: FUTURE,
            options_json: String::new(),
        },
    );
    signature::UnparsedPublicKey::new(&signature::ED25519, &begin.account_key)
        .verify(&proof, &finish.account_signature)
        .unwrap();
    for req in calls.iter() {
        let wire = req.encode_to_vec();
        for local in [&secret[..], &file[..]] {
            assert!(!wire.windows(local.len()).any(|part| part == local));
        }
    }
}

#[test]
fn security_history_replays_only_from_committed_cursor() {
    let mut f = Fixture::default();
    f.login(1);
    let page = |ids: &[u64]| {
        step(Step::Security(wire::SecurityState {
            now_ms: FUTURE,
            events: ids
                .iter()
                .map(|id| wire::SecurityEvent {
                    cursor: *id,
                    request_id: vec![7; 16],
                    device_id: vec![1; 16],
                    reset: 2,
                    created_at_ms: FUTURE,
                    kind: "recovery_started".into(),
                })
                .collect(),
            ..Default::default()
        }))
    };
    let cmd = json!({"op":"security"});
    f.respond(page(&[8, 8]));
    assert!(execute(&f, &f.state, cmd.clone()).get("state").is_none());
    f.respond(page(&[8]));
    let lost = execute(&f, &f.state, cmd.clone());
    f.respond(page(&[8]));
    let saved = f.call(cmd.clone(), "");
    assert_eq!(lost, saved);
    f.respond(page(&[]));
    let next = f.call(cmd, "");
    assert_eq!(next["security"]["events"], saved["security"]["events"]);
    let calls = f.requests.borrow();
    assert!(calls[1..].iter().all(|req| req.token == vec![7; 32]));
    for (req, expected) in calls[1..].iter().zip([0, 0, 0, 8]) {
        assert!(matches!(action(req),Action::Security(poll) if poll.after==expected));
    }
}

#[test]
fn legacy_device_binding_preserves_pending_media_and_independent_inbox_cursor() {
    let mut f = Fixture::default();
    f.login(1);
    f.respond(Reply::Profile(profile(2)));
    f.call(json!({"op":"lookup","username":"user2"}), "");
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), b"queued before upgrade").unwrap();
    f.call(stage(file.path()), "");
    let mut saved: Value = serde_json::from_str(&f.state).unwrap();
    saved.as_object_mut().unwrap().remove("security");
    saved["cursor"] = json!(64);
    saved["receipts"] = json!([35]);
    f.state = saved.to_string();
    let command = password(&f, &signer());
    f.respond(session(1));
    let result = f.call(command, "");
    assert_eq!(result["step"], "authenticated");
    let updated: Value = serde_json::from_str(&f.state).unwrap();
    for field in ["messages", "peers", "cursor", "receipts"] {
        assert_eq!(saved[field], updated[field]);
    }
    assert_eq!(updated["security"]["cursor"], 0);
}

#[test]
fn protected_mutations_bind_device_and_parameters_and_never_install_a_session() {
    let mut f = Fixture::default();
    f.login(1);
    let command = password(&f, &signer());
    f.respond(session(1));
    f.call(command, "");
    let signer = signer();
    let target = B64.encode([9; 16]);
    for op in [
        "totp_enroll",
        "totp_confirm",
        "passkey_enroll",
        "device_revoke",
        "recovery_start",
        "recovery_cancel",
        "recovery_finish",
    ] {
        f.requests.borrow_mut().clear();
        f.respond(caps(ORIGIN));
        f.respond(challenge(if op == "passkey_enroll" {
            r#"{"challenge":"test","rp":{"id":"chat.example.test"}}"#
        } else {
            ""
        }));
        let mut begin =
            json!({"op":op,"instance":INSTANCE,"device_key":B64.encode(signer.public_key())});
        if op.starts_with("recovery_") {
            begin["reset"] = json!("password")
        }
        let needs_id = matches!(op, "recovery_finish" | "recovery_cancel" | "device_revoke");
        if needs_id {
            begin["target_id"] = json!(target)
        }
        let mut answer = finish(&signer, &execute(&f, &f.state, begin));
        match op {
            "totp_confirm" => answer["code"] = json!("001122"),
            "passkey_enroll" => answer["credential_json"] = json!("{}"),
            "recovery_finish" => answer["password"] = json!("replacement"),
            _ => {}
        }
        let setup = op == "totp_enroll";
        f.respond(if setup {
            step(Step::TotpSetup(wire::TotpSetup {
                secret: vec![2; 20],
                expires_at_ms: FUTURE,
            }))
        } else if op == "device_revoke" {
            session(4)
        } else {
            Reply::Ok(wire::Empty {})
        });
        let reply = execute(&f, &f.state, answer);
        assert!(reply.get("state").is_none());
        if setup {
            assert_eq!(reply["secret"], B64.encode([2; 20]));
            assert_eq!(reply["step"], "totp_setup");
        } else if op == "device_revoke" {
            assert_eq!(reply["error"], "invalid_response");
        } else {
            assert_eq!(reply["step"], "ok");
        }
        let calls = f.requests.borrow();
        assert!(calls[0].token.is_empty());
        assert!(calls[1..].iter().all(|req| req.token == vec![8; 32]));
        let Action::Begin(begin) = action(&calls[1]) else {
            panic!()
        };
        assert_eq!(begin.purpose().as_str_name().to_ascii_lowercase(), op);
        assert_eq!(begin.target_id.len(), if needs_id { 16 } else { 0 });
        assert_eq!(begin.reset, i32::from(op.starts_with("recovery_")));
        let Action::Finish(finish) = action(&calls[2]) else {
            panic!()
        };
        assert_eq!(finish.password == "replacement", op == "recovery_finish");
        assert_eq!(finish.code == "001122", op == "totp_confirm");
        assert_eq!(finish.credential_json == "{}", op == "passkey_enroll");
    }
}

#[test]
fn expired_challenge_and_old_server_do_not_fall_back_to_legacy_login() {
    let f = Fixture::default();
    let command = json!({"op":"password_login","device_key":B64.encode(signer().public_key()),"instance":INSTANCE,"email":"a@example.test"});
    f.respond(caps(ORIGIN));
    f.respond(step(Step::Challenge(wire::AuthChallenge {
        nonce: vec![4; 32],
        expires_at_ms: 1,
        options_json: String::new(),
    })));
    let reply = execute(&f, "", command.clone());
    assert_eq!(reply["error"], "invalid_response");
    assert!(reply.get("state").is_none());
    f.pending
        .borrow_mut()
        .push_back(Err(Error::UnsupportedVersion));
    let reply = execute(&f, "", command);
    assert_eq!(reply["error"], "unsupported_version");
    assert!(reply.get("state").is_none());
    assert!(
        f.requests
            .borrow()
            .iter()
            .all(|r| matches!(r.op, Some(Op::Auth(_))))
    );
}
