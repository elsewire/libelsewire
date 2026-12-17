use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::digest::{SHA256, digest};
use wire::secret_request::Action;

fn login(f: &mut Fixture, account: u64, token: u8) -> Value {
    f.respond(Reply::Session(wire::Session {
        profile: Some(profile(account)),
        device: None,
        token: vec![token; 32],
        expires_at_ms: 1893456000000,
    }));
    f.call(
        json!({"op":"login","email":"a@example.test","password":"example"}),
        "",
    )
}

fn device(account: u64, token: u8) -> (Fixture, String) {
    let mut f = Fixture::default();
    let session = login(&mut f, account, token);
    assert_eq!(
        session["secret"],
        json!({"enabled":false, "card":"","messages":[],"peers":[]})
    );
    let view = f.call(json!({"op":"secret_init"}), "");
    let card = view["secret"]["card"].as_str().unwrap().to_string();
    assert!(card.starts_with("ewsc1."));
    assert_eq!(
        f.call(json!({"op":"secret_init"}), "")["secret"]["card"],
        card
    );
    (f, card)
}

fn lookup(f: &mut Fixture, peer: u64) {
    f.respond(Reply::Profile(profile(peer)));
    f.call(json!({"op":"lookup","username":format!("user{peer}")}), "");
}

fn pair(f: &mut Fixture, peer: u64, card: &str) {
    lookup(f, peer);
    f.call(json!({"op":"secret_pair","peer":peer,"card":card}), "");
}

fn mailbox(token: u8) -> Vec<u8> {
    digest(
        &SHA256,
        &[b"elsewire/secret-mailbox/v1\0".as_slice(), &[token; 32]].concat(),
    )
    .as_ref()
    .to_vec()
}

fn page(envelopes: Vec<wire::SecretEnvelope>, more: bool) -> Reply {
    Reply::Secret(wire::SecretResult { envelopes, more })
}

fn last(f: &Fixture) -> Action {
    let requests = f.requests.borrow();
    let Some(Op::Secret(request)) = &requests.last().unwrap().op else {
        panic!("expected secret request")
    };
    assert!(request.actor_mailbox.is_empty());
    request.action.clone().unwrap()
}

fn send(f: &mut Fixture, text: &str) -> wire::SecretEnvelope {
    let n = f.requests.borrow().len();
    let queued = f.call(json!({"op":"secret_queue","peer":2,"text":text}), "");
    assert_eq!(n, f.requests.borrow().len());
    assert_eq!(queued["secret"]["messages"][0]["status"], "pending");
    assert_eq!(queued["messages"], json!([]));
    let retry = json!({"op":"secret_retry","request_id":queued["request_id"]});
    f.pending.borrow_mut().push_back(Err(Error::Unavailable));
    let saved = f.state.clone();
    f.call(retry.clone(), "unavailable");
    assert_eq!(saved, f.state);
    let Action::Send(send) = last(f) else {
        panic!()
    };
    assert_eq!(send.recipient, Some(id(2)));
    assert_eq!(send.recipient_mailbox, mailbox(22));
    assert_eq!(send.ciphertext.len(), text.len() + 48);
    assert!(
        !send
            .ciphertext
            .windows(text.len())
            .any(|w| w == text.as_bytes())
    );
    f.respond(page(vec![], true));
    f.call(retry.clone(), "invalid_response");
    assert_eq!(f.state, saved);
    f.respond(page(vec![], false));
    let accepted = f.call(retry.clone(), "");
    assert_eq!(accepted["secret"]["messages"][0]["status"], "accepted");
    assert_eq!(last(f), Action::Send(send.clone()));
    f.call(retry, "");
    assert_eq!(f.requests.borrow().len(), n + 3);
    wire::SecretEnvelope {
        id: 1,
        sender: Some(id(1)),
        sender_mailbox: mailbox(11),
        request_id: send.request_id,
        ciphertext: send.ciphertext,
    }
}

#[test]
fn pairing_requires_authenticated_card_and_explicit_lookup() {
    let (mut a, own) = device(1, 11);
    let (_, b) = device(2, 22);
    let (_, other) = device(2, 23);
    let pair = |card: &str| json!({"op":"secret_pair","peer":2,"card":card});
    a.call(pair(&b), "invalid_request");
    lookup(&mut a, 2);
    a.call(pair(&own), "invalid_request");
    a.call(pair(&format!("{b}=")), "invalid_request");
    let bytes = B64.decode(b.strip_prefix("ewsc1.").unwrap()).unwrap();
    let end = bytes.len();
    let forged = |bytes: &[u8]| format!("ewsc1.{}", B64.encode(bytes));
    for position in [8, 8 + ORIGIN.len() + 8, end - 65, end - 1] {
        let mut bad = bytes.clone();
        bad[position] ^= 128;
        a.call(pair(&forged(&bad)), "invalid_request");
    }
    for value in [0, 1] {
        let mut bad = bytes.clone();
        bad[end - 32..].fill(0);
        bad[end - 32] = value;
        a.call(pair(&forged(&bad)), "invalid_request");
    }
    let mut bad = bytes.clone();
    bad[end - 64..end - 32].copy_from_slice(&mailbox(11));
    a.call(pair(&forged(&bad)), "invalid_request");
    a.call(pair(&b), "");
    let view = a.call(pair(&b), "");
    assert_eq!(view["secret"]["peers"], json!([2]));
    let saved = a.state.clone();
    a.call(pair(&other), "conflict");
    assert_eq!(a.state, saved);
}

#[test]
fn retry_tamper_replay_and_second_login() {
    let (mut a, alice) = device(1, 11);
    let (mut b, bob) = device(2, 22);
    let (mut other, _) = device(2, 23);
    pair(&mut a, 2, &bob);
    pair(&mut b, 1, &alice);
    pair(&mut other, 1, &alice);
    let text = "Private 🌻";
    let good = send(&mut a, text);
    let mut envelopes = vec![good.clone(); 9];
    for (i, e) in envelopes.iter_mut().enumerate() {
        e.id = i as u64 + 1;
    }
    envelopes[0].ciphertext[0] ^= 1;
    *envelopes[1].ciphertext.last_mut().unwrap() ^= 1;
    envelopes[2].ciphertext.clear();
    envelopes[3].sender_mailbox = mailbox(12);
    envelopes[4].sender = Some(id(3));
    envelopes[5].sender.as_mut().unwrap().instance = "other.example".into();
    envelopes[6].request_id = Uuid::new_v4().as_bytes().to_vec();
    let poll = json!({"op":"secret_poll"});
    b.respond(page(envelopes, true));
    let received = b.call(poll.clone(), "");
    assert_eq!(received["more"], true);
    assert_eq!(received["messages"], json!([]));
    assert_eq!(
        received["secret"]["messages"],
        json!([{
            "peer":1,"outgoing":false,"request_id":Uuid::from_slice(&good.request_id).unwrap().to_string(),
            "text":text,"status":"accepted"
        }])
    );
    let mut replay = good.clone();
    replay.id = 10;
    b.respond(page(vec![replay], false));
    let next = b.call(poll.clone(), "");
    assert_eq!(last(&b), Action::Poll(wire::SecretPoll { after: 9 }));
    assert_eq!(received["secret"], next["secret"]);
    other.respond(page(vec![good.clone()], false));
    assert_eq!(
        other.call(poll.clone(), "")["secret"]["messages"],
        json!([])
    );
    let (_, third) = device(3, 33);
    pair(&mut b, 3, &third);
    b.respond(page(vec![good], false));
    assert_eq!(
        b.call(poll, "")["secret"]["messages"],
        next["secret"]["messages"]
    );
    assert_eq!(last(&b), Action::Poll(wire::SecretPoll { after: 0 }));
}

#[test]
fn malformed_page_is_atomic_and_idle_poll_is_compact() {
    let (mut a, _) = device(1, 11);
    let poll = json!({"op":"secret_poll"});
    let unchanged = json!({"error":"","unchanged":true});
    assert_eq!(execute(&a, &a.state, poll.clone()), unchanged);
    let (_, bob) = device(2, 22);
    pair(&mut a, 2, &bob);
    let saved = a.state.clone();
    let bad = wire::SecretEnvelope {
        id: 5,
        ..Default::default()
    };
    for reply in [
        page(vec![bad.clone(), bad.clone()], false),
        page(vec![], true),
        page(vec![bad; 51], false),
    ] {
        a.respond(reply);
        a.call(poll.clone(), "invalid_response");
        assert_eq!(a.state, saved);
    }
    a.respond(page(vec![], false));
    assert_eq!(execute(&a, &a.state, poll), unchanged);
}

#[test]
fn expired_snapshot_hides_private_history_and_blocks_local_and_network_actions() {
    let (mut a, _) = device(1, 11);
    let (_, bob) = device(2, 22);
    pair(&mut a, 2, &bob);
    a.call(json!({"op":"secret_preference","enabled":true}), "");
    let queue = json!({"op":"secret_queue","peer":2,"text":"pending private message"});
    let queued = a.call(queue.clone(), "");
    let mut snapshot: Value = serde_json::from_str(&a.state).unwrap();
    snapshot["expires_at_ms"] = json!(1);
    a.state = snapshot.to_string();
    let empty = json!({"enabled":false,"card":"","messages":[],"peers":[]});
    assert_eq!(a.call(json!({"op":"view"}), "")["secret"], empty);
    let saved = a.state.clone();
    for command in [
        json!({"op":"secret_init"}),
        json!({"op":"secret_pair","peer":2,"card":bob}),
        json!({"op":"secret_preference","enabled":false}),
        queue,
        json!({"op":"secret_retry","request_id":queued["request_id"]}),
        json!({"op":"secret_poll"}),
    ] {
        assert_eq!(a.call(command, "unauthenticated")["secret"], empty);
        assert_eq!(a.state, saved);
    }
    assert_eq!(a.call(json!({"op":"expire"}), "")["state"], "");
}

#[test]
fn logout_discards_private_state_even_when_revocation_fails() {
    let (mut a, _) = device(1, 11);
    let (_, bob) = device(2, 22);
    pair(&mut a, 2, &bob);
    a.call(
        json!({"op":"secret_queue","peer":2,"text":"discard me"}),
        "",
    );
    a.pending.borrow_mut().push_back(Err(Error::Network));
    let result = a.call(json!({"op":"logout"}), "network");
    assert_eq!(result["state"], "");
    assert_eq!(
        result["secret"],
        json!({"enabled":false,"card":"","messages":[],"peers":[]})
    );
}

#[test]
fn preference_limits_and_session_termination() {
    let (mut a, alice) = device(1, 11);
    let (_, bob) = device(2, 22);
    a.call(json!({"op":"secret_preference","enabled":true}), "");
    let queue = |text: &str| json!({"op":"secret_queue","peer":2,"text":text});
    a.call(queue("unpaired"), "invalid_request");
    pair(&mut a, 2, &bob);
    for text in ["  ", "a\0b", &"🌻".repeat(1025)] {
        a.call(queue(text), "invalid_request");
    }
    a.call(queue(&"🌻".repeat(1024)), "");
    let mut restored = a.call(json!({"op":"view"}), "");
    assert_eq!(restored["secret"]["enabled"], true);
    assert_eq!(restored["secret"]["card"], alice);
    let state: Value = serde_json::from_str(restored["state"].as_str().unwrap()).unwrap();
    assert_eq!(state["version"], 3);
    restored.as_object_mut().unwrap().remove("state");
    for key in ["private", "mailbox", "ciphertext"] {
        assert!(!restored.to_string().contains(key));
    }
    for path in [
        "/token/0",
        "/me/id",
        "/secret/device/card/mailbox/0",
        "/secret/device/card/public/0",
        "/secret/device/private/1",
    ] {
        let mut damaged = state.clone();
        let field = damaged.pointer_mut(path).unwrap();
        *field = json!(field.as_u64().unwrap() ^ 1);
        assert_eq!(
            execute(&a, &damaged.to_string(), json!({"op":"view"})),
            json!({"error":"invalid_state"}),
            "{path}"
        );
    }
    let saved = a.state.clone();
    let fresh = login(&mut a, 1, 55);
    assert_eq!(
        fresh["secret"],
        json!({"card":"","enabled":false,"peers":[],"messages":[]})
    );
    a.state = saved;
    a.call(
        json!({"op":"queue","peer":2,"text":"pending cloud outbox"}),
        "",
    );
    let expired = a.call(json!({"op":"expire"}), "");
    assert_eq!(expired["secret"], fresh["secret"]);
    assert_eq!(expired["messages"][0]["text"], "pending cloud outbox");
    a.call(json!({"op":"secret_init"}), "unauthenticated");
}

#[test]
fn restored_pins_and_outbox_must_match_the_session() {
    let (mut a, _) = device(1, 11);
    let (_, bob) = device(2, 22);
    let (_, charlie) = device(3, 33);
    pair(&mut a, 2, &bob);
    pair(&mut a, 3, &charlie);
    let queued = a.call(json!({"op":"secret_queue","peer":2,"text":"pending"}), "");
    let snapshot: Value = serde_json::from_str(&a.state).unwrap();
    let mut duplicates = snapshot["secret"]["messages"].clone();
    duplicates
        .as_array_mut()
        .unwrap()
        .push(snapshot["secret"]["messages"][0].clone());
    for (path, value) in [
        ("/secret/lookups", json!([3])),
        (
            "/secret/peers/0/origin",
            json!("https://other.example.test"),
        ),
        ("/secret/peers/0/instance", json!("other.example.test")),
        ("/secret/peers/0/id", json!(1)),
        ("/secret/peers/0/id", json!(3)),
        ("/secret/peers/0/public", json!(vec![0; 32])),
        ("/secret/peers/0/mailbox", json!(vec![0; 32])),
        (
            "/secret/peers/0/public",
            snapshot["secret"]["device"]["card"]["public"].clone(),
        ),
        (
            "/secret/peers/0/public",
            snapshot["secret"]["peers"][1]["public"].clone(),
        ),
        (
            "/secret/peers/0/mailbox",
            snapshot["secret"]["peers"][1]["mailbox"].clone(),
        ),
        ("/secret/messages", duplicates),
        ("/secret/messages/0/peer", json!(4)),
        ("/secret/messages/0/outgoing", json!(false)),
        ("/secret/messages/0/text", json!("changed length")),
        ("/secret/messages/0/text", json!("   \u{0}   ")),
        ("/secret/messages/0/pending", json!([])),
        (
            "/secret/messages/0/request_id",
            json!(Uuid::nil().to_string()),
        ),
        (
            "/secret/messages/0/request_id",
            json!("0123456789ab4abc8def0123456789ab"),
        ),
        ("/secret/cursor", json!(u64::MAX)),
        ("/peers/0/instance", json!("other.example.test")),
    ] {
        let mut damaged = snapshot.clone();
        *damaged.pointer_mut(path).unwrap() = value;
        let retry = json!({"op":"secret_retry","request_id":queued["request_id"]});
        assert_eq!(
            execute(&a, &damaged.to_string(), retry),
            json!({"error":"invalid_state"}),
            "{path}"
        );
    }
    a.respond(page(vec![], false));
    a.call(
        json!({"op":"secret_retry","request_id":queued["request_id"]}),
        "",
    );
}

#[test]
fn invalid_envelopes_do_not_reserve_replay_keys_or_stall_a_full_page() {
    let (mut a, alice) = device(1, 11);
    let (mut b, bob) = device(2, 22);
    pair(&mut a, 2, &bob);
    pair(&mut b, 1, &alice);
    let good = send(&mut a, "authenticated");
    let mut envelopes: Vec<_> = (1..=50)
        .map(|id| wire::SecretEnvelope { id, ..good.clone() })
        .collect();
    for (i, envelope) in envelopes[..49].iter_mut().enumerate() {
        match i % 9 {
            0 => envelope.sender = None,
            1 => envelope.sender_mailbox.truncate(31),
            2 => envelope.request_id.truncate(15),
            3 => envelope.request_id[6] = 0x70,
            4 => envelope.request_id[8] = 0xff,
            5 => envelope.ciphertext.resize(4145, 0),
            6 => envelope.ciphertext.truncate(48),
            7 => envelope.ciphertext[..32].fill(0),
            _ => *envelope.ciphertext.last_mut().unwrap() ^= 1,
        }
    }
    let poll = json!({"op":"secret_poll"});
    let saved = b.state.clone();
    for id in [0, 1, u64::MAX] {
        b.respond(page(
            vec![good.clone(), wire::SecretEnvelope { id, ..good.clone() }],
            false,
        ));
        b.call(poll.clone(), "invalid_response");
        assert_eq!(b.state, saved);
    }
    b.respond(page(envelopes, true));
    let received = b.call(poll.clone(), "");
    assert_eq!(received["secret"]["messages"].as_array().unwrap().len(), 1);
    assert_eq!(received["secret"]["messages"][0]["text"], "authenticated");
    b.respond(page(vec![wire::SecretEnvelope { id: 51, ..good }], false));
    assert_eq!(b.call(poll, "")["secret"], received["secret"]);
    assert_eq!(last(&b), Action::Poll(wire::SecretPoll { after: 50 }));
}

#[test]
fn only_legacy_snapshots_can_omit_secret_state() {
    let (a, _) = device(1, 11);
    let mut snapshot: Value = serde_json::from_str(&a.state).unwrap();
    snapshot.as_object_mut().unwrap().remove("secret");
    let view = json!({"op":"view"});
    assert_eq!(
        execute(&a, &snapshot.to_string(), view.clone()),
        json!({"error":"invalid_state"})
    );
    for version in [1, 2] {
        snapshot["version"] = json!(version);
        let result = execute(&a, &snapshot.to_string(), view.clone());
        assert_eq!(result["error"], "");
        assert_eq!(result["secret"]["card"], "");
    }
}

#[test]
fn replay_scope_is_sender_and_request_even_after_restoring_history() {
    let (mut a, _) = device(1, 11);
    let (_, bob) = device(2, 22);
    let (_, charlie) = device(3, 33);
    pair(&mut a, 2, &bob);
    pair(&mut a, 3, &charlie);
    a.call(json!({"op":"secret_queue","peer":2,"text":"pending"}), "");
    let mut snapshot: Value = serde_json::from_str(&a.state).unwrap();
    let mut incoming = snapshot["secret"]["messages"][0].clone();
    incoming.as_object_mut().unwrap().remove("pending");
    incoming["outgoing"] = json!(false);
    for (peer, expected) in [(2, ""), (3, ""), (2, "invalid_state")] {
        incoming["peer"] = json!(peer);
        snapshot["secret"]["messages"]
            .as_array_mut()
            .unwrap()
            .push(incoming.clone());
        let reply = execute(&a, &snapshot.to_string(), json!({"op":"view"}));
        assert_eq!(reply["error"], expected);
    }
}
