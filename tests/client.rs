use elsewire_client::{Error, Transport, execute};
use elsewire_protocol::{self as wire, request::Op, response::Result as Reply};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::VecDeque;
use uuid::Uuid;

const ORIGIN: &str = "https://chat.example.test";

#[derive(Default)]
struct Fixture {
    pending: RefCell<VecDeque<Result<Reply, Error>>>,
    requests: RefCell<Vec<wire::Request>>,
    state: String,
}

impl Transport for Fixture {
    fn origin(&self) -> &str {
        ORIGIN
    }
    fn exchange(&self, request: &wire::Request) -> Result<wire::Response, Error> {
        assert_eq!(request.version, 1);
        self.requests.borrow_mut().push(request.clone());
        let reply = self
            .pending
            .borrow_mut()
            .pop_front()
            .expect("unexpected exchange")?;
        Ok(wire::Response {
            result: Some(reply),
        })
    }
}

fn id(n: u64) -> wire::AccountId {
    wire::AccountId {
        id: n,
        instance: "example.test".into(),
    }
}

fn profile(n: u64) -> wire::Profile {
    wire::Profile {
        account: Some(id(n)),
        username: format!("user{n}"),
        display_name: format!("Name {n}"),
        bio: String::new(),
    }
}

impl Fixture {
    fn respond(&self, reply: Reply) {
        self.pending.borrow_mut().push_back(Ok(reply));
    }

    fn call(&mut self, cmd: Value, error: &str) -> Value {
        let reply = execute(self, &self.state, cmd);
        assert_eq!(reply["error"], error);
        self.state = reply["state"].as_str().unwrap().into();
        reply
    }

    fn login(&mut self, n: u64) -> Value {
        self.respond(Reply::Session(wire::Session {
            profile: Some(profile(n)),
            token: vec![7; 32],
            expires_at_ms: 1893456000000,
        }));
        let result = self.call(
            json!({"op":"login","email":"a@example.test","password":"private test input"}),
            "",
        );
        assert!(self.requests.borrow().last().unwrap().token.is_empty());
        assert!(
            !self.state.contains("private test input") && !self.state.contains("a@example.test")
        );
        result
    }

    fn queue(&mut self) -> String {
        self.respond(Reply::Profile(profile(2)));
        self.call(json!({"op":"lookup","username":"@USER2"}), "");
        let before = self.requests.borrow().len();
        let reply = self.call(json!({"op":"queue","peer":2,"text":"Hello 👋"}), "");
        assert_eq!(before, self.requests.borrow().len());
        assert_eq!(reply["messages"][0]["status"], "pending");
        reply["request_id"].as_str().unwrap().into()
    }
}

fn example(request_id: &str) -> wire::Message {
    wire::Message {
        message_id: 91,
        sender: Some(id(1)),
        recipient: Some(id(2)),
        text: "Hello 👋".into(),
        request_id: Uuid::parse_str(request_id).unwrap().as_bytes().to_vec(),
        accepted_at_ms: 1700000000000,
        delivered: false,
        sender_username: "user1".into(),
        recipient_username: "user2".into(),
    }
}

fn batch(values: Vec<(u64, wire::Message)>) -> Reply {
    Reply::Batch(wire::Batch {
        events: values
            .into_iter()
            .map(|(cursor, message)| wire::Event {
                cursor,
                message: Some(message),
            })
            .collect(),
        more: false,
    })
}

#[test]
fn retry_survives_restart_and_merges_events() {
    let mut f = Fixture::default();
    f.login(1);
    let key = f.queue();
    let mut next = Fixture {
        state: f.state,
        ..Default::default()
    };
    let ack = example(&key);
    next.pending.borrow_mut().push_back(Err(Error::Network));
    next.respond(Reply::Accepted(ack.clone()));
    let retry = json!({"op":"retry","request_id":key});
    let reply = next.call(retry.clone(), "");
    assert_eq!(reply["messages"][0]["status"], "accepted");
    assert_eq!(next.requests.borrow().len(), 2);
    assert_eq!(next.requests.borrow()[0], next.requests.borrow()[1]);
    let mut delivered = ack.clone();
    delivered.delivered = true;
    next.respond(batch(vec![(9, ack.clone()), (11, delivered), (33, ack)]));
    let synced = next.call(json!({"op":"sync"}), "");
    assert_eq!(synced["messages"].as_array().unwrap().len(), 1);
    assert_eq!(synced["messages"][0]["status"], "delivered");
    next.call(retry, "");
    assert_eq!(next.requests.borrow().len(), 3);
}

#[test]
fn no_receipt_until_caller_resubmits_committed_snapshot() {
    let mut f = Fixture::default();
    f.login(2);
    let msg = example(&Uuid::new_v4().to_string());
    f.respond(batch(vec![(12, msg)]));
    let result = f.call(json!({"op":"sync"}), "");
    assert_eq!(result["more"], true);
    assert_eq!(result["peers"][0]["id"], 1);
    let mut next = Fixture {
        state: f.state,
        ..Default::default()
    };
    next.respond(Reply::Ok(wire::Empty {}));
    next.respond(batch(vec![]));
    let result = next.call(json!({"op":"sync"}), "");
    assert_eq!(result["more"], false);
    let calls = next.requests.borrow();
    assert!(matches!(
        calls[0].op,
        Some(Op::Delivered(wire::Delivered { message_id: 91 }))
    ));
    assert!(matches!(
        calls[1].op,
        Some(Op::CatchUp(wire::CatchUp { after: 12, .. }))
    ));
}

#[test]
fn reject_entire_page_on_invalid_event() {
    let mut f = Fixture::default();
    f.login(1);
    let before = f.state.clone();
    let msg = example(&Uuid::new_v4().to_string());
    let mut foreign = msg.clone();
    foreign.recipient = Some(wire::AccountId {
        id: 2,
        instance: "other.example.test".into(),
    });
    f.respond(batch(vec![(43, msg.clone()), (44, foreign)]));
    f.call(json!({"op":"sync"}), "invalid_response");
    assert_eq!(f.state, before);
    f.respond(batch(vec![(43, msg.clone()), (43, msg)]));
    f.call(json!({"op":"sync"}), "invalid_response");
    assert_eq!(f.state, before);
}

#[test]
fn isolate_sessions_and_reauthenticate_pending_sender() {
    let mut f = Fixture::default();
    f.login(1);
    let key = f.queue();
    let result = f.login(1);
    assert_eq!(result["messages"][0]["request_id"], key);
    let altered = f.state.replace(ORIGIN, "https://other.example.test");
    let result = execute(&f, &altered, json!({"op":"sync"}));
    assert_eq!(result, json!({"error":"invalid_state"}));
    let result = f.login(3);
    assert_eq!(result["messages"], json!([]));
    assert_eq!(result["peers"], json!([]));
    f.pending.borrow_mut().push_back(Err(Error::Network));
    f.call(json!({"op":"logout"}), "network");
    assert!(f.state.is_empty());
    f.call(json!({"op":"sync"}), "unauthenticated");
}

#[test]
fn server_failures_and_changed_ack_never_replace_local_text() {
    let mut f = Fixture::default();
    f.login(1);
    let key = f.queue();
    let mut ack = example(&key);
    ack.text = "different".into();
    let retry = json!({"op":"retry","request_id":key});
    f.respond(Reply::Accepted(ack));
    f.call(retry.clone(), "invalid_response");
    for (code, expected) in [
        ("untrusted diagnostic", "invalid_response"),
        ("rate_limited", "rate_limited"),
        ("conflict", "conflict"),
    ] {
        f.respond(Reply::Error(wire::Failure {
            code: code.into(),
            retry_after_seconds: 12,
        }));
        let result = f.call(retry.clone(), expected);
        assert_eq!(result["retry_after_seconds"], 12);
        assert_eq!(result["messages"][0]["text"], "Hello 👋");
        let status = if code == "conflict" {
            "failed"
        } else {
            "pending"
        };
        assert_eq!(result["messages"][0]["status"], status);
    }
}

#[test]
fn queue_requires_resolved_peer_and_counts_utf8_bytes() {
    let mut f = Fixture::default();
    f.login(1);
    f.call(
        json!({"op":"queue","peer":2,"text":"Hello"}),
        "invalid_request",
    );
    f.queue();
    for invalid in [" \n".into(), "👋".repeat(1025)] {
        f.call(
            json!({"op":"queue","peer":2,"text":invalid}),
            "invalid_request",
        );
    }
    f.call(json!({"op":"queue","peer":2,"text":"👋".repeat(1024)}), "");
}

#[test]
fn sync_after_two_lost_responses_reconciles_pending_outbox() {
    let mut f = Fixture::default();
    f.login(1);
    let key = f.queue();
    let saved = f.state.clone();
    f.pending
        .borrow_mut()
        .extend([Err(Error::Network), Err(Error::Network)]);
    let retry = json!({"op":"retry","request_id":key});
    let unknown = f.call(retry.clone(), "network");
    assert_eq!(unknown["messages"][0]["status"], "pending");
    assert_eq!(saved, f.state);
    let mut restarted = Fixture {
        state: saved,
        ..Default::default()
    };
    restarted.respond(batch(vec![(123, example(&key))]));
    let sync = restarted.call(json!({"op":"sync"}), "");
    assert_eq!(sync["messages"].as_array().unwrap().len(), 1);
    assert_eq!(sync["messages"][0]["id"], 91);
    assert_eq!(sync["messages"][0]["status"], "accepted");
    restarted.call(retry, "");
    assert_eq!(restarted.requests.borrow().len(), 1);
}

#[test]
fn receipt_replays_from_the_last_durable_snapshot() {
    let mut f = Fixture::default();
    f.login(2);
    let msg = example(&Uuid::new_v4().to_string());
    f.respond(batch(vec![(7, msg)]));
    f.call(json!({"op":"sync"}), "");
    let saved = f.state.clone();
    f.pending.borrow_mut().push_back(Err(Error::Network));
    f.call(json!({"op":"sync"}), "network");
    assert_eq!(saved, f.state);
    let lost = f.requests.borrow().last().unwrap().clone();
    let mut restarted = Fixture {
        state: saved,
        ..Default::default()
    };
    restarted.respond(Reply::Ok(wire::Empty {}));
    restarted.respond(batch(vec![]));
    restarted.call(json!({"op":"sync"}), "");
    assert_eq!(restarted.requests.borrow()[0], lost);
    assert!(matches!(
        restarted.requests.borrow()[1].op,
        Some(Op::CatchUp(wire::CatchUp { after: 7, .. }))
    ));
}

#[test]
fn stock_random_id_replays_queued_and_accepted_message() {
    let mut f = Fixture::default();
    f.login(1);
    f.respond(Reply::Profile(profile(2)));
    f.call(json!({"op":"lookup","username":"user2"}), "");
    let queue =
        json!({"op":"queue","peer":2,"text":"Hello 👋","client_tag":"-9223372036854775808"});
    let queued = f.call(queue.clone(), "");
    let key = queued["request_id"].as_str().unwrap();
    let mut restarted = Fixture {
        state: f.state,
        ..Default::default()
    };
    assert_eq!(restarted.call(queue.clone(), "")["request_id"], key);
    restarted.respond(Reply::Accepted(example(key)));
    restarted.call(json!({"op":"retry","request_id":key}), "");
    let replay = restarted.call(queue.clone(), "");
    assert_eq!(replay["request_id"], key);
    assert_eq!(replay["messages"].as_array().unwrap().len(), 1);
    assert_eq!(replay["messages"][0]["id"], 91);
    let mut changed = queue;
    changed["text"] = json!("different");
    restarted.call(changed, "conflict");
}

#[test]
fn expired_snapshot_discards_credentials_and_preserves_pending_keys_only() {
    let mut f = Fixture::default();
    f.login(1);
    let key = f.queue();
    let result = f.call(json!({"op":"expire"}), "");
    let stored: Value = serde_json::from_str(result["state"].as_str().unwrap()).unwrap();
    assert_eq!(stored["token"], json!([]));
    assert_eq!(stored["expires_at_ms"], 0);
    f.call(json!({"op":"sync"}), "unauthenticated");
    assert_eq!(f.login(1)["messages"][0]["request_id"], key);
    f.respond(Reply::Accepted(example(&key)));
    f.call(json!({"op":"retry","request_id":key}), "");
    f.call(json!({"op":"expire"}), "");
    assert!(f.state.is_empty());
}

#[test]
fn empty_poll_is_compact_but_sync_and_receipts_remain_durable() {
    let mut f = Fixture::default();
    f.login(2);
    let incoming = example(&Uuid::new_v4().to_string());
    f.respond(batch(vec![(11, incoming)]));
    let received = f.call(json!({"op":"poll"}), "");
    assert_eq!(received["more"], true);
    let before = f.state.clone();
    f.respond(Reply::Ok(wire::Empty {}));
    f.respond(batch(vec![]));
    let acked = f.call(json!({"op":"poll"}), "");
    assert_ne!(before, f.state);
    assert_eq!(acked["messages"][0]["id"], 91);
    f.respond(batch(vec![]));
    let idle = execute(&f, &f.state, json!({"op":"poll"}));
    assert_eq!(idle, json!({"error":"", "unchanged":true}));
    f.respond(batch(vec![]));
    let synced = f.call(json!({"op":"sync"}), "");
    assert_eq!(synced["state"], acked["state"]);
    f.respond(Reply::Batch(wire::Batch {
        events: vec![],
        more: true,
    }));
    let failed = f.call(json!({"op":"poll"}), "invalid_response");
    assert_eq!(failed["state"], acked["state"]);
}
