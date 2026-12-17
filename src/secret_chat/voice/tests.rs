use super::*;
use crate::Profile;
use std::cell::Cell;
use std::rc::Rc;

const ORIGIN: &str = "http://127.0.0.1:4123";
type Queue = Rc<RefCell<Vec<wire::VoicePacket>>>;
type Endpoint = Session<TestRelay>;

struct TestRelay {
    token: Vec<u8>,
    source: [u8; 32],
    destination: [u8; 32],
    inbox: Queue,
    outbox: Queue,
    error: Cell<Option<Error>>,
    attempts: Cell<usize>,
}

impl Transport for TestRelay {
    fn origin(&self) -> &str {
        ORIGIN
    }
    fn exchange(&self, req: &wire::Request) -> Result<wire::Response, Error> {
        self.attempts.set(self.attempts.get() + 1);
        assert_eq!(req.version, 1);
        assert!(req.token == self.token);
        if let Some(error) = self.error.get() {
            return Err(error);
        }
        let Some(Op::Voice(request)) = &req.op else {
            panic!()
        };
        if request.packet.is_empty() {
            assert!(request.destination.is_empty() && !request.media);
        } else {
            assert_eq!(request.destination, self.destination);
            assert!(request.packet.len() <= 1400);
            self.outbox.borrow_mut().push(wire::VoicePacket {
                source: self.source.to_vec(),
                packet: request.packet.clone(),
                media: request.media,
            });
        }
        let packets = self.inbox.take();
        Ok(wire::Response {
            result: Some(Reply::Voice(wire::VoiceResult { packets })),
        })
    }
}

fn account(id: u64) -> Account {
    let me = Profile {
        id,
        instance: "lab".into(),
        username: format!("voice{id}"),
        display_name: String::new(),
        bio: String::new(),
    };
    let mut a = Account::new(ORIGIN, me);
    a.token = Uuid::new_v4().as_bytes().repeat(2);
    a.expires_at_ms = now_ms().unwrap() + 100_000;
    a.init_secret().unwrap();
    a
}

fn pair(left: bool, right: bool) -> (Endpoint, Endpoint) {
    let a = account(1);
    let b = account(2);
    let open = |mut me: Account, peer: &Account, contact: bool, inbox: Queue, outbox: Queue| {
        let id = peer.me.id;
        me.upsert(peer.me.clone());
        me.secret.record_lookup(id);
        me.pair_secret(id, &peer.secret_view().card).unwrap();
        let relay = TestRelay {
            token: me.token.clone(),
            source: me.secret.device.as_ref().unwrap().card.mailbox,
            destination: me.secret.peer(id).unwrap().mailbox,
            inbox,
            outbox,
            error: Cell::new(None),
            attempts: Cell::new(0),
        };
        Session::open(
            relay,
            &json!({"state":serde_json::to_string(&me).unwrap(),"peer":id,"contact":contact}),
        )
        .unwrap()
    };
    let (to_a, to_b) = (Queue::default(), Queue::default());
    (
        open(a.clone(), &b, left, to_a.clone(), to_b.clone()),
        open(b, &a, right, to_b, to_a),
    )
}

fn action(session: &mut Endpoint, action: &str) -> Value {
    session.command(action, &Value::Null).unwrap()
}

fn connect(a: &mut Endpoint, b: &mut Endpoint) {
    assert_eq!(action(a, "dial")["phase"], "dialing");
    assert_eq!(
        action(b, "tick"),
        json!({"phase":"ringing","route":"relay"})
    );
    assert_eq!(action(b, "answer")["phase"], "connected");
    assert_eq!(action(a, "tick")["phase"], "connected");
}

#[test]
fn setup_retries_and_offer_replays() {
    let (mut a, mut b) = pair(false, false);
    action(&mut a, "dial");
    let offer = b.transport.inbox.take().pop().unwrap();
    let mut bad = offer.clone();
    bad.packet[0] ^= 1;
    let mut impostor = offer.clone();
    impostor.source[0] ^= 1;
    let mut corrupt = offer.clone();
    corrupt.packet[20] ^= 1;
    b.transport.inbox.replace(vec![bad, impostor, corrupt]);
    assert_eq!(action(&mut b, "tick")["phase"], "idle");
    a.call.as_mut().unwrap().retry.as_mut().unwrap().1 -= RETRY;
    action(&mut a, "tick");
    assert_eq!(b.transport.inbox.borrow()[0].packet, offer.packet);
    assert_eq!(action(&mut b, "tick")["phase"], "ringing");
    action(&mut b, "answer");
    let answer = a.transport.inbox.take().pop().unwrap();
    b.call.as_mut().unwrap().retry.as_mut().unwrap().1 -= RETRY;
    action(&mut b, "tick");
    assert_eq!(a.transport.inbox.borrow()[0].packet, answer.packet);
    assert_eq!(action(&mut a, "tick")["phase"], "connected");
    assert_eq!(action(&mut a, "hangup")["phase"], "idle");
    assert_eq!(action(&mut b, "tick")["phase"], "idle");
    b.transport.inbox.replace(vec![offer]);
    assert_eq!(action(&mut b, "tick")["phase"], "idle");
}

#[test]
fn only_fresh_offers_bound_to_the_call_can_ring() {
    let (a, mut b) = pair(true, true);
    let id = Uuid::new_v4();
    let now = now_ms().unwrap();
    for timestamp in [now - 30_000, now + 5_001, i64::MIN] {
        let (_, packet) = a.identity.offer(id, timestamp).unwrap();
        b.control(&packet, now);
        assert!(b.call.is_none());
    }
    let (_, packet) = a.identity.offer(id, now).unwrap();
    let (_, data) = b.identity.open(&packet).unwrap();
    assert!(b.identity.incoming(Uuid::new_v4(), &data, now).is_none());
    b.control(&a.identity.end(id).unwrap(), now);
    b.control(&packet, now);
    assert!(b.call.is_none());
}

#[test]
fn media_authenticates_counters_direction_and_path() {
    let (mut a, mut b) = pair(false, true);
    let audio = json!({"pcm":B64.encode([17; PCM])});
    assert_eq!(a.command("tick", &audio), Err(Error::InvalidRequest));
    connect(&mut a, &mut b);
    assert_eq!(
        a.command("tick", &json!({"pcm":B64.encode([0; PCM-1])})),
        Err(Error::InvalidRequest)
    );
    a.command("tick", &audio).unwrap();
    let packet = b.transport.inbox.take().pop().unwrap();
    assert_eq!(packet.packet.len(), 8 + 1 + PCM + 16);
    let mut forged = packet.clone();
    forged.packet[0] ^= 1;
    let mut tampered = packet.clone();
    tampered.packet[9] ^= 1;
    let mut reflected = packet.clone();
    reflected.source = b.transport.source.to_vec();
    a.transport.inbox.replace(vec![reflected]);
    assert!(action(&mut a, "tick").get("pcm").is_none());
    let media = b.call.as_mut().unwrap().media().unwrap();
    media.receive(true, &packet.packet).unwrap();
    assert!(media.playback.is_empty());
    b.transport
        .inbox
        .replace(vec![forged, tampered, packet.clone(), packet]);
    assert_eq!(action(&mut b, "tick")["pcm"], audio["pcm"]);
    assert!(action(&mut b, "tick").get("pcm").is_none());
}

#[test]
fn direct_requires_both_contacts_and_receives_audio() {
    for (left, right) in [(false, false), (true, false), (false, true), (true, true)] {
        let (mut a, mut b) = pair(left, right);
        connect(&mut a, &mut b);
        let mut both = false;
        let audio = json!({"pcm":B64.encode([42; PCM])});
        for _ in 0..20 {
            let from_b = a.command("tick", &audio).unwrap();
            let from_a = b.command("tick", &audio).unwrap();
            if !left || !right {
                assert_eq!(from_b["route"], "relay");
                assert_eq!(from_a["route"], "relay");
                assert!(
                    a.transport
                        .inbox
                        .borrow()
                        .iter()
                        .all(|p| p.packet.len() == 8 + 1 + PCM + 16)
                );
            } else if from_a["route"] == "direct"
                && from_b["route"] == "direct"
                && from_b["pcm"] == audio["pcm"]
                && from_a["pcm"] == audio["pcm"]
            {
                both = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(both, left && right);
        if both {
            a.last_relay -= RETRY;
            a.transport.error.set(Some(Error::Unavailable));
            let start = a.transport.attempts.get();
            for _ in 0..5 {
                assert_eq!(a.command("tick", &audio).unwrap()["route"], "direct");
                assert_eq!(b.command("tick", &audio).unwrap()["pcm"], audio["pcm"]);
            }
            assert_eq!(a.transport.attempts.get(), start + 1);
            a.last_relay -= LIVENESS;
            assert_eq!(a.command("tick", &audio), Err(Error::Unavailable));
        } else {
            for endpoint in [&mut a, &mut b] {
                endpoint.transport.error.set(Some(Error::Network));
                assert_eq!(endpoint.command("tick", &audio).unwrap()["route"], "relay");
                endpoint.last_relay -= LIVENESS;
                assert_eq!(endpoint.command("tick", &audio), Err(Error::Network));
            }
        }
    }
}

#[test]
fn invalid_state_expiry_and_terminal_errors() {
    let a = account(1);
    let mut cmd = json!({"op":"voice","action":"open","server":ORIGIN,"peer":2,"state":serde_json::to_string(&a).unwrap()});
    assert_eq!(voice(cmd.clone())["error"], "invalid_request");
    cmd["server"] = json!("https://example.org");
    assert_eq!(voice(cmd)["error"], "invalid_state");
    let (mut a, mut b) = pair(true, false);
    connect(&mut a, &mut b);
    a.transport.error.set(Some(Error::Network));
    assert_eq!(action(&mut a, "tick")["route"], "relay");
    a.last_relay -= LIVENESS;
    assert_eq!(a.command("tick", &Value::Null), Err(Error::Network));
    let (mut a, mut peer) = pair(false, false);
    connect(&mut a, &mut peer);
    a.transport.error.set(Some(Error::Unauthenticated));
    assert_eq!(a.command("tick", &Value::Null), Err(Error::Unauthenticated));
    b.call.as_mut().unwrap().deadline = Instant::now();
    assert_eq!(action(&mut b, "tick")["phase"], "idle");
    b.expires = 0;
    assert_eq!(b.command("dial", &Value::Null), Err(Error::Unauthenticated));
}

#[test]
fn one_way_candidate_loss_stays_relayed_and_missing_media_times_out() {
    let (mut a, mut b) = pair(true, true);
    connect(&mut a, &mut b);
    let audio = json!({"pcm":B64.encode([34; PCM])});
    for _ in 0..10 {
        assert_eq!(a.command("tick", &audio).unwrap()["route"], "relay");
        // Only B ever sees a candidate. Its UDP probe cannot prove a return path.
        let received = action(&mut b, "tick");
        assert_eq!(received["route"], "relay");
        assert_eq!(received["pcm"], audio["pcm"]);
        a.transport.inbox.take();
    }
    let call = a.call.as_mut().unwrap();
    call.media().unwrap().heard = Some(Instant::now() - LIVENESS);
    assert_eq!(action(&mut a, "tick")["phase"], "idle");
    assert_eq!(action(&mut b, "tick")["phase"], "idle");
}

#[test]
fn answering_requires_the_correct_role_and_outstanding_call() {
    let (mut a, mut b) = pair(false, false);
    let now = now_ms().unwrap();
    action(&mut a, "dial");
    let id = a.call.as_ref().unwrap().id;
    let (_, wrong_role) = b.identity.offer(id, now).unwrap();
    a.control(&wrong_role, now);
    a.control(&b.identity.end(Uuid::new_v4()).unwrap(), now);
    assert_eq!(a.view()["phase"], "dialing");
    action(&mut b, "tick");
    action(&mut b, "answer");
    assert_eq!(action(&mut a, "tick")["phase"], "connected");
    let (mut a, mut b) = pair(true, true);
    action(&mut a, "dial");
    action(&mut b, "tick");
    assert_eq!(action(&mut b, "hangup")["phase"], "idle");
    assert_eq!(action(&mut a, "tick")["phase"], "idle");
}

#[test]
fn transient_outage_limits_retries_then_resumes_without_stale_audio() {
    let (mut a, mut b) = pair(false, false);
    connect(&mut a, &mut b);
    for failure in [Error::Network, Error::Unavailable] {
        let start = a.transport.attempts.get();
        a.transport.error.set(Some(failure));
        let lost = json!({"pcm":B64.encode([17; PCM])});
        for _ in 0..25 {
            assert_eq!(a.command("tick", &lost).unwrap()["route"], "relay");
        }
        assert_eq!(a.transport.attempts.get(), start + 1);
        a.transport.error.set(None);
        a.retry_relay.as_mut().unwrap().0 -= RETRY;
        let fresh = json!({"pcm":B64.encode([42; PCM])});
        a.command("tick", &fresh).unwrap();
        assert_eq!(action(&mut b, "tick")["pcm"], fresh["pcm"]);
        assert!(a.retry_relay.is_none());
    }
}

#[test]
fn stalled_relay_releases_voice_worker() {
    // Leave the TCP connection in the accept queue. No headers will arrive.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let transport = Http::with_timeout(&url, HTTP_TIMEOUT).unwrap();
    let start = Instant::now();
    let result = transport.exchange(&wire::Request {
        version: 1,
        token: vec![1; 32],
        op: Some(Op::Voice(wire::VoiceRequest::default())),
    });
    assert_eq!(result, Err(Error::Network));
    assert!(start.elapsed() < Duration::from_secs(5));
}
