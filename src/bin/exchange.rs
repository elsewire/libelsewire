//! Exercise the client and a disposable standalone deployment with synthetic accounts.
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use elsewire_client::{Error, Http, Transport, execute};
use elsewire_protocol::{self as wire, request::Op, response::Result as Reply};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    io::Write,
    thread,
    time::Duration,
};
use uuid::Uuid;

type Check<T> = Result<T, &'static str>;

fn ensure(condition: bool, issue: &'static str) -> Check<()> {
    if condition { Ok(()) } else { Err(issue) }
}

struct Harness {
    http: Http,
    mailbox: ureq::Agent,
    mailbox_url: String,
    discard_next_ack: Cell<bool>,
    dropped: RefCell<Option<(wire::Request, u64)>>,
    seeds: RefCell<Vec<Vec<u8>>>,
}

impl Transport for Harness {
    fn origin(&self) -> &str {
        self.http.origin()
    }
    fn exchange(&self, request: &wire::Request) -> Result<wire::Response, Error> {
        let reply = self.http.exchange(request)?;
        if let Some(Reply::Session(session)) = &reply.result {
            let token = &session.token;
            self.seeds.borrow_mut().extend([
                token.clone(),
                token
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
                    .into_bytes(),
                STANDARD.encode(token).into_bytes(),
                URL_SAFE_NO_PAD.encode(token).into_bytes(),
                format!("{token:?}").into_bytes(),
                json!(token).to_string().into_bytes(),
            ]);
        }
        if let Some(Reply::Accepted(ack)) = &reply.result
            && self.discard_next_ack.replace(false)
        {
            // The server committed. Simulate losing the response before the client sees it.
            self.dropped
                .replace(Some((request.clone(), ack.message_id)));
            return Err(Error::Network);
        }
        Ok(reply)
    }
}

impl Harness {
    fn seed(&self, value: &str) {
        self.seeds.borrow_mut().push(value.as_bytes().to_vec());
    }

    fn mailbox_get(&self, path: &str) -> Check<Value> {
        let mut response = self
            .mailbox
            .get(format!("{}/api/v1/{path}", self.mailbox_url))
            .call()
            .map_err(|_| "Mailpit API unavailable")?;
        ensure(response.status() == 200, "unexpected Mailpit HTTP status")?;
        let body = response
            .body_mut()
            .with_config()
            .limit(2 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| "Mailpit body unavailable")?;
        serde_json::from_slice(&body).map_err(|_| "Mailpit JSON invalid")
    }

    fn code(&self, email: &str) -> Check<String> {
        for _ in 0..50 {
            let page = self.mailbox_get("messages?limit=100")?;
            for msg in page["messages"]
                .as_array()
                .ok_or("Mailpit returned no list")?
            {
                if msg["To"][0]["Address"] != email {
                    continue;
                }
                let id = msg["ID"].as_str().ok_or("Mailpit ID missing")?;
                ensure(
                    !id.is_empty()
                        && id
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
                    "invalid Mailpit ID",
                )?;
                let mail = self.mailbox_get(&format!("message/{id}"))?;
                let body = mail["Text"].as_str().ok_or("mail text missing")?;
                let code = body
                    .split(|c: char| !c.is_ascii_digit())
                    .find(|s| s.len() == 6)
                    .ok_or("mail verification code missing")?;
                return Ok(code.into());
            }
            thread::sleep(Duration::from_millis(200));
        }
        Err("verification mail timed out")
    }

    fn check_conflict(&self, accepted: &Value) -> Check<wire::Send> {
        let (mut original, id) = self
            .dropped
            .take()
            .ok_or("did not lose the acknowledgement")?;
        ensure(accepted["id"] == id, "retry changed the accepted ID")?;
        let Some(Op::Send(send)) = &mut original.op else {
            return Err("unexpected acknowledgement");
        };
        let submitted = send.clone();
        send.text.push('!');
        let response = self
            .exchange(&original)
            .map_err(|_| "conflict check failed")?;
        ensure(
            matches!(response.result,Some(Reply::Error(error)) if error.code=="conflict"),
            "changed replay was not rejected",
        )?;
        Ok(submitted)
    }

    fn scan(&self, file: &str) -> Check<()> {
        let bytes = std::fs::read(file).map_err(|_| "cannot read telemetry")?;
        ensure(!bytes.is_empty(), "empty telemetry capture")?;
        for seed in self.seeds.borrow().iter() {
            if !seed.is_empty() && bytes.windows(seed.len()).any(|w| w == seed) {
                return Err("sensitive seed present in telemetry");
            }
        }
        println!("Telemetry scan passed ({} bytes).", bytes.len());
        Ok(())
    }
}

struct Device<'a> {
    env: &'a Harness,
    state: String,
    id: u64,
    username: String,
    email: String,
    password: String,
}

impl<'a> Device<'a> {
    fn register(env: &'a Harness, name: &str) -> Check<Self> {
        let username = format!("{}{}", name, &Uuid::new_v4().simple().to_string()[..12]);
        let email = format!("{username}@example.test");
        let password = format!("Ew-{}!", Uuid::new_v4());
        env.seed(&email);
        env.seed(&password);
        let mut d = Self {
            env,
            state: String::new(),
            id: 0,
            username,
            email,
            password,
        };
        d.run(json!({"op":"code","email":d.email}))?;
        let code = env.code(&d.email)?;
        let result = d.run(
            json!({"op":"signup","email":d.email,"password":d.password,"code":code,
            "username":d.username,"display_name":name}),
        )?;
        d.id = result["me"]["id"]
            .as_u64()
            .ok_or("signup missing account ID")?;
        d.run(json!({"op":"update","username":d.username,"display_name":name,"bio":"Standalone test"}))?;
        let me = d.run(json!({"op":"me"}))?;
        ensure(
            me["me"]["bio"] == "Standalone test",
            "profile did not persist",
        )?;
        Ok(d)
    }

    fn check_login(&mut self) -> Check<()> {
        let old = self.state.clone();
        self.run(json!({"op":"logout"}))?;
        ensure(self.state.is_empty(), "session retained after logout")?;
        let revoked = execute(self.env, &old, json!({"op":"me"}));
        ensure(
            revoked["error"] == "unauthenticated",
            "revoked token accepted",
        )?;
        let bad = execute(
            self.env,
            "",
            json!({"op":"login","email":self.email,"password":format!("Wrong-{}!", Uuid::new_v4())}),
        );
        ensure(
            bad["error"] == "invalid_credentials",
            "wrong password check failed",
        )?;
        let result = self.run(json!({"op":"login","email":self.email,"password":self.password}))?;
        ensure(result["me"]["id"] == self.id, "login changed account ID")
    }

    fn run(&mut self, cmd: Value) -> Check<Value> {
        let name = cmd["op"].as_str().unwrap_or_default();
        let reply = execute(self.env, &self.state, cmd.clone());
        if reply["error"] != "" {
            eprintln!("{name} failed ({})", reply["error"]);
            return Err("client operation failed");
        }
        self.state = reply["state"]
            .as_str()
            .ok_or("client snapshot missing")?
            .into();
        Ok(reply)
    }

    fn send(&mut self, peer: &Device<'_>) -> Check<Value> {
        let found = self.run(json!({"op":"lookup","username":format!("@{}",peer.username)}))?;
        ensure(found["found"]["id"] == peer.id, "wrong lookup")?;
        let text = format!("Awakening {} 🐾", Uuid::new_v4());
        self.env.seed(&text);
        let queued = self.run(json!({"op":"queue","peer":peer.id,"text":text}))?;
        let reply = self.run(json!({"op":"retry","request_id":queued["request_id"]}))?;
        let msg = reply["messages"]
            .as_array()
            .and_then(|ms| ms.last())
            .ok_or("missing message")?;
        ensure(
            msg["status"] == "accepted" && msg["text"] == text && msg["sender"] == self.id,
            "incorrect acknowledgement",
        )?;
        Ok(msg.clone())
    }

    fn verify(&mut self, expected: &[&Value], delivered: bool) -> Check<()> {
        let snapshot = self.run(json!({"op":"sync"}))?;
        let rows = snapshot["messages"].as_array().ok_or("no inbox")?;
        ensure(
            rows.len() == expected.len(),
            "missing or duplicate messages",
        )?;
        for msg in expected {
            let row = rows
                .iter()
                .find(|m| m["id"] == msg["id"])
                .ok_or("server ID missing")?;
            ensure(
                row["text"] == msg["text"]
                    && row["sender"] == msg["sender"]
                    && row["recipient"] == msg["recipient"],
                "inbox mismatch",
            )?;
            if row["sender"] == self.id && delivered {
                ensure(row["status"] == "delivered", "delivery receipt missing")?;
            }
        }
        Ok(())
    }
}

fn run() -> Check<()> {
    let mut args = std::env::args().skip(1);
    let usage =
        "exchange SERVER_URL MAILPIT_URL [--pause] [--logs FILE] [--capture] [--idle-check]";
    let server = args.next().ok_or(usage)?;
    let mailbox = args.next().ok_or(usage)?;
    let mut idle = false;
    let mut pause = false;
    let mut capture = false;
    let mut logs = None;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--pause" => pause = true,
            "--idle-check" => idle = true,
            "--capture" => capture = true,
            "--logs" => logs = Some(args.next().ok_or(usage)?),
            _ => return Err(usage),
        }
    }
    ensure(!capture || logs.is_some(), "--capture requires --logs")?;
    let mailbox_url = Http::new(&mailbox)
        .map_err(|_| "invalid Mailpit origin")?
        .origin()
        .to_owned();
    ensure(
        matches!(
            url::Url::parse(&mailbox_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .as_deref(),
            Some("localhost" | "127.0.0.1" | "[::1]")
        ),
        "use loopback Mailpit",
    )?;
    let env = Harness {
        http: Http::new(&server).map_err(|_| "invalid server origin")?,
        mailbox: ureq::Agent::config_builder()
            .max_redirects(0)
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(5)))
            .build()
            .into(),
        mailbox_url,
        discard_next_ack: Cell::new(false),
        dropped: RefCell::new(None),
        seeds: RefCell::default(),
    };

    if idle {
        ensure(!pause && logs.is_none(), "run idle check separately")?;
        let mut d = Device::register(&env, "idle")?;
        d.verify(&[], false)?;
        let sync = execute(&env, &d.state, json!({"op":"sync"}));
        ensure(sync["error"] == "", "sync failed")?;
        let full = sync.to_string().len();
        let start = std::time::Instant::now();
        let mut bytes = 0;
        for _ in 0..60 {
            let result = execute(&env, &d.state, json!({"op":"poll"}));
            ensure(
                result == json!({"error":"", "unchanged":true}),
                "unexpected idle response",
            )?;
            bytes += result.to_string().len();
        }
        println!(
            "60 idle round trips in {:?}. JSON output per poll {} bytes, full sync {} bytes.",
            start.elapsed(),
            bytes / 60,
            full
        );
        d.run(json!({"op":"logout"}))?;
        return Ok(());
    }

    let mut a = Device::register(&env, "alice")?;
    let mut b = Device::register(&env, "bob")?;
    let mut c = Device::register(&env, "carol")?;
    a.check_login()?;
    println!("Registration, profiles, logout, revocation and login passed.");
    env.discard_next_ack.set(true);
    let first = a.send(&b)?;
    let submitted = env.check_conflict(&first)?;
    b.verify(&[&first], false)?;
    c.verify(&[], false)?;
    let outsider: Value = serde_json::from_str(&c.state).map_err(|_| "snapshot decode")?;
    let forbidden = env
        .exchange(&wire::Request {
            version: 1,
            token: serde_json::from_value(outsider["token"].clone()).map_err(|_| "token decode")?,
            op: Some(Op::Delivered(wire::Delivered {
                message_id: first["id"].as_u64().ok_or("missing ID")?,
            })),
        })
        .map_err(|_| "unavailable isolation check")?;
    ensure(
        matches!(forbidden.result,Some(Reply::Error(e)) if e.code=="not_found"),
        "third account delivery was not refused",
    )?;
    let reply = b.send(&a)?;
    b.verify(&[&first, &reply], false)?;
    a.verify(&[&first, &reply], true)?;
    a.verify(&[&first, &reply], true)?;
    b.verify(&[&first, &reply], true)?;
    println!("Lost response, retry, conflict, private exchange and delivery passed.");
    let offline = a.send(&b)?;
    if pause {
        println!("RESTART");
        std::io::stdout()
            .flush()
            .map_err(|_| "cannot flush marker")?;
        let mut line = String::new();
        ensure(
            std::io::stdin().read_line(&mut line).unwrap_or_default() > 0,
            "restart not confirmed",
        )?;
    }
    let all = [&first, &reply, &offline];
    b.verify(&all, true)?;
    b.verify(&all, true)?;
    a.verify(&all, true)?;
    c.verify(&[], false)?;
    // A request ID is scoped to the authenticated sender, even for an identical body.
    let independent = env
        .exchange(&wire::Request {
            version: 1,
            token: serde_json::from_value(outsider["token"].clone()).map_err(|_| "token decode")?,
            op: Some(Op::Send(submitted)),
        })
        .map_err(|_| "sender binding check failed")?;
    let Some(Reply::Accepted(other)) = independent.result else {
        return Err("independent submission was not accepted");
    };
    ensure(
        other.sender.as_ref().map(|s| s.id) == Some(c.id) && first["id"] != other.message_id,
        "request ID was not scoped to the sender",
    )?;
    let distinct = json!({"id":other.message_id,"sender":c.id,"recipient":b.id,"text":other.text});
    b.verify(&[&first, &reply, &offline, &distinct], false)?;
    a.verify(&all, true)?;
    println!("Third account sender binding passed.");
    for device in [&mut a, &mut b, &mut c] {
        device.run(json!({"op":"logout"}))?;
    }
    println!("Offline catch-up and deduplication passed.");
    if let Some(path) = logs {
        if capture {
            println!("CAPTURE");
            std::io::stdout()
                .flush()
                .map_err(|_| "cannot flush marker")?;
            let mut line = String::new();
            ensure(
                std::io::stdin().read_line(&mut line).unwrap_or_default() > 0,
                "capture not confirmed",
            )?;
        }
        env.scan(&path)?;
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            std::process::ExitCode::FAILURE
        }
    }
}
