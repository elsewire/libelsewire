//! Test real paired clients using deterministic samples instead of microphones.
use super::*;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::Instant;

struct Endpoint {
    requests: SyncSender<Value>,
    replies: Receiver<Value>,
}

impl Endpoint {
    fn open(device: &Device<'_>, peer: u64, contact: bool) -> Check<Self> {
        let (requests, input) = mpsc::sync_channel::<Value>(1);
        let (output, replies) = mpsc::sync_channel(1);
        thread::spawn(move || {
            for mut cmd in input {
                cmd["op"] = json!("voice");
                if output.send(elsewire_client::voice(cmd)).is_err() {
                    break;
                }
            }
        });
        let endpoint = Self { requests, replies };
        let result=endpoint.call(json!({"action":"open","server":device.env.origin(),"state":device.state,"peer":peer,"contact":contact}))?;
        ensure(result["phase"] == "idle", "voice initialization failed")?;
        Ok(endpoint)
    }
    fn call(&self, cmd: Value) -> Check<Value> {
        self.requests
            .send(cmd)
            .map_err(|_| "voice worker stopped")?;
        self.receive()
    }
    fn receive(&self) -> Check<Value> {
        let result = self
            .replies
            .recv_timeout(Duration::from_secs(12))
            .map_err(|_| "voice worker timed out")?;
        ensure(result.get("error").is_none(), "voice operation failed")?;
        Ok(result)
    }
    fn action(&self, name: &str) -> Check<Value> {
        self.call(json!({"action":name}))
    }
}

fn exercise(a: &Device<'_>, b: &Device<'_>, contacts: [bool; 2]) -> Check<()> {
    let caller = Endpoint::open(a, b.id, contacts[0])?;
    let receiver = Endpoint::open(b, a.id, contacts[1])?;
    let start = Instant::now();
    caller.action("dial")?;
    let mut answered = false;
    loop {
        let left = caller.action("tick")?;
        let right = receiver.action("tick")?;
        if !answered && right["phase"] == "ringing" {
            receiver.action("answer")?;
            answered = true;
        }
        if left["phase"] == "connected" && right["phase"] == "connected" {
            break;
        }
        ensure(
            start.elapsed() < Duration::from_secs(12),
            "call setup timed out",
        )?;
        thread::sleep(Duration::from_millis(60));
    }
    let setup = start.elapsed();
    let mut received = [0; 2];
    let mut direct = [0; 2];
    let samples = [STANDARD.encode([21; 640]), STANDARD.encode([42; 640])];
    let mut timings = Vec::new();
    for _ in 0..100 {
        let tick = Instant::now();
        for (i, endpoint) in [&caller, &receiver].iter().enumerate() {
            endpoint
                .requests
                .send(json!({"action":"tick","pcm":samples[i]}))
                .map_err(|_| "voice worker failed")?;
        }
        for (i, endpoint) in [&caller, &receiver].iter().enumerate() {
            let view = endpoint.receive()?;
            ensure(view["phase"] == "connected", "call ended early")?;
            if view["route"] == "direct" {
                ensure(contacts == [true, true], "forbidden direct path")?;
                direct[i] += 1;
            } else {
                ensure(view["route"] == "relay", "unknown call route")?;
            }
            if let Some(pcm) = view["pcm"].as_str() {
                if pcm == samples[1 - i] {
                    received[i] += 1
                } else {
                    ensure(
                        STANDARD.decode(pcm).is_ok_and(|v| v == [0; 640]),
                        "unexpected audio",
                    )?;
                }
            }
        }
        timings.push(tick.elapsed());
        thread::sleep(Duration::from_millis(40).saturating_sub(tick.elapsed()));
    }
    timings.sort();
    println!(
        "Contacts {contacts:?}, setup {setup:?}, 100 frames per direction, received {received:?}, direct {direct:?}, tick p50 {:?}, p95 {:?}",
        timings[50], timings[95]
    );
    ensure(received.iter().all(|n| *n >= 75), "low audio delivery")?;
    if contacts == [true, true] {
        ensure(direct.iter().all(|n| *n > 0), "direct path not established")?;
    }
    caller.action("hangup")?;
    let end = Instant::now();
    while receiver.action("tick")?["phase"] != "idle" {
        ensure(
            end.elapsed() < Duration::from_secs(4),
            "hangup not received",
        )?;
        thread::sleep(Duration::from_millis(80));
    }
    caller.action("close")?;
    receiver.action("close")?;
    Ok(())
}

pub(super) fn run(env: &Harness) -> Check<()> {
    let mut a = Device::register(env, "calla")?;
    let mut b = Device::register(env, "callb")?;
    let first = a.run(json!({"op":"secret_init"}))?["secret"]["card"].clone();
    let second = b.run(json!({"op":"secret_init"}))?["secret"]["card"].clone();
    secret::pair(&mut a, &b, &second)?;
    secret::pair(&mut b, &a, &first)?;
    for contacts in [[false, false], [true, false], [false, true], [true, true]] {
        exercise(&a, &b, contacts)?;
    }
    Ok(())
}
