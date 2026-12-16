//! Exercise portable authentication against an isolated loopback deployment.
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use elsewire_client::{Http, Transport, execute, execute_key};
use ring::{
    hmac,
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING as ALG, EcdsaKeyPair, KeyPair},
};
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

struct Device<'a> {
    server: &'a dyn Transport,
    signer: EcdsaKeyPair,
    instance: String,
    state: String,
}

fn check(result: Value, step: &str) -> Value {
    // All values except allowlisted error codes may contain secrets.
    assert!(
        result["error"] == "" && result["step"] == step,
        "Expected step {step}, client error {}",
        result["error"]
    );
    result
}

fn decode(value: &Value) -> Vec<u8> {
    B64.decode(value.as_str().unwrap()).unwrap()
}

impl<'a> Device<'a> {
    fn new(server: &'a dyn Transport) -> Self {
        let rng = SystemRandom::new();
        let private = EcdsaKeyPair::generate_pkcs8(&ALG, &rng).unwrap();
        let signer = EcdsaKeyPair::from_pkcs8(&ALG, private.as_ref(), &rng).unwrap();
        let caps = check(
            execute(server, "", json!({"op":"capabilities"})),
            "capabilities",
        );
        Self {
            server,
            signer,
            instance: caps["instance"].as_str().unwrap().into(),
            state: String::new(),
        }
    }

    fn call(&mut self, command: Value) -> Value {
        let result = execute(self.server, &self.state, command);
        if let Some(state) = result["state"].as_str() {
            self.state = state.into();
        }
        result
    }

    fn security(&mut self) -> Value {
        check(self.call(json!({"op":"security"})), "security")["security"].take()
    }

    fn proof(&self, mut begin: Value, key: Option<(&[u8], &[u8])>) -> Value {
        begin["instance"] = json!(self.instance);
        begin["device_key"] = json!(B64.encode(self.signer.public_key()));
        let result = if let Some((password, file)) = key {
            execute_key(self.server, &self.state, begin, password, file)
        } else {
            execute(self.server, &self.state, begin)
        };
        let request = check(result, "device_proof");
        let proof = self
            .signer
            .sign(&SystemRandom::new(), &decode(&request["transcript"]))
            .unwrap();
        json!({"op":"auth_continue","handle":request["handle"],"device_signature":B64.encode(proof)})
    }

    fn action(&mut self, begin: Value) -> Value {
        let finish = self.proof(begin, None);
        self.call(finish)
    }

    fn login(&mut self, password: &[u8], file: &[u8]) -> Value {
        let finish = self.proof(json!({"op":"key_login"}), Some((password, file)));
        self.call(finish)
    }

    fn second_factor(&mut self, password: &[u8], file: &[u8], code: &str) -> Value {
        let challenge = check(self.login(password, file), "totp_required");
        self.call(json!({"op":"verify_totp","code":code,"handle":challenge["handle"]}))
    }
}

fn counter() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 30
}

fn code(secret: &[u8], counter: u64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let digest = hmac::sign(&key, &counter.to_be_bytes());
    let bytes = digest.as_ref();
    let offset = (bytes[19] & 15) as usize;
    let value = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", value % 1_000_000)
}

fn pause(label: &str) {
    println!("{label}");
    io::stdout().flush().unwrap();
    assert!(
        io::stdin().read_line(&mut String::new()).unwrap() > 0,
        "Expected test operator acknowledgement"
    );
}

fn recovery<'a>(a: &mut Device<'a>, b: &mut Device<'a>, password: &[u8], file: &[u8]) {
    let start = json!({"op":"recovery_start","reset":"totp"});
    assert!(
        a.call(json!({"op":"recovery_start","reset":"totp","instance":a.instance,"device_key":B64.encode(a.signer.public_key())}))["error"] == "conflict",
        "Untrusted device recovery check failed"
    );
    pause("TRUST");
    check(a.action(start.clone()), "ok");
    let status = b.security();
    assert!(status["pending"]["reset"] == "totp");
    let event = status["events"].as_array().unwrap().last().unwrap();
    assert!(
        event["kind"] == "recovery_started"
            && event["request_id"] == status["pending"]["request_id"]
    );
    check(
        b.action(json!({"op":"recovery_cancel","reset":"totp","target_id":event["request_id"]})),
        "ok",
    );
    let status = a.security();
    assert!(status["pending"].is_null());
    assert!(status["events"].as_array().unwrap().last().unwrap()["kind"] == "recovery_cancelled");
    check(a.action(start), "ok");
    let id = a.security()["pending"]["request_id"].take();
    let finish = json!({"op":"recovery_finish","reset":"totp","target_id":id});
    assert!(
        a.action(finish.clone())["error"] == "conflict",
        "Early completion check failed"
    );
    pause("DELAY");
    check(a.action(finish), "ok");
    for device in [a, b] {
        assert!(device.call(json!({"op":"security"}))["error"] == "unauthenticated");
        check(device.login(password, file), "authenticated");
        let status = device.security();
        assert!(status["pending"].is_null() && status["totp_enabled"] == false);
    }
    println!("Trust, notification, cancellation, delayed TOTP reset and session expiry passed.");
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(
        args.len() == 1 || args.len() == 2 && args[1] == "--recovery",
        "Usage: auth http://127.0.0.1:18080 [--recovery]"
    );
    let server = Http::new(&args[0]).expect("Invalid server");
    assert!(
        server.origin().starts_with("http://"),
        "Use a disposable HTTP loopback server"
    );
    let mut a = Device::new(&server);
    let mut b = Device::new(&server);
    let password = *Uuid::new_v4().as_bytes();
    let password = B64.encode(password);
    let password = password.as_bytes();
    let export = check(
        execute_key(
            &server,
            "",
            json!({"op":"key_generate","instance":a.instance}),
            password,
            &[],
        ),
        "key_file",
    );
    let file = decode(&export["encrypted_file"]);
    let username = format!("key{}", &Uuid::new_v4().simple().to_string()[..18]);
    let finish=a.proof(json!({"op":"key_signup","username":username,"display_name":"Key test","public_key":export["public_key"]}),Some((password,&file)));
    let signup = check(a.call(finish), "authenticated");
    let login = check(b.login(password, &file), "authenticated");
    assert!(signup["me"]["id"] == login["me"]["id"]);
    assert!(a.security()["current"]["id"] != b.security()["current"]["id"]);
    println!("Portable signup and independent device login passed.");
    let setup = check(a.action(json!({"op":"totp_enroll"})), "totp_setup");
    let secret = decode(&setup["secret"]);
    let mut confirm = a.proof(json!({"op":"totp_confirm"}), None);
    let step = counter();
    let used = code(&secret, step);
    confirm["code"] = json!(used);
    check(a.call(confirm), "ok");
    assert!(a.security()["totp_enabled"] == true);
    assert!(
        b.second_factor(password, &file, &used)["error"] == "invalid_code",
        "TOTP replay check failed"
    );
    while counter() <= step {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let fresh = code(&secret, counter());
    let verified = check(b.second_factor(password, &file, &fresh), "authenticated");
    assert!(signup["me"]["id"] == verified["me"]["id"]);
    println!("TOTP enrollment, replay denial and fresh sign-in passed.");
    if args.len() == 2 {
        recovery(&mut a, &mut b, password, &file)
    }
}
