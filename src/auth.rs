//! One pending ceremony per serial account worker. Only terminal sessions and
//! validated security polls produce snapshots.
use crate::{Client, Error, Op, Reply, keyfile, wire};
use Purpose::*;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ring::{
    digest,
    signature::{self, KeyPair},
};
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
use wire::{AuthPurpose as Purpose, ResetTarget, auth_request::Action, auth_result::Step};

const INVALID: Error = Error::InvalidRequest;
const BAD_REPLY: Error = Error::InvalidResponse;
const MAX_JSON: usize = 65536;

thread_local! {
    static PENDING: RefCell<Option<Pending>> = const { RefCell::new(None) };
}

struct Pending {
    handle: String,
    origin: String,
    instance: String,
    session: Option<(u64, Vec<u8>)>,
    expiry: i64,
    proof: Proof,
}

enum Proof {
    Device {
        purpose: Purpose,
        reset: ResetTarget,
        device: Vec<u8>,
        transcript: Vec<u8>,
        account_signature: Vec<u8>,
        nonce: Vec<u8>,
    },
    Totp(Vec<u8>),
}

pub fn now_ms() -> Result<i64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Internal)?
        .as_millis()
        .try_into()
        .map_err(|_| Error::Internal)
}

fn purpose(op: &str) -> Option<Purpose> {
    Purpose::from_str_name(&op.to_ascii_uppercase())
        .filter(|p| *p != Unspecified && op == p.as_str_name().to_ascii_lowercase())
}

pub fn handles(cmd: &Value) -> bool {
    let op = cmd["op"].as_str().unwrap_or_default();
    matches!(
        op,
        "auth_continue"
            | "auth_cancel"
            | "verify_totp"
            | "security"
            | "capabilities"
            | "key_generate"
    ) || purpose(op).is_some()
}

pub fn invalidate(origin: &str, op: &str) {
    PENDING.with_borrow_mut(|pending| {
        if matches!(
            op,
            "signup" | "code" | "login" | "logout" | "expire" | "auth_cancel" | "key_generate"
        ) || purpose(op).is_some()
            || pending.as_ref().is_some_and(|p| p.origin != origin)
        {
            *pending = None;
        }
    })
}

fn primary(p: Purpose) -> bool {
    matches!(p, KeySignup | KeyLogin | PasswordLogin | PasskeyLogin)
}

fn required<'a>(cmd: &'a Value, field: &str) -> Result<&'a str, Error> {
    cmd[field]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= MAX_JSON)
        .ok_or(INVALID)
}

fn bytes(cmd: &Value, field: &str, len: usize) -> Result<Vec<u8>, Error> {
    let decoded = B64.decode(required(cmd, field)?).map_err(|_| INVALID)?;
    if decoded.len() != len {
        return Err(INVALID);
    }
    Ok(decoded)
}

fn validate_rp(options: &str, p: Purpose, rp: &str) -> Result<(), Error> {
    if !matches!(p, PasskeyLogin | PasskeyEnroll) {
        return options.is_empty().then_some(()).ok_or(BAD_REPLY);
    }
    if options.len() > MAX_JSON || rp.is_empty() {
        return Err(BAD_REPLY);
    }
    let json: Value = serde_json::from_str(options).map_err(|_| BAD_REPLY)?;
    let id = if p == PasskeyLogin {
        &json["rpId"]
    } else {
        &json["rp"]["id"]
    };
    if id != rp || required(&json, "challenge").is_err() {
        return Err(BAD_REPLY);
    }
    Ok(())
}

impl Client<'_> {
    pub fn authenticate(mut self, cmd: &Value, key: Option<(&[u8], &[u8])>) -> Value {
        let result = self.auth_step(cmd, key);
        if (self.cancelled)() {
            PENDING.set(None);
            return json!({"error":Error::Unauthenticated});
        }
        match result {
            Err(error) => {
                json!({"error":error,"retry_after_seconds":self.output.retry_after_seconds})
            }
            Ok(mut value) => {
                let mut out =
                    if matches!(value["step"].as_str(), Some("authenticated" | "security")) {
                        self.finish(Ok(()))
                    } else {
                        json!({"error":""})
                    };
                out.as_object_mut()
                    .unwrap()
                    .append(value.as_object_mut().unwrap());
                out
            }
        }
    }

    fn auth_step(&mut self, cmd: &Value, key: Option<(&[u8], &[u8])>) -> Result<Value, Error> {
        let op = required(cmd, "op")?;
        if op == "auth_cancel" {
            return Ok(json!({"step":"ok"}));
        }
        if (self.cancelled)() {
            return Err(Error::Unauthenticated);
        }
        if key.is_some()
            && !matches!(
                op,
                "key_generate" | "key_signup" | "key_login" | "recovery_finish"
            )
        {
            return Err(INVALID);
        }
        match op {
            "capabilities" => {
                let caps = self.capabilities()?;
                Ok(
                    json!({"step":"capabilities","origin":caps.origin,"instance":caps.instance,"rp_id":caps.rp_id}),
                )
            }
            "security" => self.security(),
            "auth_continue" | "verify_totp" => self.resume(cmd, op),
            "key_generate" => {
                let (password, []) = key.ok_or(INVALID)? else {
                    return Err(INVALID);
                };
                let (file, public) = keyfile::generate(
                    password,
                    self.transport.origin(),
                    required(cmd, "instance")?,
                )?;
                Ok(
                    json!({"step":"key_file","encrypted_file":B64.encode(file),"public_key":B64.encode(public)}),
                )
            }
            _ => self.begin(cmd, purpose(op).ok_or(INVALID)?, key),
        }
    }

    pub(super) fn action(&mut self, action: Action, public: bool) -> Result<Reply, Error> {
        let result = self.exchange(
            Op::Auth(wire::AuthRequest {
                action: Some(action),
            }),
            public,
        )?;
        if (self.cancelled)() {
            return Err(Error::Unauthenticated);
        }
        Ok(result)
    }

    fn capabilities(&mut self) -> Result<wire::AuthCapabilities, Error> {
        let Reply::Auth(wire::AuthResult {
            step: Some(Step::Capabilities(caps)),
        }) = self.action(Action::Capabilities(wire::Empty {}), true)?
        else {
            return Err(BAD_REPLY);
        };
        if caps.origin != self.transport.origin()
            || caps.instance.is_empty()
            || self
                .account
                .as_ref()
                .is_some_and(|a| a.me.instance != caps.instance)
        {
            return Err(Error::InvalidServer);
        }
        if !caps.rp_id.is_empty() {
            let url = url::Url::parse(&caps.origin).map_err(|_| BAD_REPLY)?;
            if url.scheme() != "https" || url.domain() != Some(&caps.rp_id) {
                return Err(BAD_REPLY);
            }
        }
        Ok(caps)
    }

    fn scope(&self) -> Option<(u64, Vec<u8>)> {
        self.account.as_ref().map(|a| {
            (
                a.me.id,
                digest::digest(&digest::SHA256, &a.token).as_ref().to_vec(),
            )
        })
    }

    fn suspend(
        &self,
        instance: String,
        expiry: i64,
        proof: Proof,
        mut output: Value,
    ) -> Result<Value, Error> {
        if expiry <= now_ms()? {
            return Err(BAD_REPLY);
        }
        let handle = Uuid::new_v4().to_string();
        output["handle"] = json!(handle);
        output["expires_at_ms"] = json!(expiry);
        PENDING.set(Some(Pending {
            handle,
            origin: self.transport.origin().into(),
            instance,
            session: self.scope(),
            expiry,
            proof,
        }));
        Ok(output)
    }

    fn begin(
        &mut self,
        cmd: &Value,
        p: Purpose,
        key: Option<(&[u8], &[u8])>,
    ) -> Result<Value, Error> {
        let instance = required(cmd, "instance")?;
        let mut begin = wire::AuthBegin {
            purpose: p as i32,
            request_id: Uuid::new_v4().as_bytes().to_vec(),
            device_key: bytes(cmd, "device_key", 65)?,
            ..Default::default()
        };
        if begin.device_key[0] != 4 {
            return Err(INVALID);
        }
        if p == KeySignup {
            begin.username = required(cmd, "username")?.into();
            begin.display_name = required(cmd, "display_name")?.into();
        }
        if p == PasswordLogin {
            begin.email = required(cmd, "email")?.into()
        }
        if matches!(p, DeviceRevoke | RecoveryCancel | RecoveryFinish) {
            begin.target_id = bytes(cmd, "target_id", 16)?;
        }
        let reset = if matches!(p, RecoveryStart | RecoveryCancel | RecoveryFinish) {
            ResetTarget::from_str_name(&required(cmd, "reset")?.to_ascii_uppercase())
                .filter(|r| *r != ResetTarget::Unspecified)
                .ok_or(INVALID)?
        } else {
            ResetTarget::Unspecified
        };
        begin.reset = reset as i32;
        let signer = if matches!(p, KeySignup | KeyLogin)
            || p == RecoveryFinish && reset == ResetTarget::Key
        {
            let (password, file) = key.ok_or(INVALID)?;
            let signer = keyfile::unlock(password, file, self.transport.origin(), instance)?;
            begin.account_key = signer.public_key().as_ref().to_vec();
            if p != KeyLogin && begin.account_key != bytes(cmd, "public_key", 32)? {
                return Err(Error::InvalidCredentials);
            }
            Some(signer)
        } else {
            if key.is_some() {
                return Err(INVALID);
            }
            None
        };
        let caps = self.capabilities()?;
        if caps.instance != instance {
            return Err(Error::InvalidServer);
        }
        if matches!(p, PasskeyEnroll | PasskeyLogin) && caps.rp_id.is_empty() {
            return Err(Error::Unavailable);
        }
        let Reply::Auth(wire::AuthResult {
            step: Some(Step::Challenge(challenge)),
        }) = self.action(Action::Begin(begin.clone()), primary(p))?
        else {
            return Err(BAD_REPLY);
        };
        if challenge.nonce.len() != 32 || challenge.expires_at_ms <= now_ms()? {
            return Err(BAD_REPLY);
        }
        validate_rp(&challenge.options_json, p, &caps.rp_id)?;
        let transcript = wire::auth_transcript(instance, &caps.origin, &begin, &challenge);
        let account_signature = signer
            .map(|s| s.sign(&transcript).as_ref().to_vec())
            .unwrap_or_default();
        let reply = json!({"step":"device_proof","transcript":B64.encode(&transcript),
            "options_json":challenge.options_json,"request_id":B64.encode(begin.request_id)});
        self.suspend(
            caps.instance,
            challenge.expires_at_ms,
            Proof::Device {
                purpose: p,
                reset,
                device: begin.device_key,
                transcript,
                account_signature,
                nonce: challenge.nonce,
            },
            reply,
        )
    }

    fn resume(&mut self, cmd: &Value, op: &str) -> Result<Value, Error> {
        let pending = PENDING.take().ok_or(INVALID)?;
        if required(cmd, "handle")? != pending.handle
            || pending.session != self.scope()
            || pending.expiry <= now_ms()?
            || self
                .account
                .as_ref()
                .is_some_and(|a| a.me.instance != pending.instance)
        {
            return Err(INVALID);
        }
        let instance = pending.instance;
        let (p, reply) = match pending.proof {
            Proof::Totp(ticket) if op == "verify_totp" => {
                let verify = wire::VerifyTotp {
                    ticket,
                    code: required(cmd, "code")?.into(),
                };
                (None, self.action(Action::VerifyTotp(verify), true)?)
            }
            Proof::Device {
                purpose: p,
                reset,
                device,
                transcript,
                account_signature,
                nonce,
            } if op == "auth_continue" => {
                let device_signature = B64
                    .decode(required(cmd, "device_signature")?)
                    .map_err(|_| INVALID)?;
                signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, device)
                    .verify(&transcript, &device_signature)
                    .map_err(|_| INVALID)?;
                let mut finish = wire::AuthFinish {
                    nonce,
                    device_signature,
                    account_signature,
                    ..Default::default()
                };
                if p == PasswordLogin || p == RecoveryFinish && reset == ResetTarget::Password {
                    finish.password = required(cmd, "password")?.into();
                }
                if p == TotpConfirm {
                    finish.code = required(cmd, "code")?.into()
                }
                if matches!(p, PasskeyEnroll | PasskeyLogin) {
                    finish.credential_json = required(cmd, "credential_json")?.into();
                }
                (Some(p), self.action(Action::Finish(finish), primary(p))?)
            }
            _ => return Err(INVALID),
        };
        match reply {
            Reply::Session(session) if p.is_none_or(primary) => {
                self.install_session(session, Some(&instance))?;
                Ok(json!({"step":"authenticated"}))
            }
            Reply::Auth(wire::AuthResult {
                step: Some(Step::TotpRequired(t)),
            }) if matches!(p, Some(KeyLogin | PasskeyLogin | PasswordLogin))
                && t.ticket.len() == 32 =>
            {
                self.suspend(
                    instance,
                    t.expires_at_ms,
                    Proof::Totp(t.ticket),
                    json!({"step":"totp_required"}),
                )
            }
            Reply::Auth(wire::AuthResult {
                step: Some(Step::TotpSetup(t)),
            }) if p == Some(TotpEnroll) && t.secret.len() == 20 && t.expires_at_ms > now_ms()? => {
                Ok(
                    json!({"step":"totp_setup","secret":B64.encode(t.secret),"expires_at_ms":t.expires_at_ms}),
                )
            }
            Reply::Ok(_) if p.is_some_and(|p| !primary(p) && p != TotpEnroll) => {
                Ok(json!({"step":"ok"}))
            }
            _ => Err(BAD_REPLY),
        }
    }
}
