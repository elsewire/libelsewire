use crate::{Client, Error, Reply, wire};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wire::{auth_request::Action, auth_result::Step};

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Log {
    pub device: Vec<u8>,
    pub cursor: u64,
    pub events: Vec<Value>,
}

const BAD: Error = Error::InvalidResponse;

pub fn validate_device(d: &wire::Device) -> Result<Value, Error> {
    if d.id.len() != 16 || d.trusted_at_ms <= 0 {
        return Err(BAD);
    }
    Ok(json!({"id":B64.encode(&d.id),"trusted_at_ms":d.trusted_at_ms}))
}

fn reset(value: i32) -> Result<String, Error> {
    if value == 0 {
        return Ok(String::new());
    }
    wire::ResetTarget::try_from(value)
        .map(|r| r.as_str_name().to_ascii_lowercase())
        .map_err(|_| BAD)
}

fn recovery(r: wire::Recovery) -> Result<Value, Error> {
    if r.request_id.len() != 16
        || r.device_id.len() != 16
        || r.reset == 0
        || r.ready_at_ms <= 0
        || r.expires_at_ms <= r.ready_at_ms
    {
        return Err(BAD);
    }
    Ok(
        json!({"request_id":B64.encode(r.request_id),"device_id":B64.encode(r.device_id),
        "reset":reset(r.reset)?,"ready_at_ms":r.ready_at_ms,"expires_at_ms":r.expires_at_ms}),
    )
}

impl Client<'_> {
    pub fn security(&mut self) -> Result<Value, Error> {
        let after = self.active()?.security.cursor;
        let Reply::Auth(wire::AuthResult {
            step: Some(Step::Security(state)),
        }) = self.action(Action::Security(wire::SecurityPoll { after }), false)?
        else {
            return Err(BAD);
        };
        let log = &mut self.active()?.security;
        if state.now_ms <= 0
            || state.events.is_empty() && state.more
            || state
                .current
                .as_ref()
                .map(|d| d.id.as_slice())
                .unwrap_or_default()
                != log.device
        {
            return Err(BAD);
        }
        let current = state.current.as_ref().map(validate_device).transpose()?;
        let devices = state
            .devices
            .iter()
            .map(validate_device)
            .collect::<Result<Vec<_>, _>>()?;
        let pending = state.pending.map(recovery).transpose()?;
        for e in state.events {
            if e.cursor <= log.cursor
                || e.cursor > i64::MAX as u64
                || e.created_at_ms <= 0
                || e.device_id.len() != 16
                || e.request_id.len() != 16
                || e.kind.is_empty()
                || e.kind.len() > 64
            {
                return Err(BAD);
            }
            log.events.push(json!({"cursor":e.cursor,"kind":e.kind,"request_id":B64.encode(e.request_id),
                "device_id":B64.encode(e.device_id),"created_at_ms":e.created_at_ms,"reset":reset(e.reset)?}));
            log.cursor = e.cursor;
        }
        // Return a bounded history for notices even if the app stops between
        // committing the snapshot and presenting the security screen.
        log.events.drain(..log.events.len().saturating_sub(64));
        Ok(
            json!({"step":"security","security":{"now_ms":state.now_ms,"current":current,
            "devices":devices,"pending":pending,"totp_enabled":state.totp_enabled,
            "passkey_count":state.passkey_count,"events":log.events,"more":state.more,
            "key_account":state.key_account}}),
        )
    }
}
