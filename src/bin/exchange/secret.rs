//! Exercise the real gateway with separate logins, including direct wire reads.
use super::*;
use wire::secret_request::Action;

fn mailbox(device: &Device<'_>) -> Check<Vec<u8>> {
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    hash.update(b"elsewire/secret-mailbox/v1\0");
    hash.update(&device.token()?);
    Ok(hash.finish().as_ref().to_vec())
}

fn inbox(device: &Device<'_>, claimed: Vec<u8>) -> Check<Vec<wire::SecretEnvelope>> {
    let request = wire::Request {
        version: 1,
        token: device.token()?,
        op: Some(Op::Secret(wire::SecretRequest {
            actor_mailbox: claimed,
            action: Some(Action::Poll(wire::SecretPoll { after: 0 })),
        })),
    };
    let result = device
        .env
        .exchange(&request)
        .map_err(|_| "mailbox check failed")?;
    match result.result {
        Some(Reply::Secret(page)) if !page.more => Ok(page.envelopes),
        _ => Err("unexpected mailbox response"),
    }
}

pub(super) fn pair(device: &mut Device<'_>, peer: &Device<'_>, card: &Value) -> Check<()> {
    device.run(json!({"op":"lookup","username":peer.username}))?;
    let result = device.run(json!({"op":"secret_pair","peer":peer.id,"card":card}))?;
    ensure(
        result["secret"]["peers"] == json!([peer.id]),
        "wrong device pin",
    )
}

fn exchange(sender: &mut Device<'_>, receiver: &mut Device<'_>) -> Check<()> {
    let marker = format!("Private {} 🐾", Uuid::new_v4());
    let queued = sender.run(json!({"op":"secret_queue","peer":receiver.id,"text":marker}))?;
    let retry = json!({"op":"secret_retry","request_id":queued["request_id"]});
    let committed = sender.state.clone();
    sender.run(retry.clone())?;
    // Restart from the last durable state to simulate losing the acknowledgement.
    sender.state = committed;
    sender.run(retry)?;
    let envelopes = inbox(receiver, vec![])?;
    ensure(envelopes.len() == 1, "retry duplicated an envelope")?;
    let bytes = &envelopes[0].ciphertext;
    ensure(
        bytes.len() > marker.len() && !bytes.windows(marker.len()).any(|w| w == marker.as_bytes()),
        "plaintext on relay",
    )?;
    let response = receiver.run(json!({"op":"secret_poll"}))?;
    let rows = response["secret"]["messages"]
        .as_array()
        .ok_or("no local history")?;
    ensure(
        rows.iter()
            .filter(|row| {
                row["text"] == marker && row["peer"] == sender.id && row["outgoing"] == false
            })
            .count()
            == 1,
        "private text did not round-trip",
    )?;
    ensure(
        response["messages"] == json!([]),
        "private text entered cloud history",
    )?;
    Ok(())
}

pub(super) fn run(env: &Harness) -> Check<()> {
    let mut first = Device::register(env, "scalice")?;
    let mut second = Device::register(env, "scbob")?;
    let mut other = second.second_session()?;
    let a = first.run(json!({"op":"secret_init"}))?["secret"]["card"].clone();
    let b = second.run(json!({"op":"secret_init"}))?["secret"]["card"].clone();
    let c = other.run(json!({"op":"secret_init"}))?["secret"]["card"].clone();
    ensure(b != c, "second login shared a card")?;
    pair(&mut first, &second, &b)?;
    pair(&mut second, &first, &a)?;
    pair(&mut other, &first, &a)?;
    let rejected = execute(
        env,
        &first.state,
        json!({"op":"secret_pair","peer":second.id,"card":c}),
    );
    ensure(
        rejected["error"] == "conflict",
        "another device replaced a pin",
    )?;
    exchange(&mut first, &mut second)?;
    exchange(&mut second, &mut first)?;
    ensure(
        inbox(&other, vec![])?.is_empty() && inbox(&other, mailbox(&second)?)?.is_empty(),
        "second login read another mailbox",
    )?;
    let idle = execute(env, &other.state, json!({"op":"secret_poll"}));
    ensure(
        idle["unchanged"] == true && idle.get("state").is_none(),
        "unexpected third-device history",
    )?;
    first.verify(&[], false)?;
    second.verify(&[], false)?;
    other.verify(&[], false)?;
    let normal = first.send(&second)?;
    other.verify(&[&normal], false)?;
    let local = other.run(json!({"op":"view"}))?;
    ensure(
        local["secret"]["messages"] == json!([]),
        "third device obtained local history",
    )?;
    println!(
        "Secret Chats passed in both directions. Retried envelopes were unique. Another login saw cloud text only."
    );
    Ok(())
}
