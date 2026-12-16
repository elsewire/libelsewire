//! Exercise role checks through Core using independent, authenticated sessions.
use super::{Check, Device, Harness, ensure, execute};
use serde_json::{Value, json};
use uuid::Uuid;

impl Device<'_> {
    fn room(&self, command: &Value, expected: &str) -> Check<Value> {
        let reply = execute(self.env, &self.state, command.clone());
        if reply["error"] != expected {
            eprintln!(
                "{} expected {expected:?}, got {}",
                command["op"], reply["error"]
            );
            return Err("unexpected room result");
        }
        ensure(
            reply.get("state").is_none(),
            "room operation returned durable state",
        )?;
        if !expected.is_empty() {
            ensure(
                reply.get("detail").is_none() && reply.get("rooms").is_none(),
                "room data disclosed on error",
            )?;
        }
        Ok(reply)
    }
}

fn post(room: u64) -> Value {
    json!({"op":"room_post","room_id":room,"text":format!("Book {}",Uuid::new_v4()),
           "request_id":Uuid::new_v4().to_string()})
}

fn send(device: &Device<'_>, command: &Value) -> Check<u64> {
    let reply = device.room(command, "")?;
    let posts = reply["detail"]["posts"].as_array().ok_or("missing posts")?;
    let last = posts.last().ok_or("post not visible")?;
    ensure(
        last["author"]["id"] == device.id && last["text"] == command["text"],
        "wrong author or post text",
    )?;
    last["id"].as_u64().ok_or("missing post ID")
}

pub(super) fn run(env: &Harness) -> Check<()> {
    let mut owner = Device::register(env, "owner")?;
    let mut admin = Device::register(env, "admin")?;
    let mut member = Device::register(env, "member")?;
    let mut other = member.second_session()?;
    let list = json!({"op":"room_list"});
    let mut previous_post = None;
    for kind in ["group", "channel"] {
        let mut create = json!({"op":"room_create","kind":kind,"title":"Book club",
                               "request_id":Uuid::new_v4().to_string()});
        let first = owner.room(&create, "")?;
        let room = first["detail"]["room"]["id"]
            .as_u64()
            .ok_or("missing room ID")?;
        ensure(
            owner.room(&create, "")? == first,
            "create replay changed room",
        )?;
        create["title"] = json!("Another title");
        owner.room(&create, "conflict")?;
        let open = json!({"op":"room_open","room_id":room});
        let set = |target, role: &str| json!({"op":"room_set_member","room_id":room,"target":target,"role":role});
        let delete = |id| json!({"op":"room_delete_post","room_id":room,"post_id":id});
        if let Some(id) = previous_post {
            owner.room(&delete(id), "not_found")?;
        }

        let mut announcement = post(room);
        let welcome = send(&owner, &announcement)?;
        ensure(
            send(&owner, &announcement)? == welcome,
            "post replay changed ID",
        )?;
        announcement["text"] = json!("Changed");
        owner.room(&announcement, "conflict")?;
        previous_post = Some(welcome);
        member.room(&open, "not_found")?;
        member.room(&delete(welcome), "not_found")?;
        owner.room(&set(admin.id, "member"), "")?;
        owner.room(&set(admin.id, "admin"), "")?;
        admin.room(&set(member.id, "member"), "forbidden")?;
        owner.room(&set(member.id, "member"), "")?;
        admin.room(&set(owner.id, "removed"), "forbidden")?;
        admin.room(&set(member.id, "admin"), "forbidden")?;
        member.room(&set(admin.id, "removed"), "forbidden")?;
        for reader in [&member, &other] {
            let view = reader.room(&open, "")?;
            ensure(
                view["detail"]["room"]["role"] == "member"
                    && view["detail"]["posts"][0]["id"] == welcome
                    && reader.room(&list, "")?["rooms"][0]["id"] == room,
                "missing recent history or wrong membership",
            )?;
            reader.room(&delete(welcome), "forbidden")?;
        }
        admin.room(&delete(welcome), "forbidden")?;
        let mut own = post(room);
        let published = send(&admin, &own)?;
        admin.room(&delete(published), "")?;
        ensure(
            admin.room(&own, "")?["detail"]["posts"]
                .as_array()
                .is_some_and(|p| p.len() == 1),
            "replay restored deleted text",
        )?;
        own = post(room);
        let moderated = send(&admin, &own)?;
        owner.room(&delete(moderated), "")?;

        let reply = post(room);
        if kind == "channel" {
            member.room(&reply, "forbidden")?;
            owner.room(&set(member.id, "admin"), "")?;
        }
        let personal = send(&member, &post(room))?;
        let objectionable = send(&member, &reply)?;
        if kind == "channel" {
            admin.room(&delete(objectionable), "forbidden")?;
            owner.room(&set(member.id, "member"), "")?;
            other.room(&post(room), "forbidden")?;
        }
        member.room(&delete(personal), "")?;
        admin.room(&delete(objectionable), "")?;
        admin.room(&set(member.id, "removed"), "")?;
        for removed in [&member, &other] {
            ensure(
                removed.room(&list, "")?["rooms"] == json!([]),
                "removed room still listed",
            )?;
            removed.room(&open, "not_found")?;
            removed.room(&reply, "not_found")?;
            removed.room(&post(room), "not_found")?;
            removed.room(&delete(welcome), "not_found")?;
            removed.room(&set(admin.id, "removed"), "not_found")?;
        }
        owner.room(&set(owner.id, "removed"), "forbidden")?;
        let remaining = admin.room(&set(admin.id, "removed"), "")?;
        ensure(remaining["rooms"] == json!([]), "left room still listed")?;
        admin.room(&open, "not_found")?;
        admin.room(&own, "not_found")?;
        owner.room(&set(admin.id, "member"), "")?;
        owner.room(&set(admin.id, "admin"), "")?;
        owner.room(&set(admin.id, "removed"), "")?;
        admin.room(&open, "not_found")?;
        println!("{kind} replay, posting, moderation and two-session removal passed.");
    }
    for device in [&mut owner, &mut admin, &mut member, &mut other] {
        device.verify(&[], false)?;
        device.run(json!({"op":"logout"}))?;
    }
    Ok(())
}
