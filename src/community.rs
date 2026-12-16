//! Room snapshots belong only to the current view. Never merge them into the
//! direct inbox or return them as durable state, even on a failed operation.
use crate::{Client, Error, Op, Profile, Reply, wire};
use Error::{InvalidRequest, InvalidResponse};
use serde_json::{Value, json};
use std::collections::HashMap;
use uuid::Uuid;
use wire::{RoomKind, RoomRole, community_request::Action};

const MAX_ROOMS: usize = 64;
const MAX_MEMBERS: usize = 64;
const MAX_POSTS: usize = 64;
const MAX_TITLE: usize = 128;
const MAX_TEXT: usize = 4096;

fn valid_id(id: u64) -> bool {
    (1..=i64::MAX as u64).contains(&id)
}

fn valid_text(value: &str, max: usize) -> bool {
    value.len() <= max && !value.trim().is_empty() && !value.contains('\0')
}

fn action(cmd: &Value, me: &Profile) -> Result<Action, Error> {
    let id = |field: &str| {
        cmd[field]
            .as_u64()
            .filter(|&n| valid_id(n))
            .ok_or(InvalidRequest)
    };
    // The caller owns the intent. A retry after a lost reply must use the same key.
    let key = || {
        Uuid::parse_str(cmd["request_id"].as_str().ok_or(InvalidRequest)?)
            .map(|uuid| uuid.into_bytes().to_vec())
            .map_err(|_| InvalidRequest)
    };
    Ok(match cmd["op"].as_str().ok_or(InvalidRequest)? {
        "room_list" => Action::List(wire::Empty {}),
        "room_create" => {
            let kind = match cmd["kind"].as_str() {
                Some("group") => RoomKind::Group,
                Some("channel") => RoomKind::Channel,
                _ => return Err(InvalidRequest),
            };
            let title = cmd["title"].as_str().ok_or(InvalidRequest)?.trim();
            if !valid_text(title, MAX_TITLE) {
                return Err(InvalidRequest);
            }
            Action::Create(wire::CreateRoom {
                kind: kind.into(),
                title: title.into(),
                request_id: key()?,
            })
        }
        "room_open" => Action::Open(wire::RoomRef {
            room_id: id("room_id")?,
        }),
        "room_set_member" => {
            let role = match cmd["role"].as_str() {
                Some("admin") => RoomRole::Admin,
                Some("member") => RoomRole::Member,
                Some("removed") => RoomRole::Removed,
                _ => return Err(InvalidRequest),
            };
            let target = id("target")?;
            if target == me.id && role != RoomRole::Removed {
                return Err(InvalidRequest);
            }
            Action::SetMember(wire::SetMember {
                room_id: id("room_id")?,
                target: Some(wire::AccountId {
                    instance: me.instance.clone(),
                    id: target,
                }),
                role: role.into(),
            })
        }
        "room_post" => {
            let text = cmd["text"].as_str().ok_or(InvalidRequest)?;
            if !valid_text(text, MAX_TEXT) {
                return Err(InvalidRequest);
            }
            Action::Post(wire::RoomPost {
                room_id: id("room_id")?,
                text: text.into(),
                request_id: key()?,
            })
        }
        "room_delete_post" => Action::DeletePost(wire::DeletePost {
            room_id: id("room_id")?,
            post_id: id("post_id")?,
        }),
        _ => return Err(InvalidRequest),
    })
}

fn role(value: i32) -> Result<&'static str, Error> {
    match RoomRole::try_from(value) {
        Ok(RoomRole::Owner) => Ok("owner"),
        Ok(RoomRole::Admin) => Ok("admin"),
        Ok(RoomRole::Member) => Ok("member"),
        _ => Err(InvalidResponse),
    }
}

fn summary(room: &wire::Room) -> Result<Value, Error> {
    let kind = match room.kind() {
        RoomKind::Group => "group",
        RoomKind::Channel => "channel",
        _ => return Err(InvalidResponse),
    };
    if !valid_id(room.id) || !valid_text(&room.title, MAX_TITLE) || room.title != room.title.trim()
    {
        return Err(InvalidResponse);
    }
    Ok(json!({"id": room.id, "kind": kind, "title": room.title, "role": role(room.role)?}))
}

fn profile(value: Option<wire::Profile>, me: &Profile) -> Result<Profile, Error> {
    let p = Profile::parse(value)?;
    if p.instance != me.instance
        || !(3..=32).contains(&p.username.len())
        || !p.username.as_bytes()[0].is_ascii_alphabetic()
        || !p
            .username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || p.display_name.chars().count() > 64
        || p.display_name.chars().any(char::is_control)
        || p.bio.chars().count() > 256
        || p.bio.chars().any(|c| c.is_control() && c != '\n')
    {
        return Err(InvalidResponse);
    }
    Ok(p)
}

fn decode(action: &Action, result: wire::CommunityResult, me: &Profile) -> Result<Value, Error> {
    let leaving = match action {
        Action::SetMember(change)
            if change.role() == RoomRole::Removed
                && change
                    .target
                    .as_ref()
                    .is_some_and(|target| target.id == me.id) =>
        {
            Some(change.room_id)
        }
        _ => None,
    };
    if matches!(action, Action::List(_)) || leaving.is_some() {
        if result.detail.is_some()
            || result.rooms.len() > MAX_ROOMS
            || result.rooms.iter().any(|room| Some(room.id) == leaving)
            || !result.rooms.is_sorted_by(|a, b| a.id > b.id)
        {
            return Err(InvalidResponse);
        }
        let rooms = result
            .rooms
            .iter()
            .map(summary)
            .collect::<Result<Vec<_>, _>>()?;
        let mut reply = json!({"error":""});
        reply["rooms"] = Value::Array(rooms);
        return Ok(reply);
    }
    let detail = result.detail.ok_or(InvalidResponse)?;
    let room = detail.room.ok_or(InvalidResponse)?;
    if !result.rooms.is_empty()
        || detail.members.len() > MAX_MEMBERS
        || detail.posts.len() > MAX_POSTS
    {
        return Err(InvalidResponse);
    }
    let matches_request = match action {
        Action::Create(c) => {
            room.kind == c.kind && room.title == c.title && room.role() == RoomRole::Owner
        }
        Action::Open(r) => room.id == r.room_id,
        Action::SetMember(s) => room.id == s.room_id,
        Action::Post(p) => room.id == p.room_id,
        Action::DeletePost(d) => {
            room.id == d.room_id && detail.posts.iter().all(|p| p.id != d.post_id)
        }
        Action::List(_) => false,
    };
    if !matches_request {
        return Err(InvalidResponse);
    }
    let summary = summary(&room)?;
    let mut roles = HashMap::with_capacity(detail.members.len());
    let mut owners = 0;
    let mut members = Vec::with_capacity(detail.members.len());
    for member in detail.members {
        let p = profile(member.profile, me)?;
        if roles.insert(p.id, member.role).is_some() {
            return Err(InvalidResponse);
        }
        if member.role == RoomRole::Owner as i32 {
            owners += 1;
        }
        members.push(json!({"profile":p,"role":role(member.role)?}));
    }
    if owners != 1 || roles.get(&me.id) != Some(&room.role) {
        return Err(InvalidResponse);
    }

    if let Action::SetMember(change) = action {
        let target = change.target.as_ref().ok_or(InvalidRequest)?;
        let expected = (change.role() != RoomRole::Removed).then_some(change.role);
        if roles.get(&target.id).copied() != expected {
            return Err(InvalidResponse);
        }
    }

    // Historical authors need not be active members.
    let mut posts = Vec::with_capacity(detail.posts.len());
    let mut last_id = 0;
    for post in detail.posts {
        if !valid_id(post.id)
            || post.id <= last_id
            || post.accepted_at_ms <= 0
            || !valid_text(&post.text, MAX_TEXT)
        {
            return Err(InvalidResponse);
        }
        let author = profile(post.author, me)?;
        last_id = post.id;
        let mut entry =
            json!({"id": post.id, "author": author, "accepted_at_ms": post.accepted_at_ms});
        entry["text"] = Value::String(post.text);
        posts.push(entry);
    }
    // Move the bounded history into the reply. Serializing it through json! would
    // copy all profiles and up to 256 KiB of post text on each refresh.
    let mut reply = json!({"error":"", "detail":{"room":summary}});
    reply["detail"]["members"] = Value::Array(members);
    reply["detail"]["posts"] = Value::Array(posts);
    Ok(reply)
}

impl Client<'_> {
    pub(super) fn community(mut self, cmd: &Value) -> Value {
        let result = self.room_request(cmd);
        if (self.cancelled)() {
            return json!({"error":Error::Unauthenticated});
        }
        result.unwrap_or_else(
            |error| json!({"error":error,"retry_after_seconds":self.output.retry_after_seconds}),
        )
    }

    fn room_request(&mut self, cmd: &Value) -> Result<Value, Error> {
        let action = action(cmd, &self.active()?.me)?;
        let Reply::Community(result) = self.rpc(Op::Community(wire::CommunityRequest {
            action: Some(action.clone()),
        }))?
        else {
            return Err(InvalidResponse);
        };
        decode(&action, result, &self.active()?.me)
    }
}
