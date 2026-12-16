use super::*;
use wire::{RoomKind, RoomRole, community_request::Action};

const KEY: &str = "527bfabe-a8ee-4ed0-bcc4-6fb933047148";

fn room(id: u64) -> wire::Room {
    wire::Room {
        id,
        kind: RoomKind::Group.into(),
        title: "Books".into(),
        role: RoomRole::Owner.into(),
    }
}

fn member(id: u64, role: RoomRole) -> wire::RoomMember {
    wire::RoomMember {
        profile: Some(profile(id)),
        role: role.into(),
    }
}

fn detail() -> wire::RoomDetail {
    wire::RoomDetail {
        room: Some(room(7)),
        members: vec![member(1, RoomRole::Owner), member(2, RoomRole::Member)],
        posts: vec![wire::Post {
            id: 8,
            author: Some(profile(3)), // Former member.
            text: "Hello".into(),
            accepted_at_ms: 1700000000000,
        }],
    }
}

fn response(detail: wire::RoomDetail) -> Reply {
    Reply::Community(wire::CommunityResult {
        rooms: vec![],
        detail: Some(detail),
    })
}

fn check_error(f: &Fixture, cmd: Value, error: &str) {
    assert_eq!(
        execute(f, &f.state, cmd),
        json!({"error":error,"retry_after_seconds":0})
    );
}

#[test]
fn room_views_do_not_replace_the_direct_outbox() {
    let mut f = Fixture::default();
    let open = json!({"op":"room_open","room_id":7});
    check_error(&f, open.clone(), "unauthenticated");
    assert!(f.requests.borrow().is_empty());
    f.login(1);
    f.respond(Reply::Profile(profile(2)));
    f.call(json!({"op":"lookup","username":"user2"}), "");
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), b"pending").unwrap();
    let queued = f.call(stage(file.path()), "");
    let snapshot: Value = serde_json::from_str(&f.state).unwrap();
    assert_eq!(snapshot["version"], 2);
    assert_eq!(
        snapshot["messages"][0]["attachment_path"],
        json!(file.path())
    );

    let mut channel = room(9);
    channel.kind = RoomKind::Channel.into();
    channel.role = RoomRole::Admin.into();
    f.respond(Reply::Community(wire::CommunityResult {
        rooms: vec![channel, room(7)],
        detail: None,
    }));
    assert_eq!(
        execute(&f, &f.state, json!({"op":"room_list"})),
        json!({"error":"","rooms":[
            {"id":9,"kind":"channel","role":"admin","title":"Books"},
            {"id":7,"kind":"group","role":"owner","title":"Books"}
        ]})
    );
    f.respond(response(detail()));
    let output = execute(&f, &f.state, open.clone());
    assert_eq!(output["error"], "");
    assert!(output.get("state").is_none());
    assert_eq!(output["detail"]["members"][1]["role"], "member");
    assert_eq!(
        output["detail"]["posts"][0]["author"],
        json!({
            "id":3,"instance":"example.test","username":"user3","display_name":"Name 3","bio":""
        })
    );
    for code in ["forbidden", "not_found", "unauthenticated", "rate_limited"] {
        f.respond(Reply::Error(wire::Failure {
            code: code.into(),
            retry_after_seconds: 12,
        }));
        assert_eq!(
            execute(&f, &f.state, open.clone()),
            json!({"error":code,"retry_after_seconds":12})
        );
    }
    assert_eq!(f.call(json!({"op":"view"}), "")["state"], queued["state"]);
    f.call(json!({"op":"expire"}), "");
    check_error(&f, open, "unauthenticated");
}

#[test]
fn retries_preserve_keys_and_membership_uses_session_instance() {
    let mut f = Fixture::default();
    f.login(1);
    let bytes = Uuid::parse_str(KEY).unwrap().into_bytes().to_vec();
    for (cmd, action) in [
        (
            json!({"op":"room_create","kind":"group","title":" Books ","request_id":KEY}),
            Action::Create(wire::CreateRoom {
                kind: RoomKind::Group.into(),
                title: "Books".into(),
                request_id: bytes.clone(),
            }),
        ),
        (
            json!({"op":"room_post","room_id":7,"text":"Hello","request_id":KEY}),
            Action::Post(wire::RoomPost {
                room_id: 7,
                text: "Hello".into(),
                request_id: bytes,
            }),
        ),
        (
            json!({"op":"room_set_member","room_id":7,"target":2,"role":"member","instance":"wrong.test"}),
            Action::SetMember(wire::SetMember {
                room_id: 7,
                target: Some(id(2)),
                role: RoomRole::Member.into(),
            }),
        ),
        (
            json!({"op":"room_delete_post","room_id":7,"post_id":6}),
            Action::DeletePost(wire::DeletePost {
                room_id: 7,
                post_id: 6,
            }),
        ),
    ] {
        f.pending.borrow_mut().push_back(Err(Error::Network));
        check_error(&f, cmd.clone(), "network");
        f.respond(response(detail()));
        assert_eq!(execute(&f, &f.state, cmd)["error"], "");
        let requests = f.requests.borrow();
        let latest = requests.last().unwrap();
        assert_eq!(latest, &requests[requests.len() - 2]);
        assert_eq!(latest.token, vec![7; 32]);
        assert_eq!(
            latest.op,
            Some(Op::Community(wire::CommunityRequest {
                action: Some(action)
            }))
        );
    }
}

#[test]
fn invalid_actions_do_not_reach_transport() {
    let mut f = Fixture::default();
    f.login(1);
    for cmd in [
        json!({"op":"room_open","room_id":0}),
        json!({"op":"room_set_member","room_id":7,"target":1,"role":"admin"}),
        json!({"op":"room_set_member","room_id":7,"target":2,"role":"owner"}),
        json!({"op":"room_set_member","room_id":7,"target":u64::MAX,"role":"removed"}),
        json!({"op":"room_delete_post","room_id":7,"post_id":-1}),
        json!({"op":"room_create","kind":"other","title":"Books","request_id":KEY}),
        json!({"op":"room_create","kind":"group","title":" ","request_id":KEY}),
        json!({"op":"room_create","kind":"group","title":"é".repeat(65),"request_id":KEY}),
        json!({"op":"room_post","room_id":7,"text":"x","request_id":"bad"}),
        json!({"op":"room_post","room_id":7,"text":"a\0b","request_id":KEY}),
        json!({"op":"room_post","room_id":7,"text":"é".repeat(2049),"request_id":KEY}),
    ] {
        check_error(&f, cmd, "invalid_request");
    }
}

#[test]
fn malformed_lists_and_details_are_rejected_as_a_whole() {
    let mut f = Fixture::default();
    f.login(1);
    let open = json!({"op":"room_open","room_id":7});
    let list = json!({"op":"room_list"});
    for rooms in [
        vec![room(0)],
        vec![room(u64::MAX)],
        vec![room(1), room(2)],
        vec![room(2), room(2)],
        (1..=65).rev().map(room).collect(),
        vec![wire::Room {
            kind: 42,
            ..room(1)
        }],
        vec![wire::Room {
            role: RoomRole::Removed.into(),
            ..room(1)
        }],
        vec![wire::Room {
            title: "x".repeat(129),
            ..room(1)
        }],
    ] {
        f.respond(Reply::Community(wire::CommunityResult {
            rooms,
            detail: None,
        }));
        check_error(&f, list.clone(), "invalid_response");
    }
    f.respond(response(detail()));
    check_error(&f, list, "invalid_response");
    for reply in [
        Reply::Ok(wire::Empty {}),
        Reply::Community(Default::default()),
        Reply::Community(wire::CommunityResult {
            rooms: vec![room(7)],
            detail: Some(detail()),
        }),
    ] {
        f.respond(reply);
        check_error(&f, open.clone(), "invalid_response");
    }

    let invalid: &[fn(&mut wire::RoomDetail)] = &[
        |d| d.room = None,
        |d| d.room = Some(room(8)),
        |d| d.room.as_mut().unwrap().role = RoomRole::Member.into(),
        |d| d.members[0] = member(4, RoomRole::Owner),
        |d| d.members[1] = member(2, RoomRole::Owner),
        |d| d.members[1] = member(1, RoomRole::Member),
        |d| d.members[1].role = 99,
        |d| d.members[1].profile = None,
        |d| d.members[1].profile = Some(profile(0)),
        |d| {
            d.members[1]
                .profile
                .as_mut()
                .unwrap()
                .account
                .as_mut()
                .unwrap()
                .instance = "other.test".into()
        },
        |d| {
            d.members
                .extend((3..=65).map(|id| member(id, RoomRole::Member)))
        },
        |d| d.posts[0].author = None,
        |d| {
            d.posts[0]
                .author
                .as_mut()
                .unwrap()
                .account
                .as_mut()
                .unwrap()
                .instance = "other.test".into()
        },
        |d| d.posts[0].accepted_at_ms = 0,
        |d| d.posts[0].text = " ".into(),
        |d| d.posts[0].text = "a".repeat(4097),
        |d| d.posts[0].id = u64::MAX,
        |d| d.posts.push(d.posts[0].clone()),
        |d| {
            d.posts.push(wire::Post {
                id: 6,
                ..d.posts[0].clone()
            })
        },
        |d| {
            d.posts = (1..=65)
                .map(|id| wire::Post {
                    id,
                    ..d.posts[0].clone()
                })
                .collect()
        },
    ];
    for mutate in invalid {
        let mut d = detail();
        mutate(&mut d);
        f.respond(response(d));
        check_error(&f, open.clone(), "invalid_response");
    }
}

#[test]
fn full_snapshot_accepts_utf8_boundaries_and_checks_mutation_results() {
    let mut f = Fixture::default();
    f.login(1);
    let mut d = detail();
    let title = "é".repeat(64);
    let text = "é".repeat(2048);
    d.room.as_mut().unwrap().title = title.clone();
    d.members
        .extend((3..=64).map(|id| member(id, RoomRole::Member)));
    d.posts = (1..=64)
        .map(|id| wire::Post {
            id,
            text: text.clone(),
            author: Some(profile(1)),
            ..d.posts[0].clone()
        })
        .collect();
    f.respond(response(d));
    let post = json!({"op":"room_post","room_id":7,"text":text,"request_id":KEY});
    let reply = execute(&f, &f.state, post);
    assert_eq!(reply["error"], "");
    assert_eq!(reply["detail"]["members"][63]["profile"]["id"], 64);
    assert_eq!(reply["detail"]["posts"][63]["text"], text);
    assert_eq!(reply["detail"]["room"]["title"], title);

    for command in [
        json!({"op":"room_create","kind":"group","title":"Other","request_id":KEY}),
        json!({"op":"room_set_member","room_id":7,"target":2,"role":"removed"}),
        json!({"op":"room_set_member","room_id":7,"target":2,"role":"admin"}),
        json!({"op":"room_delete_post","room_id":7,"post_id":8}),
    ] {
        f.respond(response(detail()));
        check_error(&f, command, "invalid_response");
    }
}

#[test]
fn leaving_returns_only_remaining_rooms() {
    let mut f = Fixture::default();
    f.login(1);
    let leave = json!({"op":"room_set_member","room_id":7,"target":1,"role":"removed"});
    f.respond(response(detail()));
    check_error(&f, leave.clone(), "invalid_response");
    f.respond(Reply::Community(wire::CommunityResult {
        rooms: vec![room(7)],
        detail: None,
    }));
    check_error(&f, leave.clone(), "invalid_response");
    f.respond(Reply::Community(wire::CommunityResult {
        rooms: vec![room(9)],
        detail: None,
    }));
    assert_eq!(
        execute(&f, &f.state, leave.clone()),
        json!({"error":"", "rooms":[{"id":9,"kind":"group","role":"owner","title":"Books"}]})
    );
    f.respond(Reply::Community(wire::CommunityResult::default()));
    assert_eq!(execute(&f, &f.state, leave), json!({"error":"","rooms":[]}));
}
