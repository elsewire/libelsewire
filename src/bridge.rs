use crate::{Error, Http, Transport, execute_with_key};
use jni::{
    EnvUnowned,
    objects::{JByteArray, JClass, JObject, JString},
};
use serde_json::{Value, json};
use std::cell::RefCell;

thread_local! {
    // Android serializes requests per account. Keep at most one connection pool
    // per worker. Credentials are only ever attached to individual RPC bodies.
    static HTTP: RefCell<Option<Http>> = const { RefCell::new(None) };
}

fn call(input: &str) -> Value {
    call_until(input, &mut || false)
}

fn call_until(input: &str, cancelled: &mut dyn FnMut() -> bool) -> Value {
    dispatch(input, None, cancelled)
}

fn dispatch(
    input: &str,
    key: Option<(&[u8], &[u8])>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Value {
    let Ok(mut command) = serde_json::from_str::<Value>(input) else {
        return json!({"error":Error::InvalidRequest});
    };
    if command["op"] == "voice" {
        return crate::voice(command);
    }
    let state = command
        .get_mut("state")
        .map(Value::take)
        .unwrap_or_default();
    HTTP.with_borrow_mut(|cached| {
        let server = command["server"].as_str().unwrap_or_default();
        if cached.as_ref().is_none_or(|http| http.origin() != server) {
            let Ok(http) = Http::new(server) else {
                return json!({"error":Error::InvalidServer});
            };
            *cached = Some(http);
        }
        execute_with_key(
            cached.as_ref().expect("initialized transport"),
            state.as_str().unwrap_or_default(),
            command,
            key,
            cancelled,
        )
    })
}

/// JNI owns the thread and local references for the duration of this call only.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_telegram_tgnet_elsewire_NativeBridge_call<'frame>(
    mut scope: EnvUnowned<'frame>,
    _class: JClass<'frame>,
    input: JString<'frame>,
) -> JString<'frame> {
    scope
        .with_env(|env| {
            let output = call(&input.to_string());
            JString::from_str(env, output.to_string())
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// The worker owns the transfer and local references. The UI can request cancellation
/// without borrowing the HTTP pool or waiting for the worker to process another job.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_telegram_tgnet_elsewire_NativeBridge_transfer<'frame>(
    mut scope: EnvUnowned<'frame>,
    _class: JClass<'frame>,
    input: JString<'frame>,
    stopping: JObject<'frame>,
) -> JString<'frame> {
    scope
        .with_env(|env| {
            let output = call_until(&input.to_string(), &mut || {
                env.call_method(&stopping, jni::jni_str!("get"), jni::jni_sig!("()Z"), &[])
                    .and_then(|value| value.z())
                    .unwrap_or(true)
            });
            JString::from_str(env, output.to_string())
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Copy at most one bounded UTF-8 passphrase and encrypted file from Java.
/// The caller owns clearing its original arrays.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_telegram_tgnet_elsewire_NativeBridge_key<'frame>(
    mut scope: EnvUnowned<'frame>,
    _class: JClass<'frame>,
    input: JString<'frame>,
    passphrase: JByteArray<'frame>,
    file: JByteArray<'frame>,
    stopping: JObject<'frame>,
) -> JString<'frame> {
    scope
        .with_env(|env| {
            if !(1..=1024).contains(&passphrase.len(env)?)
                || !matches!(file.len(env)?, 0 | crate::keyfile::SIZE)
            {
                return JString::from_str(env, json!({"error":Error::InvalidRequest}).to_string());
            }
            let passphrase = zeroize::Zeroizing::new(env.convert_byte_array(&passphrase)?);
            let file = env.convert_byte_array(&file)?;
            let output = dispatch(&input.to_string(), Some((&passphrase, &file)), &mut || {
                env.call_method(&stopping, jni::jni_str!("get"), jni::jni_sig!("()Z"), &[])
                    .and_then(|value| value.z())
                    .unwrap_or(true)
            });
            JString::from_str(env, output.to_string())
        })
        .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        thread,
        time::Duration,
    };

    #[test]
    fn serial_calls_reuse_a_connection_and_still_validate_other_origins() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = format!("http://{}", listener.local_addr().unwrap());
        let handle = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(socket);
            for _ in 0..2 {
                let mut length = None;
                loop {
                    let mut line = String::new();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = Some(value.trim().parse::<usize>().unwrap());
                    }
                }
                let mut body = vec![0; length.unwrap()];
                reader.read_exact(&mut body).unwrap();
                // Response.ok with an empty message body.
                reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n\x52\x00")
                    .unwrap();
            }
        });
        let input = json!({"op":"code", "server":server, "email":"trial@example.test"});
        assert_eq!(call(&input.to_string())["error"], "");
        let invalid =
            json!({"op":"code", "server":"http://example.test", "email":"trial@example.test"});
        assert_eq!(call(&invalid.to_string())["error"], "invalid_server");
        assert_eq!(call(&input.to_string())["error"], "");
        handle.join().unwrap();
    }
}
